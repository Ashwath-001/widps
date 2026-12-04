use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::Arc;

/// Settings the dashboard can change at runtime; every field changes sensor behaviour.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuntimeConfig {
    pub channel_hopping: bool,
    pub client_tracking: bool,
    #[serde(default)]
    pub retention_days: u32,       // 0 = keep forever
    #[serde(default)]
    pub auto_archive_hours: u32,   // 0 = disabled; otherwise mark alerts read after N hours
    #[serde(default = "default_true")]
    pub passive_blocking: bool,    // Critical alert when a blacklisted MAC is seen again
    #[serde(default = "default_hop_ms")]
    pub hop_interval_ms: u32,      // 100..=5000 ms dwell time per channel
    #[serde(default = "default_deauth_threshold")]
    pub deauth_threshold: u32,     // 3..=200 deauth frames per 5s window before alert
    #[serde(default = "default_ml_conf")]
    pub ml_confidence_pct: u32,    // 50..=99 minimum ML confidence (%) to persist & score
    #[serde(default)]
    pub hotspot_alerts: bool,      // false = classify PersonalHotspot quietly; true = raise Medium alert
    #[serde(default = "default_band_mode")]
    pub band_mode: String,         // "2.4ghz" | "5ghz" | "dual"
}

fn default_true() -> bool { true }
fn default_hop_ms() -> u32 { 300 }
fn default_deauth_threshold() -> u32 { 12 }
fn default_ml_conf() -> u32 { 70 }
fn default_band_mode() -> String { "2.4ghz".to_string() }

pub fn band_mode_to_u8(mode: &str) -> u8 {
    match mode {
        "5ghz" => 1,
        "dual" => 2,
        _ => 0,
    }
}

pub fn band_mode_from_u8(v: u8) -> &'static str {
    match v {
        1 => "5ghz",
        2 => "dual",
        _ => "2.4ghz",
    }
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            channel_hopping: true,
            client_tracking: true,
            retention_days: 0,
            auto_archive_hours: 0,
            passive_blocking: true,
            hop_interval_ms: default_hop_ms(),
            deauth_threshold: default_deauth_threshold(),
            ml_confidence_pct: default_ml_conf(),
            hotspot_alerts: false,
            band_mode: default_band_mode(),
        }
    }
}

/// Fields earlier dashboards sent that no longer exist; accepted and ignored.
const RETIRED_FIELDS: &[&str] = &["passive_scan", "client_warnings"];
const MAX_RETENTION_DAYS: u64 = 3650;
const MAX_ARCHIVE_HOURS: u64 = 8760;

/// Applies a partial update; only the keys present change. Returns the new config and the changed keys.
pub fn merge_patch(current: &RuntimeConfig, patch: &serde_json::Value) -> Result<(RuntimeConfig, Vec<String>), String> {
    let obj = patch.as_object().ok_or("config update must be a JSON object")?;
    let mut next = current.clone();
    let mut changed = Vec::new();
    for (k, v) in obj {
        let want_bool = || v.as_bool().ok_or_else(|| format!("{} must be true or false", k));
        let want_range = |min: u64, max: u64| {
            v.as_u64()
                .filter(|n| *n >= min && *n <= max)
                .map(|n| n as u32)
                .ok_or_else(|| format!("{} must be an integer from {} to {}", k, min, max))
        };
        match k.as_str() {
            "channel_hopping" => next.channel_hopping = want_bool()?,
            "client_tracking" => next.client_tracking = want_bool()?,
            "passive_blocking" => next.passive_blocking = want_bool()?,
            "hotspot_alerts" => next.hotspot_alerts = want_bool()?,
            "retention_days" => next.retention_days = want_range(0, MAX_RETENTION_DAYS)?,
            "auto_archive_hours" => next.auto_archive_hours = want_range(0, MAX_ARCHIVE_HOURS)?,
            "hop_interval_ms" => next.hop_interval_ms = want_range(100, 5000)?,
            "deauth_threshold" => next.deauth_threshold = want_range(3, 200)?,
            "ml_confidence_pct" => next.ml_confidence_pct = want_range(50, 99)?,
            "band_mode" => {
                let s = v.as_str().ok_or("band_mode must be a string")?;
                if !matches!(s, "2.4ghz" | "5ghz" | "dual") {
                    return Err("band_mode must be '2.4ghz', '5ghz', or 'dual'".into());
                }
                next.band_mode = s.to_string();
            }
            other if RETIRED_FIELDS.contains(&other) => continue,
            other => return Err(format!("unknown setting '{}'", other)),
        }
        changed.push(k.clone());
    }
    changed.retain(|k| {
        let before = serde_json::to_value(current).ok().and_then(|v| v.get(k).cloned());
        let after = serde_json::to_value(&next).ok().and_then(|v| v.get(k).cloned());
        before != after
    });
    Ok((next, changed))
}

pub struct ConfigFlags {
    pub hopping_enabled: Arc<AtomicBool>,
    pub client_tracking_enabled: Arc<AtomicBool>,
    pub passive_blocking_enabled: Arc<AtomicBool>,
    pub hotspot_alerts_enabled: Arc<AtomicBool>,
    pub retention_days: Arc<AtomicU32>,
    pub auto_archive_hours: Arc<AtomicU32>,
    pub hop_interval_ms: Arc<AtomicU32>,
    pub deauth_threshold: Arc<AtomicU32>,
    pub ml_confidence_pct: Arc<AtomicU32>,
    pub band_mode: Arc<AtomicU8>,
}

impl ConfigFlags {
    pub fn new() -> Self {
        let d = RuntimeConfig::default();
        Self {
            hopping_enabled: Arc::new(AtomicBool::new(d.channel_hopping)),
            client_tracking_enabled: Arc::new(AtomicBool::new(d.client_tracking)),
            passive_blocking_enabled: Arc::new(AtomicBool::new(d.passive_blocking)),
            hotspot_alerts_enabled: Arc::new(AtomicBool::new(d.hotspot_alerts)),
            retention_days: Arc::new(AtomicU32::new(d.retention_days)),
            auto_archive_hours: Arc::new(AtomicU32::new(d.auto_archive_hours)),
            hop_interval_ms: Arc::new(AtomicU32::new(d.hop_interval_ms)),
            deauth_threshold: Arc::new(AtomicU32::new(d.deauth_threshold)),
            ml_confidence_pct: Arc::new(AtomicU32::new(d.ml_confidence_pct)),
            band_mode: Arc::new(AtomicU8::new(band_mode_to_u8(&d.band_mode))),
        }
    }

    pub fn to_runtime_config(&self) -> RuntimeConfig {
        RuntimeConfig {
            channel_hopping: self.hopping_enabled.load(Ordering::Acquire),
            client_tracking: self.client_tracking_enabled.load(Ordering::Acquire),
            retention_days: self.retention_days.load(Ordering::Acquire),
            auto_archive_hours: self.auto_archive_hours.load(Ordering::Acquire),
            passive_blocking: self.passive_blocking_enabled.load(Ordering::Acquire),
            hop_interval_ms: self.hop_interval_ms.load(Ordering::Acquire),
            deauth_threshold: self.deauth_threshold.load(Ordering::Acquire),
            ml_confidence_pct: self.ml_confidence_pct.load(Ordering::Acquire),
            hotspot_alerts: self.hotspot_alerts_enabled.load(Ordering::Acquire),
            band_mode: band_mode_from_u8(self.band_mode.load(Ordering::Acquire)).to_string(),
        }
    }

    pub fn apply(&self, config: &RuntimeConfig) {
        self.hopping_enabled.store(config.channel_hopping, Ordering::Release);
        self.client_tracking_enabled.store(config.client_tracking, Ordering::Release);
        self.passive_blocking_enabled.store(config.passive_blocking, Ordering::Release);
        self.hotspot_alerts_enabled.store(config.hotspot_alerts, Ordering::Release);
        self.retention_days.store(config.retention_days, Ordering::Release);
        self.auto_archive_hours.store(config.auto_archive_hours, Ordering::Release);
        self.hop_interval_ms.store(config.hop_interval_ms, Ordering::Release);
        self.deauth_threshold.store(config.deauth_threshold, Ordering::Release);
        self.ml_confidence_pct.store(config.ml_confidence_pct, Ordering::Release);
        self.band_mode.store(band_mode_to_u8(&config.band_mode), Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn patch_changes_only_given_keys() {
        let cur = RuntimeConfig { retention_days: 30, auto_archive_hours: 24, ..Default::default() };
        let (next, changed) = merge_patch(&cur, &json!({"channel_hopping": false})).unwrap();
        assert!(!next.channel_hopping);
        assert_eq!((next.retention_days, next.auto_archive_hours), (30, 24), "untouched settings keep their values");
        assert_eq!(changed, vec!["channel_hopping".to_string()]);
    }

    #[test]
    fn patch_validates_types_ranges_and_names() {
        let cur = RuntimeConfig::default();
        assert!(merge_patch(&cur, &json!({"channel_hopping": "yes"})).is_err());
        assert!(merge_patch(&cur, &json!({"retention_days": -1})).is_err());
        assert!(merge_patch(&cur, &json!({"retention_days": 99999})).is_err());
        assert!(merge_patch(&cur, &json!({"retention_days": 1.5})).is_err());
        assert!(merge_patch(&cur, &json!({"hop_interval_ms": 50})).is_err());
        assert!(merge_patch(&cur, &json!({"deauth_threshold": 1})).is_err());
        assert!(merge_patch(&cur, &json!({"ml_confidence_pct": 100})).is_err());
        assert!(merge_patch(&cur, &json!({"bogus": true})).unwrap_err().contains("unknown"));
        assert!(merge_patch(&cur, &json!([1, 2])).is_err());
        let (next, changed) = merge_patch(&cur, &json!({"passive_scan": true, "client_warnings": true})).unwrap();
        assert_eq!((next, changed.len()), (cur.clone(), 0), "retired fields are ignored");
    }

    #[test]
    fn unchanged_values_are_not_reported() {
        let cur = RuntimeConfig::default();
        let (_, changed) = merge_patch(&cur, &json!({"channel_hopping": true, "retention_days": 7})).unwrap();
        assert_eq!(changed, vec!["retention_days".to_string()]);
    }

    #[test]
    fn new_detector_and_capture_settings_validate_cleanly() {
        let cur = RuntimeConfig::default();
        let (next, changed) = merge_patch(&cur, &json!({
            "hop_interval_ms": 150,
            "deauth_threshold": 8,
            "ml_confidence_pct": 80,
            "hotspot_alerts": true,
            "band_mode": "dual"
        })).unwrap();
        assert_eq!((next.hop_interval_ms, next.deauth_threshold, next.ml_confidence_pct, next.hotspot_alerts, next.band_mode.as_str()), (150, 8, 80, true, "dual"));
        assert_eq!(changed.len(), 5);
        assert!(merge_patch(&cur, &json!({"band_mode": "60ghz"})).is_err());
    }
}
