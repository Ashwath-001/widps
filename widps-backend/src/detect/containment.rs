use crate::api::webhook::{deliver_once, validate_webhook_url, WebhookConfig, WebhookEvent};
use crate::detect::whitelist::{SharedWhitelist, SHARED_WHITELIST};
use crate::store::alert::{fire_from, Severity};
use crate::store::db::{Database, QuarantineRow};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

pub const SETTINGS_KEY: &str = "containment_policy";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ContainmentPolicy {
    #[serde(default = "default_mode")]
    pub mode: String, // "dry_run" | "enforce"
    #[serde(default = "default_auto_score")]
    pub auto_quarantine_score: u32, // 0 = off, otherwise 60..=100
    #[serde(default = "default_ttl")]
    pub default_ttl_secs: u64, // 0 = permanent, otherwise seconds
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub secret: String,
}

fn default_mode() -> String {
    "dry_run".to_string()
}

fn default_auto_score() -> u32 {
    90
}

fn default_ttl() -> u64 {
    3600
}

impl Default for ContainmentPolicy {
    fn default() -> Self {
        Self {
            mode: default_mode(),
            auto_quarantine_score: default_auto_score(),
            default_ttl_secs: default_ttl(),
            webhook_url: String::new(),
            secret: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ContainmentPublicPolicy {
    pub mode: String,
    pub auto_quarantine_score: u32,
    pub default_ttl_secs: u64,
    pub webhook_url: String,
    pub has_secret: bool,
}

impl ContainmentPolicy {
    pub fn to_public(&self) -> ContainmentPublicPolicy {
        ContainmentPublicPolicy {
            mode: self.mode.clone(),
            auto_quarantine_score: self.auto_quarantine_score,
            default_ttl_secs: self.default_ttl_secs,
            webhook_url: self.webhook_url.clone(),
            has_secret: !self.secret.is_empty(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ContainmentPolicyPatch {
    pub mode: Option<String>,
    pub auto_quarantine_score: Option<u32>,
    pub default_ttl_secs: Option<u64>,
    pub webhook_url: Option<String>,
    pub secret: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuarantineOutcome {
    pub mac: String,
    pub mode: String,
    pub ttl_secs: u64,
    pub webhook_dispatched: bool,
}

pub type SharedContainment = Arc<ContainmentEngine>;

/// Policy-driven out-of-band wireless containment & quarantine engine.
pub struct ContainmentEngine {
    policy: Mutex<ContainmentPolicy>,
    db: Arc<Mutex<Database>>,
    whitelist: Option<SharedWhitelist>,
}

impl ContainmentEngine {
    pub fn new(initial: ContainmentPolicy, db: Arc<Mutex<Database>>, whitelist: Option<SharedWhitelist>) -> Self {
        Self {
            policy: Mutex::new(initial),
            db,
            whitelist,
        }
    }

    pub fn load_policy_from_db(db: &Database) -> ContainmentPolicy {
        db.load_setting(SETTINGS_KEY)
            .and_then(|s| serde_json::from_str::<ContainmentPolicy>(&s).ok())
            .unwrap_or_default()
    }

    pub fn public_policy(&self) -> ContainmentPublicPolicy {
        self.policy.lock().unwrap_or_else(|e| e.into_inner()).to_public()
    }

    pub fn auto_threshold_and_mode(&self) -> (u32, String) {
        let guard = self.policy.lock().unwrap_or_else(|e| e.into_inner());
        (guard.auto_quarantine_score, guard.mode.clone())
    }

    pub fn update_policy(&self, patch: ContainmentPolicyPatch, actor: &str) -> Result<ContainmentPublicPolicy, String> {
        let mut guard = self.policy.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = guard.clone();

        if let Some(m) = patch.mode {
            let clean = m.trim().to_ascii_lowercase();
            if clean != "dry_run" && clean != "enforce" {
                return Err("mode must be 'dry_run' or 'enforce'".into());
            }
            next.mode = clean;
        }
        if let Some(score) = patch.auto_quarantine_score {
            if score != 0 && !(60..=100).contains(&score) {
                return Err("auto_quarantine_score must be 0 (disabled) or between 60 and 100".into());
            }
            next.auto_quarantine_score = score;
        }
        if let Some(ttl) = patch.default_ttl_secs {
            if ttl > 86400 * 30 {
                return Err("default_ttl_secs cannot exceed 30 days".into());
            }
            next.default_ttl_secs = ttl;
        }
        if let Some(url) = patch.webhook_url {
            next.webhook_url = validate_webhook_url(&url)?;
        }
        if let Some(sec) = patch.secret {
            let trimmed = sec.trim();
            if trimmed == "__CLEAR__" {
                next.secret.clear();
            } else if !trimmed.is_empty() {
                if trimmed.len() > 256 {
                    return Err("webhook secret too long".into());
                }
                next.secret = trimmed.to_string();
            }
        }

        let json = serde_json::to_string(&next).map_err(|e| e.to_string())?;
        {
            let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
            db.save_setting(SETTINGS_KEY, &json)?;
            db.record_audit(
                actor,
                "containment_policy_update",
                SETTINGS_KEY,
                &format!(
                    "mode={}, auto_score={}, ttl_secs={}, webhook={}",
                    next.mode,
                    next.auto_quarantine_score,
                    next.default_ttl_secs,
                    if next.webhook_url.is_empty() { "none" } else { "configured" }
                ),
            );
        }
        *guard = next;
        let pub_view = guard.to_public();
        crate::log_info!(
            "containment",
            "Containment policy updated",
            "actor" => actor,
            "mode" => pub_view.mode.clone(),
            "auto_score" => pub_view.auto_quarantine_score
        );
        Ok(pub_view)
    }

    pub fn list_quarantines(&self) -> Vec<QuarantineRow> {
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let _ = db.expire_quarantines(now);
        db.list_quarantines(now)
    }

    pub fn active_mac_set(&self) -> std::collections::HashSet<String> {
        self.list_quarantines()
            .into_iter()
            .filter(|q| q.active)
            .map(|q| q.mac)
            .collect()
    }

    #[cfg(test)]
    pub fn active_count(&self) -> u32 {
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        db.active_quarantine_count(now)
    }

    pub fn expire_stale(&self) -> u32 {
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        db.expire_quarantines(now)
    }

    pub fn is_quarantined(&self, mac_raw: &str) -> bool {
        let Some(mac) = normalize_mac(mac_raw) else {
            return false;
        };
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        db.is_quarantined(&mac, now)
    }

    fn is_whitelisted_bssid(&self, mac: &str) -> bool {
        if let Some(ref wl) = self.whitelist {
            let guard = wl.lock().unwrap_or_else(|e| e.into_inner());
            return guard.has_bssid(mac);
        }
        if let Ok(global) = SHARED_WHITELIST.lock() {
            if let Some(ref wl) = *global {
                let guard = wl.lock().unwrap_or_else(|e| e.into_inner());
                return guard.has_bssid(mac);
            }
        }
        false
    }

    /// Quarantines a rogue/attacking MAC subject to whitelist and policy safeguards.
    pub fn contain_mac(
        &self,
        mac_raw: &str,
        reason: &str,
        source: &str,
        score: u32,
        ttl_override: Option<u64>,
        actor: &str,
    ) -> Result<QuarantineOutcome, String> {
        let mac = normalize_mac(mac_raw).ok_or_else(|| "Invalid MAC address format (expected AA:BB:CC:DD:EE:FF)".to_string())?;
        if mac == "FF:FF:FF:FF:FF:FF" || mac == "00:00:00:00:00:00" {
            return Err("Refusing to quarantine broadcast or null MAC address".into());
        }
        if self.is_whitelisted_bssid(&mac) {
            crate::log_warn!("containment", "Blocked quarantine attempt on whitelisted infrastructure BSSID", "mac" => mac.clone(), "actor" => actor);
            return Err(format!("Refusing to quarantine whitelisted infrastructure BSSID {}", mac));
        }

        let policy = self.policy.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let ttl_secs = ttl_override.unwrap_or(policy.default_ttl_secs).min(86400 * 30);
        let sanitized_reason: String = reason
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(256)
            .collect();
        let reason_final = if sanitized_reason.is_empty() {
            "Automated threat containment"
        } else {
            sanitized_reason.as_str()
        };
        let sanitized_source: String = source
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(48)
            .collect();
        let source_final = if sanitized_source.is_empty() { "manual" } else { sanitized_source.as_str() };
        let now = chrono::Utc::now().timestamp();

        {
            let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
            db.upsert_quarantine(&mac, reason_final, source_final, score, ttl_secs, actor, &policy.mode, now)?;
        }

        let sev = if policy.mode == "enforce" {
            Severity::High
        } else {
            Severity::Medium
        };
        let ttl_label = if ttl_secs == 0 {
            "permanent".to_string()
        } else {
            format!("{}s", ttl_secs)
        };
        fire_from(
            "containment",
            Some(&mac),
            sev,
            &format!("Containment [{}]: {}", policy.mode.to_uppercase(), mac),
            &format!("source={}, score={}, ttl={}, reason={}", source_final, score, ttl_label, reason_final),
        );
        crate::log_warn!(
            "containment",
            "Device quarantined",
            "mac" => mac.clone(),
            "mode" => policy.mode.clone(),
            "source" => source_final,
            "score" => score,
            "ttl_secs" => ttl_secs
        );

        let mut webhook_dispatched = false;
        if policy.mode == "enforce" && !policy.webhook_url.is_empty() {
            webhook_dispatched = true;
            let cfg = WebhookConfig {
                enabled: true,
                url: policy.webhook_url,
                min_severity: "Medium".to_string(),
                secret: policy.secret,
            };
            let ev = WebhookEvent {
                event: "containment.quarantine",
                timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                detector: source_final.to_string(),
                severity: "High".to_string(),
                title: format!("WIDPS Containment Enforce: {}", mac),
                detail: format!("ttl={}s; reason={}", ttl_secs, reason_final),
                bssid: Some(mac.clone()),
            };
            let _ = std::thread::Builder::new().name("widps-contain-hook".into()).spawn(move || {
                if let Err(e) = deliver_once(&cfg, &ev) {
                    crate::log_warn!("containment", "Controller containment webhook failed", "error" => e);
                }
            });
        }

        Ok(QuarantineOutcome {
            mac,
            mode: policy.mode,
            ttl_secs,
            webhook_dispatched,
        })
    }

    pub fn release_mac(&self, mac_raw: &str, actor: &str) -> Result<bool, String> {
        let mac = normalize_mac(mac_raw).ok_or_else(|| "Invalid MAC address format".to_string())?;
        let released = {
            let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
            db.release_quarantine(&mac, actor, chrono::Utc::now().timestamp())?
        };
        if released {
            let policy = self.policy.lock().unwrap_or_else(|e| e.into_inner()).clone();
            crate::log_info!("containment", "Device released from quarantine", "mac" => mac.clone(), "actor" => actor);
            if policy.mode == "enforce" && !policy.webhook_url.is_empty() {
                let cfg = WebhookConfig {
                    enabled: true,
                    url: policy.webhook_url,
                    min_severity: "Medium".to_string(),
                    secret: policy.secret,
                };
                let ev = WebhookEvent {
                    event: "containment.release",
                    timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                    detector: "containment".to_string(),
                    severity: "Medium".to_string(),
                    title: format!("WIDPS Containment Release: {}", mac),
                    detail: format!("Released by {}", actor),
                    bssid: Some(mac),
                };
                let _ = std::thread::Builder::new().name("widps-contain-release".into()).spawn(move || {
                    if let Err(e) = deliver_once(&cfg, &ev) {
                        crate::log_warn!("containment", "Controller release webhook failed", "error" => e);
                    }
                });
            }
        }
        Ok(released)
    }
}

pub fn normalize_mac(raw: &str) -> Option<String> {
    let hex_only: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if hex_only.len() != 12 {
        return None;
    }
    let upper = hex_only.to_ascii_uppercase();
    let pairs: Vec<&str> = (0..12).step_by(2).map(|i| &upper[i..i + 2]).collect();
    Some(pairs.join(":"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::whitelist::Whitelist;

    fn temp_db(name: &str) -> Arc<Mutex<Database>> {
        let mut p = std::env::temp_dir();
        p.push(format!("widps_contain_{}_{}.db", name, std::process::id()));
        let _ = std::fs::remove_file(&p);
        Arc::new(Mutex::new(Database::open(p.to_str().unwrap())))
    }

    #[test]
    fn whitelist_guard_blocks_quarantine_of_trusted_ap() {
        let db = temp_db("wl");
        let mut wl = Whitelist::load("/nonexistent/whitelist.toml");
        wl.add_trusted("CampusWiFi", "AA:BB:CC:DD:EE:FF");
        let wl = Arc::new(Mutex::new(wl));
        let engine = ContainmentEngine::new(ContainmentPolicy::default(), db, Some(wl));

        let res = engine.contain_mac("aa:bb:cc:dd:ee:ff", "spoof test", "rogue_ap", 95, None, "admin");
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("whitelisted"));
        assert!(!engine.is_quarantined("AA:BB:CC:DD:EE:FF"));
    }

    #[test]
    fn reject_broadcast_and_allow_quarantine_then_release() {
        let db = temp_db("lifecycle");
        let wl = Arc::new(Mutex::new(Whitelist::load("/nonexistent/whitelist.toml")));
        let engine = ContainmentEngine::new(ContainmentPolicy::default(), db, Some(wl));

        assert!(engine.contain_mac("ff:ff:ff:ff:ff:ff", "bad", "manual", 90, None, "admin").is_err());
        assert!(engine.contain_mac("not-a-mac", "bad", "manual", 90, None, "admin").is_err());

        let out = engine
            .contain_mac("11:22:33:44:55:66", "Evil twin flood", "rogue_ap", 92, Some(600), "admin")
            .unwrap();
        assert_eq!(out.mac, "11:22:33:44:55:66");
        assert_eq!(out.mode, "dry_run");
        assert!(engine.is_quarantined("11:22:33:44:55:66"));
        assert_eq!(engine.active_count(), 1);

        let released = engine.release_mac("11-22-33-44-55-66", "admin").unwrap();
        assert!(released);
        assert!(!engine.is_quarantined("11:22:33:44:55:66"));
        assert_eq!(engine.active_count(), 0);
    }
}
