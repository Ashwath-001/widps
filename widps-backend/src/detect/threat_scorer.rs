use crate::store::alert::{self, Severity};
use serde::Serialize;
use std::collections::HashMap;
use std::time::{Duration, Instant};


const ALERT_THRESHOLD: f32 = 60.0;
const CRITICAL_THRESHOLD: f32 = 85.0;
const MAX_SCORE: f32 = 100.0;
const DECAY_RATE_PER_SEC: f32 = 0.5;
const PRUNE_BELOW: f32 = 2.0;
const PRUNE_INTERVAL: Duration = Duration::from_secs(30);
const COMPOSITE_ALERT_COOLDOWN: Duration = Duration::from_secs(60);
const RSSI_SPOOF_COOLDOWN: Duration = Duration::from_secs(30);


const CORRELATION_WINDOW_SEC: f32 = 10.0;
const CORRELATION_MULTIPLIER: f32 = 1.5;
const CORRELATION_MIN_SOURCES: usize = 2;


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CvssSeverity {
    None,       // 0.0
    Low,        // 0.1 - 3.9
    Medium,     // 4.0 - 6.9
    High,       // 7.0 - 8.9
    Critical,   // 9.0 - 10.0
}

impl CvssSeverity {
    pub fn from_score(score: f32) -> Self {
        let normalized = score / 10.0; // our 0-100 → CVSS 0-10
        match normalized {
            s if s >= 9.0 => CvssSeverity::Critical,
            s if s >= 7.0 => CvssSeverity::High,
            s if s >= 4.0 => CvssSeverity::Medium,
            s if s >= 0.1 => CvssSeverity::Low,
            _ => CvssSeverity::None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            CvssSeverity::None => "NONE",
            CvssSeverity::Low => "LOW",
            CvssSeverity::Medium => "MEDIUM",
            CvssSeverity::High => "HIGH",
            CvssSeverity::Critical => "CRITICAL",
        }
    }
}


fn source_weight_multiplier(source: &str) -> f32 {
    match source {
        "ML-ONNX" => 1.8,               // ML has high confidence
        "deauth_detector" => 1.4,        // direct attack indicator
        "eapol_detector" => 1.9,         // KRACK / PMKID 4-way handshake attack
        "rssi_spoof" => 1.5,             // sudden physical RSSI jump on same BSSID
        "rogue_ap" => 1.4,
        "karma_detector" => 1.3,
        "fingerprint" => 1.3,
        "auth_flood" => 1.2,             // DoS attempt
        "sequence_anomaly" => 1.5,       // MAC spoofing indicator
        "beacon_flood" => 1.1,           // noisy but less targeted
        "probe_flood" => 1.0,            // recon activity
        "isolation_forest" => 1.7,       // zero-day anomaly
        "behavioral_profiler" => 1.4,    // long-term deviation
        "honeypot" => 2.5,              // definitive attacker proof
        "cert_mismatch" => 2.2,          // evil twin confirmed
        _ => 1.0,
    }
}

pub fn tactic_for_vector(vector: &str) -> &'static str {
    match vector {
        "deauth_detector" | "auth_flood" | "beacon_flood" => "T1498 • RF Availability DoS",
        "rogue_ap" | "karma_detector" | "fingerprint" | "cert_mismatch" => "T1557 • Adversary-in-the-Middle / Evil Twin",
        "eapol_detector" => "T1557.002 • Handshake Hijack / KRACK Replay",
        "sequence_anomaly" | "rssi_spoof" => "T1036 • MAC / Physical Layer Masquerading",
        "probe_flood" => "T1595 • Active Wireless Reconnaissance",
        "honeypot" => "T1583 • Attacker Deception Confirmed",
        "ML-ONNX" | "isolation_forest" | "behavioral_profiler" => "T1499 • AI Behavioral / Zero-Day Anomaly",
        _ => "T1200 • 802.11 Wireless Anomaly",
    }
}

// Structs
#[derive(Debug, Clone, Serialize)]
pub struct EvidenceEntry {
    pub source: String,
    pub weight: f32,
    pub description: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThreatProfile {
    pub bssid: String,
    pub ssid: Option<String>,
    pub score: f32,
    pub cvss_severity: CvssSeverity,
    pub cvss_score: f32,
    pub evidence: Vec<EvidenceEntry>,
    pub first_seen: String,
    pub last_updated: String,
    pub alert_count: u32,
    pub verdict: String,
    pub correlation_active: bool,
    pub distinct_sources: Vec<String>,
    pub attack_vector: String,
    pub attack_tactic: String,
}

struct InternalProfile {
    bssid: String,
    ssid: Option<String>,
    score: f32,
    evidence: Vec<EvidenceEntry>,
    #[allow(dead_code)]
    first_seen: Instant,
    last_update: Instant,
    last_decay: Instant,
    alert_count: u32,
    last_alert: Option<Instant>,
    last_alert_severity: Option<Severity>,
    last_rssi_alert: Option<Instant>,
    first_seen_str: String,
    // Correlation tracking
    recent_sources: Vec<(String, Instant)>,
    rssi_baseline: Option<(f32, Instant, u32, u8)>, // (ema_rssi, last_seen, samples, rx_channel)
}

impl InternalProfile {
    fn distinct_recent_sources(&self, now: Instant, window_sec: f32) -> Vec<String> {
        let mut sources: Vec<String> = self.recent_sources.iter()
            .filter(|(_, t)| now.duration_since(*t).as_secs_f32() < window_sec)
            .map(|(s, _)| s.clone())
            .collect();
        sources.sort();
        sources.dedup();
        sources
    }

    fn is_correlated(&self, now: Instant) -> bool {
        self.distinct_recent_sources(now, CORRELATION_WINDOW_SEC).len() >= CORRELATION_MIN_SOURCES
    }

    fn primary_attack_vector(&self) -> String {
        let mut source_weights: HashMap<String, f32> = HashMap::new();
        for ev in &self.evidence {
            *source_weights.entry(ev.source.clone()).or_insert(0.0) += ev.weight;
        }
        source_weights.into_iter()
            .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
            .map(|(s, _)| s)
            .unwrap_or_else(|| "unknown".to_string())
    }
}

// ThreatScorer
pub struct ThreatScorer {
    profiles: HashMap<String, InternalProfile>,
    suppressed_until: HashMap<String, Instant>,
    last_prune: Instant,
}

impl ThreatScorer {
    pub fn new() -> Self {
        Self {
            profiles: HashMap::new(),
            suppressed_until: HashMap::new(),
            last_prune: Instant::now(),
        }
    }

    fn is_suppressed(&self, bssid: &str, now: Instant) -> bool {
        self.suppressed_until.get(bssid).is_some_and(|&until| now < until)
    }

    /// Suppresses and clears threat scoring for a BSSID temporarily (e.g., on analyst Ignore verdict).
    pub fn suppress_device(&mut self, bssid: &str, duration: Duration) {
        self.profiles.remove(bssid);
        self.suppressed_until.insert(bssid.to_string(), Instant::now() + duration);
    }

    /// Removes any active suppression for a BSSID (e.g., if flipped to true_positive).
    pub fn unsuppress_device(&mut self, bssid: &str) {
        self.suppressed_until.remove(bssid);
    }

    pub fn add_evidence(
        &mut self,
        bssid: &str,
        ssid: Option<&str>,
        source: &str,
        weight: f32,
        description: &str,
    ) {
        let now = Instant::now();
        if self.is_suppressed(bssid, now) {
            return;
        }
        let now_str = chrono::Local::now().format("%H:%M:%S").to_string();

        let profile = self.profiles.entry(bssid.to_string()).or_insert_with(|| InternalProfile {
            bssid: bssid.to_string(),
            ssid: ssid.map(|s| s.to_string()),
            score: 0.0,
            evidence: Vec::new(),
            first_seen: now,
            last_update: now,
            last_decay: now,
            alert_count: 0,
            last_alert: None,
            last_alert_severity: None,
            last_rssi_alert: None,
            first_seen_str: now_str.clone(),
            recent_sources: Vec::new(),
            rssi_baseline: None,
        });

        if ssid.is_some() && profile.ssid.is_none() {
            profile.ssid = ssid.map(|s| s.to_string());
        }

        // Apply time-based decay
        let elapsed_since_decay = now.duration_since(profile.last_decay).as_secs_f32();
        if elapsed_since_decay > 1.0 {
            let decay = elapsed_since_decay * DECAY_RATE_PER_SEC;
            profile.score = (profile.score - decay).max(0.0);
            profile.last_decay = now;
        }

        // Apply source weight multiplier
        let multiplier = source_weight_multiplier(source);
        let effective_weight = weight * multiplier;

        // Track source for correlation
        profile.recent_sources.push((source.to_string(), now));
        // Prune old source entries
        profile.recent_sources.retain(|(_, t)| now.duration_since(*t).as_secs_f32() < CORRELATION_WINDOW_SEC * 2.0);

        // Apply correlation bonus if multiple attack types converge
        let correlation_bonus = if profile.is_correlated(now) {
            CORRELATION_MULTIPLIER
        } else {
            1.0
        };

        let final_weight = effective_weight * correlation_bonus;
        profile.score = (profile.score + final_weight).min(MAX_SCORE);
        profile.last_update = now;

        profile.evidence.push(EvidenceEntry {
            source: source.to_string(),
            weight: final_weight,
            description: description.to_string(),
            timestamp: now_str,
        });

        // Keep evidence buffer bounded
        if profile.evidence.len() > 30 {
            profile.evidence.remove(0);
        }

        if profile.score >= ALERT_THRESHOLD {
            let severity = if profile.score >= CRITICAL_THRESHOLD {
                Severity::Critical
            } else {
                Severity::High
            };

            let escalated = matches!(
                (&profile.last_alert_severity, &severity),
                (Some(Severity::High), Severity::Critical)
            );
            let cooldown_ok = profile
                .last_alert
                .is_none_or(|t| now.duration_since(t) >= COMPOSITE_ALERT_COOLDOWN * (1u32 << profile.alert_count.min(5)));

            if cooldown_ok || escalated {
                profile.alert_count += 1;
                profile.last_alert = Some(now);
                profile.last_alert_severity = Some(severity.clone());

                let ssid_str = profile.ssid.as_deref().unwrap_or("<unknown>");
                let cvss = CvssSeverity::from_score(profile.score);
                let distinct = profile.distinct_recent_sources(now, CORRELATION_WINDOW_SEC);
                let correlated = distinct.len() >= CORRELATION_MIN_SOURCES;

                let top_evidence: Vec<String> = profile.evidence
                    .iter()
                    .rev()
                    .take(3)
                    .map(|e| format!("[{}] {} (+{:.0})", e.source, e.description, e.weight))
                    .collect();

                let correlation_note = if correlated {
                    format!("\n⚠ CORRELATED ATTACK: {} distinct sources ({}) within {}s window",
                        distinct.len(),
                        distinct.join(", "),
                        CORRELATION_WINDOW_SEC,
                    )
                } else {
                    String::new()
                };

                alert::fire_from("threat_scorer", Some(&*bssid),
                    severity,
                    "Composite Threat Score Exceeded",
                    &format!(
                        "BSSID: {} | SSID: '{}' | Score: {:.0}/100 | CVSS: {} ({:.1}) | Alerts: {}{}\nEvidence:\n{}",
                        bssid,
                        ssid_str,
                        profile.score,
                        cvss.as_str(),
                        profile.score / 10.0,
                        profile.alert_count,
                        correlation_note,
                        top_evidence.join("\n"),
                    ),
                );
            }
        }

        // Periodic pruning
        if now.duration_since(self.last_prune) > PRUNE_INTERVAL {
            self.prune(now);
            self.last_prune = now;
        }
    }

    pub fn add_ml_evidence(&mut self, bssid: &str, label: &str, confidence: f64, threat_score: u32) {
        if label == "Normal" || confidence < 0.5 {
            return;
        }

        let weight = match label {
            "Deauth_Flood" => 25.0 * confidence as f32,
            "Evil_Twin" => 30.0 * confidence as f32,
            "Auth_Flood" => 20.0 * confidence as f32,
            "Krack" => 35.0 * confidence as f32,
            "Kr00k" => 25.0 * confidence as f32,
            _ => 15.0 * confidence as f32,
        };

        self.add_evidence(
            bssid,
            None,
            "ML-ONNX",
            weight,
            &format!("AI classified as {} (conf: {:.0}%, score: {})", label, confidence * 100.0, threat_score),
        );
    }

    #[allow(dead_code)]
    pub fn get_score(&self, bssid: &str) -> f32 {
        self.profiles.get(bssid).map(|p| p.score).unwrap_or(0.0)
    }

    /// Remove all tracked devices from threat scoring (e.g., on full capture reset).
    pub fn clear(&mut self) {
        self.profiles.clear();
        self.suppressed_until.clear();
    }

    /// Remove a device from threat tracking (e.g., when whitelisted).
    pub fn clear_device(&mut self, bssid: &str) {
        self.profiles.remove(bssid);
    }

    /// Detects sudden RSSI spoofing jumps (>= 26 dBm within <= 2s after >= 3 strong baseline samples).
    /// Ignores off-channel adjacent bleed (`ap_channel != rx_channel`) and resets baseline across hops.
    pub fn observe_rssi(
        &mut self,
        bssid: &str,
        ssid: Option<&str>,
        rssi: i8,
        rx_channel: u8,
        ap_channel: Option<u8>,
        is_trusted_infra: bool,
    ) {
        if is_trusted_infra || rssi >= 0 || rssi < -82 {
            return;
        }
        if ap_channel.is_some_and(|ch| ch > 0 && rx_channel > 0 && ch != rx_channel) {
            return;
        }
        let now = Instant::now();
        if self.is_suppressed(bssid, now) {
            return;
        }
        let mut jump_msg: Option<String> = None;
        {
            if !self.profiles.contains_key(bssid) && self.profiles.len() >= 4096 {
                return;
            }
            let now_str = chrono::Local::now().format("%H:%M:%S").to_string();
            let profile = self.profiles.entry(bssid.to_string()).or_insert_with(|| InternalProfile {
                bssid: bssid.to_string(),
                ssid: ssid.map(|s| s.to_string()),
                score: 0.0,
                evidence: Vec::new(),
                first_seen: now,
                last_update: now,
                last_decay: now,
                alert_count: 0,
                last_alert: None,
                last_alert_severity: None,
                last_rssi_alert: None,
                first_seen_str: now_str,
                recent_sources: Vec::new(),
                rssi_baseline: None,
            });
            if ssid.is_some() && profile.ssid.is_none() {
                profile.ssid = ssid.map(|s| s.to_string());
            }
            match profile.rssi_baseline {
                None => {
                    profile.rssi_baseline = Some((rssi as f32, now, 1, rx_channel));
                }
                Some((ema, last_seen, samples, prev_channel)) => {
                    let dt = now.duration_since(last_seen).as_secs_f32();
                    let diff = (rssi as f32 - ema).abs();
                    if dt > 10.0 || prev_channel != rx_channel {
                        profile.rssi_baseline = Some((rssi as f32, now, 1, rx_channel));
                    } else if samples >= 3 && dt <= 2.0 && diff >= 26.0 {
                        profile.rssi_baseline = Some((
                            ema * 0.9 + (rssi as f32) * 0.1,
                            now,
                            samples.saturating_add(1),
                            rx_channel,
                        ));
                        let ready = profile
                            .last_rssi_alert
                            .is_none_or(|t| now.duration_since(t) >= RSSI_SPOOF_COOLDOWN);
                        if ready {
                            profile.last_rssi_alert = Some(now);
                            jump_msg = Some(format!(
                                "Sudden RSSI spoofing jump of {:.0} dBm on Ch {} ({:.0} -> {} dBm in {:.2}s)",
                                diff, rx_channel, ema, rssi, dt
                            ));
                        }
                    } else {
                        let next_ema = ema * 0.75 + (rssi as f32) * 0.25;
                        profile.rssi_baseline = Some((next_ema, now, samples.saturating_add(1), rx_channel));
                    }
                }
            }
        }
        if let Some(msg) = jump_msg {
            self.add_evidence(bssid, ssid, "rssi_spoof", 18.0, &msg);
        }
    }

    pub fn get_all_profiles(&self) -> Vec<ThreatProfile> {
        let now = Instant::now();
        self.profiles.values()
            .filter(|p| p.score > 5.0)
            .map(|p| {
                let cvss = CvssSeverity::from_score(p.score);
                let distinct = p.distinct_recent_sources(now, CORRELATION_WINDOW_SEC);
                let correlated = distinct.len() >= CORRELATION_MIN_SOURCES;

                let verdict = if p.score >= CRITICAL_THRESHOLD {
                    "CRITICAL THREAT"
                } else if p.score >= ALERT_THRESHOLD {
                    "HIGH THREAT"
                } else if p.score >= 30.0 {
                    "SUSPICIOUS"
                } else {
                    "MONITORING"
                };

                let vec = p.primary_attack_vector();
                ThreatProfile {
                    bssid: p.bssid.clone(),
                    ssid: p.ssid.clone(),
                    score: p.score,
                    cvss_severity: cvss,
                    cvss_score: p.score / 10.0,
                    evidence: p.evidence.clone(),
                    first_seen: p.first_seen_str.clone(),
                    last_updated: chrono::Local::now().format("%H:%M:%S").to_string(),
                    alert_count: p.alert_count,
                    verdict: verdict.to_string(),
                    correlation_active: correlated,
                    distinct_sources: distinct,
                    attack_tactic: tactic_for_vector(&vec).to_string(),
                    attack_vector: vec,
                }
            })
            .collect()
    }

    fn prune(&mut self, now: Instant) {
        self.suppressed_until.retain(|_, until| *until > now);
        self.profiles.retain(|_, p| {
            let elapsed = now.duration_since(p.last_update).as_secs_f32();
            let decayed_score = p.score - (elapsed * DECAY_RATE_PER_SEC);
            decayed_score > PRUNE_BELOW
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detector_weights_and_tactic_mapping_cover_eapol_and_rssi() {
        assert!((source_weight_multiplier("eapol_detector") - 1.9).abs() < f32::EPSILON);
        assert!((source_weight_multiplier("rssi_spoof") - 1.5).abs() < f32::EPSILON);
        assert!(tactic_for_vector("eapol_detector").starts_with("T1557.002"));
        assert!(tactic_for_vector("rssi_spoof").starts_with("T1036"));
        assert!(tactic_for_vector("deauth_detector").starts_with("T1498"));
    }

    #[test]
    fn observe_rssi_flags_sudden_jump_after_baseline_only() {
        let mut scorer = ThreatScorer::new();
        let bssid = "AA:BB:CC:11:22:33";
        for rssi in [-62, -61, -63] {
            scorer.observe_rssi(bssid, Some("CorpWiFi"), rssi, 6, Some(6), false);
        }
        assert_eq!(scorer.get_score(bssid), 0.0);

        // Off-channel adjacent bleed (AP on Ch 6, receiver hopped to Ch 8) must never fire.
        scorer.observe_rssi(bssid, Some("CorpWiFi"), -80, 8, Some(6), false);
        assert_eq!(scorer.get_score(bssid), 0.0);

        // Switching rx_channel resets baseline rather than firing across channels.
        for rssi in [-34, -35, -36] {
            scorer.observe_rssi(bssid, Some("CorpWiFi"), rssi, 8, None, false);
        }
        assert_eq!(scorer.get_score(bssid), 0.0);

        // Same-channel 28 dBm jump within 2s after baseline should trigger rssi_spoof (18.0 * 1.5 = 27.0)
        for rssi in [-62, -61, -63] {
            scorer.observe_rssi(bssid, Some("CorpWiFi"), rssi, 6, Some(6), false);
        }
        scorer.observe_rssi(bssid, Some("CorpWiFi"), -34, 6, Some(6), false);
        assert!((scorer.get_score(bssid) - 27.0).abs() < 0.01);

        // Trusted infra BSSID should never trigger rssi_spoof jump alert
        let trusted = "00:11:22:33:44:55";
        for rssi in [-65, -65, -65, -30] {
            scorer.observe_rssi(trusted, Some("CampusAP"), rssi, 1, Some(1), true);
        }
        assert_eq!(scorer.get_score(trusted), 0.0);
    }

    #[test]
    fn composite_alert_count_is_rate_limited_per_bssid() {
        let mut scorer = ThreatScorer::new();
        for _ in 0..10 {
            scorer.add_evidence("11:22:33:44:55:66", Some("TestAP"), "beacon_flood", 25.0, "burst");
        }
        let profiles = scorer.get_all_profiles();
        assert_eq!(profiles.len(), 1);
        assert!(profiles[0].alert_count <= 2, "expected rate-limited alert count, got {}", profiles[0].alert_count);
    }

    #[test]
    fn ignored_device_is_suppressed_and_cleared() {
        let mut scorer = ThreatScorer::new();
        let bssid = "60:BD:2C:C7:0A:D9";
        scorer.add_evidence(bssid, Some("NeighborAP"), "rogue_ap", 25.0, "test");
        assert!(scorer.get_score(bssid) > 0.0);

        scorer.suppress_device(bssid, Duration::from_secs(600));
        assert_eq!(scorer.get_score(bssid), 0.0);

        // Suppressed device ignores new evidence and RSSI jumps.
        scorer.add_evidence(bssid, Some("NeighborAP"), "rogue_ap", 50.0, "repeat");
        for rssi in [-50, -50, -50, -20] {
            scorer.observe_rssi(bssid, Some("NeighborAP"), rssi, 1, Some(1), false);
        }
        assert_eq!(scorer.get_score(bssid), 0.0);

        scorer.unsuppress_device(bssid);
        scorer.add_evidence(bssid, Some("NeighborAP"), "rogue_ap", 25.0, "re-enabled");
        assert!(scorer.get_score(bssid) > 0.0);
    }
}
