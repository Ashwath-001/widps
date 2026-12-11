use crate::store::alert::{self, Severity};
use crate::capture::frame::FrameType;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(5);
#[allow(dead_code)]
const UNICAST_THRESHOLD: u32 = 12;
const BROADCAST_THRESHOLD: u32 = 6;
const ALERT_COOLDOWN: Duration = Duration::from_secs(10);

struct FloodState {
    count: u32,
    broadcast_count: u32,
    window_start: Instant,
    last_alert: Option<Instant>,
    last_rank: u8,
}

fn severity_rank(s: &Severity) -> u8 {
    match s {
<<<<<<< Updated upstream
        Severity::Low => 0,
=======
>>>>>>> Stashed changes
        Severity::Medium => 1,
        Severity::High => 2,
        Severity::Critical => 3,
    }
}

/// Broadcast deauths or sustained volume are Critical. A unicast burst only just over the
/// threshold also matches ordinary AP behaviour (client kicks, band steering), so it is Medium.
fn flood_severity(count: u32, broadcast_count: u32, u_thresh: u32, b_thresh: u32) -> Severity {
    if broadcast_count >= b_thresh || count >= u_thresh.saturating_mul(3) {
        Severity::Critical
    } else if count >= u_thresh.saturating_mul(3) / 2 {
        Severity::High
    } else {
        Severity::Medium
    }
}

pub struct DeauthFloodDetector {
    counts: HashMap<String, FloodState>,
}

impl DeauthFloodDetector {
    pub fn new() -> Self {
        Self { counts: HashMap::new() }
    }

    /// Processes a Deauth/Disassoc frame using the default flood thresholds.
    #[allow(dead_code)]
    pub fn process(&mut self, frame_type: FrameType, bssid: &str, victim: &str, reason_code: u16) -> bool {
        self.process_with_threshold(frame_type, bssid, victim, reason_code, UNICAST_THRESHOLD)
    }

    /// Processes a Deauth/Disassoc frame with a configurable per-5s threshold.
    /// Single client disconnects/roaming frames return `false`.
    pub fn process_with_threshold(
        &mut self,
        frame_type: FrameType,
        bssid: &str,
        victim: &str,
        reason_code: u16,
        unicast_threshold: u32,
    ) -> bool {
        if !matches!(frame_type, FrameType::Deauth | FrameType::Disassoc) {
            return false;
        }

        let u_thresh = unicast_threshold.clamp(3, 200);
        let b_thresh = (u_thresh / 2).max(BROADCAST_THRESHOLD.min(u_thresh).max(3));

        let now = Instant::now();
        let entry = self.counts.entry(bssid.to_string()).or_insert_with(|| FloodState {
            count: 0,
            broadcast_count: 0,
            window_start: now,
            last_alert: None,
            last_rank: 0,
        });

        if now.duration_since(entry.window_start) > WINDOW {
            entry.count = 0;
            entry.broadcast_count = 0;
            entry.window_start = now;
        }

        entry.count += 1;
        let is_broadcast = victim.eq_ignore_ascii_case("FF:FF:FF:FF:FF:FF");
        if is_broadcast {
            entry.broadcast_count += 1;
        }

        let triggered = entry.broadcast_count >= b_thresh || entry.count >= u_thresh;
        if !triggered {
            return false;
        }

        let severity = flood_severity(entry.count, entry.broadcast_count, u_thresh, b_thresh);
        let rank = severity_rank(&severity);
        let cooled_down = entry
            .last_alert
            .map(|last| now.duration_since(last) >= ALERT_COOLDOWN)
            .unwrap_or(true);
        // A burst that grows into a flood escalates immediately instead of waiting out the cooldown.
        let should_alert = cooled_down || rank > entry.last_rank;

        if should_alert {
            entry.last_alert = Some(now);
            entry.last_rank = rank;
            alert::fire_from(
                "deauth_flood",
                Some(bssid),
                severity,
                "Deauthentication Flood Detected",
                &format!(
                    "{} deauth/disassoc frames ({} broadcast) from BSSID {} within {:?} (latest target: {}, reason: {})",
                    entry.count, entry.broadcast_count, bssid, WINDOW, victim, reason_code
                ),
            );
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_tiers() {
        assert!(matches!(flood_severity(12, 0, 12, 6), Severity::Medium));
        assert!(matches!(flood_severity(17, 0, 12, 6), Severity::Medium));
        assert!(matches!(flood_severity(18, 0, 12, 6), Severity::High));
        assert!(matches!(flood_severity(36, 0, 12, 6), Severity::Critical));
        assert!(matches!(flood_severity(8, 6, 12, 6), Severity::Critical));
    }

    #[test]
    fn growing_burst_escalates_and_does_not_repeat_at_same_level() {
        let mut d = DeauthFloodDetector::new();
        let fired: Vec<bool> = (0..40).map(|_| d.process(FrameType::Deauth, "AP:09", "CLIENT:09", 7)).collect();
        // Medium at 12, High at 18, Critical at 36; nothing in between.
        assert_eq!(fired.iter().filter(|f| **f).count(), 3);
    }

    #[test]
    fn unicast_burst_at_threshold_still_detected() {
        let mut d = DeauthFloodDetector::new();
        let fired = (0..12).any(|_| d.process(FrameType::Deauth, "AP:01", "CLIENT:01", 6));
        assert!(fired);
    }
}
