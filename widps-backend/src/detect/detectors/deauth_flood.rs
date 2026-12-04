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

        let should_alert = entry
            .last_alert
            .map(|last| now.duration_since(last) >= ALERT_COOLDOWN)
            .unwrap_or(true);

        if should_alert {
            entry.last_alert = Some(now);
            alert::fire_from(
                "deauth_flood",
                Some(bssid),
                Severity::Critical,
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
