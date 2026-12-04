use crate::store::alert::{self, Severity};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(10);
const M3_REPLAY_THRESHOLD: usize = 3; // Repeated M3 key messages strongly indicate KRACK-style key reinstallation
const M1_BURST_THRESHOLD: usize = 10; // High M1 burst to one BSSID suggests PMKID harvesting / handshake flood
const ALERT_COOLDOWN: Duration = Duration::from_secs(15);

#[derive(Default)]
struct EapolState {
    m1_times: VecDeque<Instant>,
    m3_times: VecDeque<Instant>,
    last_alert: Option<Instant>,
}

pub struct EapolDetector {
    flows: HashMap<(String, String), EapolState>, // (bssid, peer) -> state
}

impl EapolDetector {
    pub fn new() -> Self {
        Self { flows: HashMap::new() }
    }

    /// Processes an EAPOL-Key handshake frame (M1..M4). Returns `true` if a KRACK replay or PMKID flood alert fired.
    pub fn process(&mut self, bssid: &str, src: &str, dst: &str, message_num: u8, retry: bool) -> bool {
        let now = Instant::now();
        let peer = if src.eq_ignore_ascii_case(bssid) { dst } else { src };
        let key = (bssid.to_ascii_uppercase(), peer.to_ascii_uppercase());
        let state = self.flows.entry(key).or_default();

        while state.m1_times.front().is_some_and(|t| now.duration_since(*t) > WINDOW) {
            state.m1_times.pop_front();
        }
        while state.m3_times.front().is_some_and(|t| now.duration_since(*t) > WINDOW) {
            state.m3_times.pop_front();
        }

        if message_num == 1 {
            state.m1_times.push_back(now);
        } else if message_num == 3 {
            state.m3_times.push_back(now);
        }

        let krack_replay = state.m3_times.len() >= M3_REPLAY_THRESHOLD;
        let pmkid_flood = state.m1_times.len() >= M1_BURST_THRESHOLD;
        if !krack_replay && !pmkid_flood {
            return false;
        }

        let can_alert = state
            .last_alert
            .map(|t| now.duration_since(t) >= ALERT_COOLDOWN)
            .unwrap_or(true);
        if !can_alert {
            return false;
        }
        state.last_alert = Some(now);

        if krack_replay {
            alert::fire_from(
                "eapol_detector",
                Some(bssid),
                Severity::Critical,
                "Possible KRACK / EAPOL M3 Key Reinstallation",
                &format!(
                    "{} EAPOL M3 handshake frames within {:?} between BSSID {} and client {} (802.11 retry={}).",
                    state.m3_times.len(),
                    WINDOW,
                    bssid,
                    peer,
                    retry
                ),
            );
        } else {
            alert::fire_from(
                "eapol_detector",
                Some(bssid),
                Severity::High,
                "EAPOL Handshake / PMKID Harvesting Flood",
                &format!(
                    "{} EAPOL M1 key frames within {:?} involving BSSID {} and client {}.",
                    state.m1_times.len(),
                    WINDOW,
                    bssid,
                    peer
                ),
            );
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_repeated_m3_as_krack_replay() {
        crate::store::audit::init_for_tests();
        let mut d = EapolDetector::new();
        assert!(!d.process("AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66", 3, false));
        assert!(!d.process("AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66", 3, true));
        assert!(d.process("AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66", 3, true));
    }
}
