use crate::store::alert::{self, Severity};
use std::collections::HashMap;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(5);
const THRESHOLD: u32 = 20;
const ALERT_COOLDOWN: Duration = Duration::from_secs(15);
const MIN_UNIQUE_SOURCES: usize = 3;
const SINGLE_SOURCE_THRESHOLD: u32 = THRESHOLD * 3;

pub struct AuthFloodDetector {
    targets: HashMap<String, TargetState>,
}

struct TargetState {
    count: u32,
    window_start: Instant,
    last_alert: Option<Instant>,
    unique_sources: Vec<String>,
}

impl AuthFloodDetector {
    pub fn new() -> Self {
        Self { targets: HashMap::new() }
    }

    pub fn process(&mut self, target_bssid: &str, source_mac: &str) -> bool {
        let now = Instant::now();
        let state = self.targets.entry(target_bssid.to_string()).or_insert_with(|| TargetState {
            count: 0,
            window_start: now,
            last_alert: None,
            unique_sources: Vec::new(),
        });

        if now.duration_since(state.window_start) > WINDOW {
            state.count = 0;
            state.window_start = now;
            state.unique_sources.clear();
        }

        state.count += 1;
        if !state.unique_sources.contains(&source_mac.to_string()) {
            state.unique_sources.push(source_mac.to_string());
        }

        // Flood tools randomise the source MAC, so a real flood shows many sources. One or two
        // sources hitting the threshold is a client retrying; it needs 3x the volume to count.
        let enough_sources = state.unique_sources.len() >= MIN_UNIQUE_SOURCES;
        if state.count >= THRESHOLD && (enough_sources || state.count >= SINGLE_SOURCE_THRESHOLD) {
            let should_alert = match state.last_alert {
                None => true,
                Some(last) => now.duration_since(last) > ALERT_COOLDOWN,
            };

            if should_alert {
                state.last_alert = Some(now);
                alert::fire_from("auth_flood", Some(&*target_bssid), 
                    Severity::High,
                    "Authentication / Association Flood",
                    &format!(
                        "{} auth/assoc frames targeting BSSID {} within {:?} from {} unique sources. \
                         DoS attack against AP association table.",
                        state.count, target_bssid, WINDOW, state.unique_sources.len()
                    ),
                );
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_retrying_client_does_not_trigger() {
        let mut d = AuthFloodDetector::new();
        let fired = (0..40).any(|_| d.process("AP:01", "CLIENT:01"));
        assert!(!fired);
    }

    #[test]
    fn many_sources_trigger_at_threshold() {
        let mut d = AuthFloodDetector::new();
        let fired = (0..THRESHOLD).any(|i| d.process("AP:02", &format!("SRC:{}", i)));
        assert!(fired);
    }

    #[test]
    fn single_source_at_triple_volume_still_triggers() {
        let mut d = AuthFloodDetector::new();
        let fired = (0..SINGLE_SOURCE_THRESHOLD).any(|_| d.process("AP:03", "CLIENT:03"));
        assert!(fired);
    }
}
