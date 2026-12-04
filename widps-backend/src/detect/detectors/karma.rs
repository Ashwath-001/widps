use crate::store::alert::{self, Severity};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

const DISTINCT_SSID_THRESHOLD: usize = 5;
const ALERT_COOLDOWN: Duration = Duration::from_secs(15);

pub struct KarmaDetector {
    known_ssids: HashSet<String>,
    responses_by_bssid: HashMap<String, HashSet<String>>,
    last_alert: HashMap<String, Instant>,
}

impl KarmaDetector {
    pub fn new() -> Self {
        Self {
            known_ssids: HashSet::new(),
            responses_by_bssid: HashMap::new(),
            last_alert: HashMap::new(),
        }
    }

    pub fn register_beacon_ssid(&mut self, ssid: &str) {
        if !ssid.is_empty() && ssid != "<hidden>" {
            self.known_ssids.insert(ssid.to_string());
        }
    }

    /// Tracks ProbeResponses for unadvertised SSIDs; returns `true` if a Karma attack alert fires.
    /// Single probe responses received before a beacon (common while channel hopping) do not alert.
    pub fn process_probe_response(&mut self, ssid: &str, bssid: &str, _client_mac: &str) -> bool {
        if ssid.is_empty() || ssid == "<hidden>" || self.known_ssids.contains(ssid) {
            return false;
        }

        let set = self
            .responses_by_bssid
            .entry(bssid.to_string())
            .or_insert_with(HashSet::new);
        set.insert(ssid.to_string());

        if set.len() >= DISTINCT_SSID_THRESHOLD {
            let now = Instant::now();
            let should_alert = self
                .last_alert
                .get(bssid)
                .map(|last| now.duration_since(*last) >= ALERT_COOLDOWN)
                .unwrap_or(true);
            if should_alert {
                self.last_alert.insert(bssid.to_string(), now);
                alert::fire_from(
                    "karma",
                    Some(bssid),
                    Severity::High,
                    "Possible Wi-Fi Pineapple / Karma AP",
                    &format!(
                        "BSSID {} answered probes for {} distinct unadvertised SSIDs — typical of a Karma/MANA rogue AP.",
                        bssid,
                        set.len()
                    ),
                );
                return true;
            }
        }
        false
    }

    pub fn flush_pending(&mut self) {
        // Channel hopping frequently observes a legitimate AP's ProbeResponse before its Beacon;
        // single unadvertised probe responses are no longer treated as Karma alerts.
    }
}
