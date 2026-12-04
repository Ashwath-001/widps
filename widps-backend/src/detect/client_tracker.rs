use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

const CLIENT_TTL: Duration = Duration::from_secs(30 * 60);
const MAX_CLIENTS: usize = 2048;

pub fn is_randomized_mac(mac: &str) -> bool {
    let first_octet = mac.split(':').next().unwrap_or("00");
    u8::from_str_radix(first_octet, 16)
        .map(|b| (b & 0x02) != 0)
        .unwrap_or(false)
}

pub struct ClientInfo {
    pub probed_ssids: HashSet<String>,
    pub associated_bssid: Option<String>,
    pub first_seen_str: String,
    pub last_seen_str: String,
    pub last_seen: Instant,
    pub last_rssi: Option<i8>,
    pub channel: u8,
    pub frame_count: u64,
    pub deauth_count: u32,
    pub randomized_mac: bool,
}

pub struct ClientTracker {
    clients: HashMap<String, ClientInfo>,
    last_prune: Instant,
}

impl ClientTracker {
    pub fn new() -> Self {
        Self {
            clients: HashMap::new(),
            last_prune: Instant::now(),
        }
    }

    pub fn client_count(&self) -> usize {
        self.clients.len()
    }

    pub fn clients_for_bssid(&self, bssid: &str) -> u32 {
        let upper = bssid.to_ascii_uppercase();
        self.clients
            .values()
            .filter(|c| c.associated_bssid.as_deref() == Some(upper.as_str()))
            .count() as u32
    }

    fn maybe_prune(&mut self, now: Instant) {
        if now.duration_since(self.last_prune) < Duration::from_secs(60) {
            return;
        }
        self.last_prune = now;
        self.clients
            .retain(|_, c| now.duration_since(c.last_seen) < CLIENT_TTL);
        if self.clients.len() > MAX_CLIENTS {
            let mut by_age: Vec<(String, Instant)> = self
                .clients
                .iter()
                .map(|(k, v)| (k.clone(), v.last_seen))
                .collect();
            by_age.sort_by_key(|(_, ts)| *ts);
            let remove_n = self.clients.len() - MAX_CLIENTS;
            for (mac, _) in by_age.into_iter().take(remove_n) {
                self.clients.remove(&mac);
            }
        }
    }

    fn entry(&mut self, mac: &str, channel: u8, rssi: Option<i8>) -> &mut ClientInfo {
        let now = Instant::now();
        self.maybe_prune(now);
        let upper = mac.to_ascii_uppercase();
        let now_str = chrono::Local::now().format("%H:%M:%S").to_string();
        let entry = self.clients.entry(upper.clone()).or_insert_with(|| ClientInfo {
            probed_ssids: HashSet::new(),
            associated_bssid: None,
            first_seen_str: now_str.clone(),
            last_seen_str: now_str.clone(),
            last_seen: now,
            last_rssi: rssi,
            channel,
            frame_count: 0,
            deauth_count: 0,
            randomized_mac: is_randomized_mac(&upper),
        });
        entry.last_seen = now;
        entry.last_seen_str = now_str;
        entry.frame_count += 1;
        if channel > 0 {
            entry.channel = channel;
        }
        if rssi.is_some() {
            entry.last_rssi = rssi;
        }
        entry
    }

    pub fn record_probe(&mut self, client_mac: &str, ssid: &str, channel: u8, rssi: Option<i8>) {
        let c = self.entry(client_mac, channel, rssi);
        if !ssid.is_empty() && ssid != "<hidden>" {
            c.probed_ssids.insert(ssid.to_string());
        }
    }

    pub fn record_association(&mut self, client_mac: &str, bssid: &str, ssid: Option<&str>, channel: u8, rssi: Option<i8>) {
        if client_mac.eq_ignore_ascii_case("FF:FF:FF:FF:FF:FF") || client_mac.eq_ignore_ascii_case(bssid) {
            return;
        }
        let bssid_upper = bssid.to_ascii_uppercase();
        let c = self.entry(client_mac, channel, rssi);
        c.associated_bssid = Some(bssid_upper);
        if let Some(s) = ssid {
            if !s.is_empty() && s != "<hidden>" {
                c.probed_ssids.insert(s.to_string());
            }
        }
    }

    #[allow(dead_code)]
    pub fn record_association_hint(&mut self, client_mac: &str, bssid: &str) {
        self.record_association(client_mac, bssid, None, 0, None);
    }

    pub fn clear(&mut self) {
        self.clients.clear();
    }

    pub fn record_deauth_victim(&mut self, client_mac: &str) -> u32 {
        if client_mac.eq_ignore_ascii_case("FF:FF:FF:FF:FF:FF") {
            return 0;
        }
        let c = self.entry(client_mac, 0, None);
        c.deauth_count += 1;
        c.deauth_count
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ClientSummary {
    pub mac: String,
    pub probed_ssids: Vec<String>,
    pub associated_bssid: Option<String>,
    pub deauth_count: u32,
    pub last_rssi: Option<i8>,
    pub channel: u8,
    pub frame_count: u64,
    pub randomized_mac: bool,
    pub first_seen: String,
    pub last_seen: String,
}

impl ClientTracker {
    pub fn get_all_clients(&self) -> Vec<ClientSummary> {
        let mut out: Vec<ClientSummary> = self
            .clients
            .iter()
            .map(|(mac, info)| {
                let mut ssids: Vec<String> = info.probed_ssids.iter().cloned().collect();
                ssids.sort();
                ClientSummary {
                    mac: mac.clone(),
                    probed_ssids: ssids,
                    associated_bssid: info.associated_bssid.clone(),
                    deauth_count: info.deauth_count,
                    last_rssi: info.last_rssi,
                    channel: info.channel,
                    frame_count: info.frame_count,
                    randomized_mac: info.randomized_mac,
                    first_seen: info.first_seen_str.clone(),
                    last_seen: info.last_seen_str.clone(),
                }
            })
            .collect();
        out.sort_by(|a, b| b.frame_count.cmp(&a.frame_count));
        out
    }
}
