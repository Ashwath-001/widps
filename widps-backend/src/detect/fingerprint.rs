use std::collections::HashMap;
use std::time::{Duration, Instant};

const REQUIRED_CONFIRMATIONS: u32 = 3;
const MISMATCH_COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq)]
pub struct DeviceFingerprint {
    pub supported_rates: Vec<u8>,
    pub extended_rates: Vec<u8>,
    pub ht_capabilities: Option<u16>,
    pub country_code: Option<String>,
    pub has_wmm: bool,
    pub has_wps: bool,
    pub truncated: bool,
}

impl DeviceFingerprint {
    pub fn hash(&self) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        for &r in &self.supported_rates {
            h ^= r as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        for &r in &self.extended_rates {
            h ^= r as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        if let Some(ht) = self.ht_capabilities {
            h ^= ht as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        if let Some(ref cc) = self.country_code {
            for b in cc.bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
        }
        h ^= self.has_wmm as u64;
        h = h.wrapping_mul(0x100000001b3);
        h ^= self.has_wps as u64;
        h = h.wrapping_mul(0x100000001b3);
        h
    }
}

pub fn extract_fingerprint(data: &[u8], ie_start: usize) -> DeviceFingerprint {
    let mut supported_rates = Vec::new();
    let mut extended_rates = Vec::new();
    let mut ht_capabilities = None;
    let mut country_code = None;
    let mut has_wmm = false;
    let mut has_wps = false;
    let mut truncated = ie_start >= data.len();

    let mut pos = ie_start;
    while pos < data.len() {
        if pos + 2 > data.len() {
            truncated = true;
            break;
        }
        let tag = data[pos];
        let len = data[pos + 1] as usize;
        if pos + 2 + len > data.len() {
            truncated = true;
            break;
        }
        let body = &data[pos + 2..pos + 2 + len];

        match tag {
            1 => supported_rates = body.to_vec(),
            7 => {
                if len >= 2 {
                    country_code = Some(String::from_utf8_lossy(&body[0..2]).to_string());
                }
            }
            45 => {
                if len >= 2 {
                    ht_capabilities = Some(u16::from_le_bytes([body[0], body[1]]));
                }
            }
            50 => extended_rates = body.to_vec(),
            221 => {
                if len >= 4 {
                    if body[0..3] == [0x00, 0x50, 0xF2] && body[3] == 0x02 {
                        has_wmm = true;
                    }
                    if body[0..3] == [0x00, 0x50, 0xF2] && body[3] == 0x04 {
                        has_wps = true;
                    }
                }
            }
            _ => {}
        }

        pos += 2 + len;
    }

    DeviceFingerprint {
        supported_rates,
        extended_rates,
        ht_capabilities,
        country_code,
        has_wmm,
        has_wps,
        truncated,
    }
}

struct FingerprintEntry {
    baseline_hash: u64,
    pending_hash: Option<(u64, u32)>,
    last_alert: Option<Instant>,
}

pub struct FingerprintStore {
    fingerprints: HashMap<String, FingerprintEntry>,
}

impl FingerprintStore {
    pub fn new() -> Self {
        Self { fingerprints: HashMap::new() }
    }

    /// Requires repeated consistent mismatches and enforces cooldown so weak/noisy beacons never flood alerts.
    pub fn check_and_store(&mut self, bssid: &str, fingerprint: &DeviceFingerprint) -> Option<FingerprintMismatch> {
        if fingerprint.truncated {
            return None;
        }
        let new_hash = fingerprint.hash();
        let now = Instant::now();

        let Some(entry) = self.fingerprints.get_mut(bssid) else {
            self.fingerprints.insert(
                bssid.to_string(),
                FingerprintEntry {
                    baseline_hash: new_hash,
                    pending_hash: None,
                    last_alert: None,
                },
            );
            return None;
        };

        if entry.baseline_hash == new_hash {
            entry.pending_hash = None;
            return None;
        }

        let count = match entry.pending_hash {
            Some((h, c)) if h == new_hash => c + 1,
            _ => 1,
        };
        entry.pending_hash = Some((new_hash, count));

        if count < REQUIRED_CONFIRMATIONS {
            return None;
        }

        let old_hash = entry.baseline_hash;
        entry.baseline_hash = new_hash;
        entry.pending_hash = None;

        if entry.last_alert.is_some_and(|t| now.duration_since(t) < MISMATCH_COOLDOWN) {
            return None;
        }
        entry.last_alert = Some(now);

        Some(FingerprintMismatch {
            bssid: bssid.to_string(),
            old_hash,
            new_hash,
        })
    }
}

pub struct FingerprintMismatch {
    pub bssid: String,
    pub old_hash: u64,
    pub new_hash: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn beacon_ies(rates: &[u8], wmm: bool) -> DeviceFingerprint {
        DeviceFingerprint {
            supported_rates: rates.to_vec(),
            extended_rates: vec![],
            ht_capabilities: Some(0x11ef),
            country_code: Some("IN".into()),
            has_wmm: wmm,
            has_wps: false,
            truncated: false,
        }
    }

    #[test]
    fn ignores_truncated_and_single_corrupt_frames() {
        let mut store = FingerprintStore::new();
        let base = beacon_ies(&[0x82, 0x84], true);
        let alt = beacon_ies(&[0x82, 0x84, 0x8b], false);
        let mut trunc = alt.clone();
        trunc.truncated = true;

        assert!(store.check_and_store("AA:BB:CC:DD:EE:FF", &base).is_none());
        assert!(store.check_and_store("AA:BB:CC:DD:EE:FF", &trunc).is_none());
        assert!(store.check_and_store("AA:BB:CC:DD:EE:FF", &alt).is_none());
        assert!(store.check_and_store("AA:BB:CC:DD:EE:FF", &base).is_none());
    }

    #[test]
    fn confirms_consistent_change_once_and_updates_baseline() {
        let mut store = FingerprintStore::new();
        let base = beacon_ies(&[0x82, 0x84], true);
        let swapped = beacon_ies(&[0x0c, 0x12], false);

        assert!(store.check_and_store("AA:BB:CC:DD:EE:FF", &base).is_none());
        assert!(store.check_and_store("AA:BB:CC:DD:EE:FF", &swapped).is_none());
        assert!(store.check_and_store("AA:BB:CC:DD:EE:FF", &swapped).is_none());
        assert!(store.check_and_store("AA:BB:CC:DD:EE:FF", &swapped).is_some());
        assert!(store.check_and_store("AA:BB:CC:DD:EE:FF", &swapped).is_none());
    }
}
