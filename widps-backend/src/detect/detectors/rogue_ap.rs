use crate::store::alert::{self, Severity};
use crate::detect::oui::OuiDb;
use crate::detect::whitelist::Whitelist;
use std::collections::HashMap;

#[derive(Debug, Clone)]
struct ApRecord {
    bssid: String,
    rssi: Option<i8>,
    channel: u8,
    security: String,
    vendor: String,
}

pub struct RogueApDetector {
    seen: HashMap<String, HashMap<String, ApRecord>>, // ssid -> bssid -> record
}

impl RogueApDetector {
    pub fn new() -> Self {
        Self { seen: HashMap::new() }
    }

    /// Returns `true` if a Rogue AP / Evil Twin alert was fired for `bssid`.
    pub fn process(
        &mut self,
        ssid: &str,
        bssid: &str,
        channel: u8,
        rssi: Option<i8>,
        security: &str,
        oui_db: &OuiDb,
        whitelist: &Whitelist,
    ) -> bool {
        if ssid.is_empty() || ssid == "<hidden>" {
            return false;
        }

        let vendor = oui_db.lookup(bssid);
        let record = ApRecord {
            bssid: bssid.to_string(),
            rssi,
            channel,
            security: security.to_string(),
            vendor: vendor.clone(),
        };

        let bssid_map = self.seen.entry(ssid.to_string()).or_insert_with(HashMap::new);
        let is_new = !bssid_map.contains_key(bssid);
        bssid_map.insert(bssid.to_string(), record.clone());

        if !is_new {
            return false;
        }

        if whitelist.is_trusted_with_security(ssid, bssid, security) {
            return false;
        }

        let known_ssid_untrusted = whitelist.has_entries_for(ssid);
        if bssid_map.len() <= 1 && !known_ssid_untrusted {
            return false;
        }

        let fmt = |r: &ApRecord| {
            format!(
                "SSID: {} | BSSID: {} | CH: {} | RSSI: {} | Vendor: {} | Sec: {}",
                ssid,
                r.bssid,
                r.channel,
                r.rssi.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
                r.vendor,
                r.security
            )
        };

        let mut lines = vec![fmt(&record)];
        let mut security_mismatch = false;
        let mut downgrade_detected = false;
        let mut open_vs_encrypted = false;
        for (other_bssid, other) in bssid_map.iter() {
            if other_bssid == bssid {
                continue;
            }
            lines.push(fmt(other));
            if other.security != record.security {
                security_mismatch = true;
                if (other.security.contains("SAE") || other.security.contains("pmf=Req"))
                    && (!record.security.contains("SAE") && !record.security.contains("pmf=Req"))
                {
                    downgrade_detected = true;
                }
                if (other.security == "OPEN") != (record.security == "OPEN") {
                    open_vs_encrypted = true;
                }
            }
        }

        let severity = if known_ssid_untrusted || downgrade_detected || open_vs_encrypted {
            Severity::Critical
        } else if security_mismatch {
            Severity::Medium
        } else {
            Severity::Medium
        };

        let mut detail = lines.join("\n");
        if downgrade_detected {
            detail.push_str("\n>> WPA3 / 802.11w PMF downgrade detected between BSSIDs.");
        } else if security_mismatch {
            detail.push_str("\n>> Security (cipher/AKM) differs between BSSIDs - strong Evil Twin indicator.");
        }
        if known_ssid_untrusted {
            detail.push_str("\n>> This SSID has trusted infrastructure/whitelist rules, and this BSSID or its security profile does not match.");
        }

        alert::fire_from(
            "rogue_ap",
            Some(bssid),
            severity,
            "Possible Rogue AP / Evil Twin",
            &detail,
        );
        true
    }
}
