use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::{Arc, Mutex};

#[derive(Debug, Deserialize, Serialize, Default)]
struct WhitelistFile {
    #[serde(default)]
    known_aps: Vec<KnownAp>,
    #[serde(default)]
    trusted_infra: Vec<TrustedInfra>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
struct KnownAp {
    ssid: String,
    bssid: String,
}

/// Campus/enterprise multi-AP rule: trusts any BSSID matching the SSID + allowed OUI prefixes
/// (if non-empty) + optional required security substring (e.g. "Enterprise" or "WPA2").
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct TrustedInfra {
    pub ssid: String,
    #[serde(default)]
    pub oui_prefixes: Vec<String>,
    #[serde(default)]
    pub required_security: Option<String>,
}

pub struct Whitelist {
    trusted: HashMap<String, HashSet<String>>, // ssid -> trusted bssids
    infra_rules: HashMap<String, TrustedInfra>,
    file_path: String,
}

pub type SharedWhitelist = Arc<Mutex<Whitelist>>;

/// Global reference for API access
pub static SHARED_WHITELIST: std::sync::Mutex<Option<SharedWhitelist>> = std::sync::Mutex::new(None);

impl Whitelist {
    pub fn load(path: &str) -> Self {
        let mut trusted: HashMap<String, HashSet<String>> = HashMap::new();
        let mut infra_rules: HashMap<String, TrustedInfra> = HashMap::new();

        match fs::read_to_string(path) {
            Ok(contents) => match toml::from_str::<WhitelistFile>(&contents) {
                Ok(parsed) => {
                    for ap in parsed.known_aps {
                        trusted
                            .entry(ap.ssid)
                            .or_insert_with(HashSet::new)
                            .insert(ap.bssid.to_uppercase());
                    }
                    for mut rule in parsed.trusted_infra {
                        rule.oui_prefixes = rule
                            .oui_prefixes
                            .into_iter()
                            .map(|p| p.trim().to_ascii_uppercase())
                            .filter(|p| !p.is_empty())
                            .collect();
                        infra_rules.insert(rule.ssid.clone(), rule);
                    }
                }
                Err(e) => eprintln!("[whitelist] failed to parse {}: {}", path, e),
            },
            Err(e) => eprintln!(
                "[whitelist] could not read {} ({}). Starting with empty whitelist.",
                path, e
            ),
        }

        Self {
            trusted,
            infra_rules,
            file_path: path.to_string(),
        }
    }

    #[allow(dead_code)]
    pub fn is_trusted(&self, ssid: &str, bssid: &str) -> bool {
        let upper = bssid.to_ascii_uppercase();
        if self
            .trusted
            .get(ssid)
            .map(|set| set.contains(&upper))
            .unwrap_or(false)
        {
            return true;
        }
        if let Some(rule) = self.infra_rules.get(ssid) {
            return rule.oui_prefixes.is_empty()
                || rule.oui_prefixes.iter().any(|p| upper.starts_with(p));
        }
        false
    }

    /// Checks trust including optional required RSN/AKM security string for campus infra SSIDs.
    pub fn is_trusted_with_security(&self, ssid: &str, bssid: &str, security: &str) -> bool {
        let upper = bssid.to_ascii_uppercase();
        if self
            .trusted
            .get(ssid)
            .map(|set| set.contains(&upper))
            .unwrap_or(false)
        {
            return true;
        }
        if let Some(rule) = self.infra_rules.get(ssid) {
            let oui_ok = rule.oui_prefixes.is_empty()
                || rule.oui_prefixes.iter().any(|p| upper.starts_with(p));
            let sec_ok = rule
                .required_security
                .as_deref()
                .map(|req| security.to_ascii_lowercase().contains(&req.to_ascii_lowercase()))
                .unwrap_or(true);
            return oui_ok && sec_ok;
        }
        false
    }

    pub fn has_entries_for(&self, ssid: &str) -> bool {
        self.trusted.contains_key(ssid) || self.infra_rules.contains_key(ssid)
    }

    pub fn has_bssid(&self, bssid: &str) -> bool {
        let upper = bssid.to_ascii_uppercase();
        self.trusted.values().any(|set| set.contains(&upper))
    }

    /// Add a new trusted AP at runtime and persist to disk.
    pub fn add_trusted(&mut self, ssid: &str, bssid: &str) -> bool {
        let bssid_upper = bssid.to_uppercase();
        let set = self.trusted.entry(ssid.to_string()).or_insert_with(HashSet::new);

        if set.contains(&bssid_upper) {
            return false; // already trusted
        }

        set.insert(bssid_upper);
        self.persist();
        true
    }

    /// Remove a trusted AP.
    pub fn remove_trusted(&mut self, ssid: &str, bssid: &str) -> bool {
        let bssid_upper = bssid.to_uppercase();
        if let Some(set) = self.trusted.get_mut(ssid) {
            let removed = set.remove(&bssid_upper);
            if removed {
                if set.is_empty() {
                    self.trusted.remove(ssid);
                }
                self.persist();
            }
            return removed;
        }
        false
    }

    /// Get all trusted APs as a serializable list.
    pub fn get_all(&self) -> Vec<(String, String)> {
        let mut result = Vec::new();
        for (ssid, bssids) in &self.trusted {
            for bssid in bssids {
                result.push((ssid.clone(), bssid.clone()));
            }
        }
        result.sort();
        result
    }

    /// Get all campus/infrastructure multi-AP rules.
    pub fn get_infra_rules(&self) -> Vec<TrustedInfra> {
        let mut rules: Vec<TrustedInfra> = self.infra_rules.values().cloned().collect();
        rules.sort_by(|a, b| a.ssid.cmp(&b.ssid));
        rules
    }

    /// Write current state back to the TOML file.
    fn persist(&self) {
        let entries: Vec<KnownAp> = self
            .get_all()
            .into_iter()
            .map(|(ssid, bssid)| KnownAp { ssid, bssid })
            .collect();
        let infra: Vec<TrustedInfra> = self.infra_rules.values().cloned().collect();

        let file = WhitelistFile {
            known_aps: entries,
            trusted_infra: infra,
        };

        if let Ok(toml_str) = toml::to_string_pretty(&file) {
            let _ = fs::write(&self.file_path, toml_str);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_whitelist_parses_cleanly() {
        let raw_cfg = fs::read_to_string("config/whitelist.toml").expect("config/whitelist.toml must exist");
        let _: WhitelistFile = toml::from_str(&raw_cfg).expect("config/whitelist.toml must parse cleanly");
        let _ = Whitelist::load("config/whitelist.toml");

        let sample = r#"
[[known_aps]]
ssid = "CollegeWiFi"
bssid = "AA:BB:CC:DD:EE:FF"
"#;
        let parsed: WhitelistFile = toml::from_str(sample).unwrap();
        let mut trusted = HashMap::new();
        for ap in parsed.known_aps {
            trusted.entry(ap.ssid).or_insert_with(HashSet::new).insert(ap.bssid.to_uppercase());
        }
        let wl = Whitelist {
            trusted,
            infra_rules: HashMap::new(),
            file_path: String::new(),
        };
        assert!(wl.is_trusted("CollegeWiFi", "aa:bb:cc:dd:ee:ff"));
        assert!(wl.has_bssid("AA:BB:CC:DD:EE:FF"));
    }

    #[test]
    fn infra_rule_enforces_oui_and_security() {
        let raw = r#"
[[trusted_infra]]
ssid = "eduroam"
oui_prefixes = ["00:1A:2B", "AA:BB:CC"]
required_security = "Enterprise"
"#;
        let parsed: WhitelistFile = toml::from_str(raw).unwrap();
        let mut infra_rules = HashMap::new();
        for mut r in parsed.trusted_infra {
            r.oui_prefixes = r.oui_prefixes.into_iter().map(|p| p.to_uppercase()).collect();
            infra_rules.insert(r.ssid.clone(), r);
        }
        let wl = Whitelist {
            trusted: HashMap::new(),
            infra_rules,
            file_path: String::new(),
        };
        assert!(wl.is_trusted_with_security("eduroam", "00:1A:2B:11:22:33", "WPA2-Enterprise"));
        assert!(!wl.is_trusted_with_security("eduroam", "00:1A:2B:11:22:33", "OPEN"));
        assert!(!wl.is_trusted_with_security("eduroam", "DE:AD:BE:EF:00:01", "WPA2-Enterprise"));
    }
}
