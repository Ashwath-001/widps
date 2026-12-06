use serde::Serialize;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Temporary channel lock used by SOC Recon when dwelling on a target AP channel.
pub struct ChannelPin {
    channel: AtomicU8,
    until_ms: AtomicU64,
}

impl ChannelPin {
    pub fn new() -> Self {
        Self {
            channel: AtomicU8::new(0),
            until_ms: AtomicU64::new(0),
        }
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    /// Pins channel hopping onto `ch` for `duration_ms` (clamped 1s..15s). Returns expiry epoch ms.
    pub fn pin(&self, ch: u8, duration_ms: u64) -> u64 {
        let clamped = duration_ms.clamp(1000, 15_000);
        let until = Self::now_ms().saturating_add(clamped);
        self.channel.store(ch, Ordering::Release);
        self.until_ms.store(until, Ordering::Release);
        until
    }

    pub fn active_channel(&self) -> Option<u8> {
        let until = self.until_ms.load(Ordering::Acquire);
        if until > 0 && Self::now_ms() < until {
            let ch = self.channel.load(Ordering::Acquire);
            if ch > 0 {
                return Some(ch);
            }
        }
        None
    }
}

pub const CHANNELS_24: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
pub const CHANNELS_5_DEFAULT: &[u8] = &[36, 40, 44, 48, 149, 153, 157, 161, 165];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WirelessInterface {
    pub name: String,
    pub mode: String,
    pub mac: String,
    pub state: String,
    pub is_monitor: bool,
}

/// Discovers wireless network interfaces exposed under /sys/class/net/*/wireless.
pub fn list_wireless_interfaces() -> Vec<WirelessInterface> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/net") else { return out };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.join("wireless").exists() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let mac = fs::read_to_string(path.join("address"))
            .unwrap_or_default()
            .trim()
            .to_ascii_uppercase();
        let state = fs::read_to_string(path.join("operstate"))
            .unwrap_or_else(|_| "unknown".into())
            .trim()
            .to_string();
        let mode = iw_dev_type(&name).unwrap_or_else(|| {
            if name.ends_with("mon") { "monitor".into() } else { "managed".into() }
        });
        let is_monitor = mode.eq_ignore_ascii_case("monitor");
        out.push(WirelessInterface { name, mode, mac, state, is_monitor });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn iw_dev_type(iface: &str) -> Option<String> {
    let output = Command::new("iw").args(["dev", iface, "info"]).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("type ") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

/// Queries `iw phy <phy> channels` for enabled 2.4 GHz and 5 GHz channels; falls back safely.
pub fn discover_channels(iface: &str) -> (Vec<u8>, Vec<u8>) {
    let mut ch24 = Vec::new();
    let mut ch5 = Vec::new();
    let phy_path = format!("/sys/class/net/{}/phy80211/name", iface);
    if let Ok(phy) = fs::read_to_string(phy_path) {
        let phy = phy.trim();
        if !phy.is_empty() {
            if let Ok(out) = Command::new("iw").args(["phy", phy, "channels"]).output() {
                if out.status.success() {
                    let text = String::from_utf8_lossy(&out.stdout);
                    parse_iw_channels(&text, &mut ch24, &mut ch5);
                }
            }
        }
    }
    if ch24.is_empty() {
        ch24 = CHANNELS_24.to_vec();
    }
    if ch5.is_empty() {
        ch5 = CHANNELS_5_DEFAULT.to_vec();
    }
    (ch24, ch5)
}

fn parse_iw_channels(text: &str, ch24: &mut Vec<u8>, ch5: &mut Vec<u8>) {
    for line in text.lines() {
        let t = line.trim();
        if !t.starts_with("* ") || t.contains("(disabled)") {
            continue;
        }
        let Some(open) = t.find('[') else { continue };
        let Some(close) = t[open..].find(']') else { continue };
        let Ok(ch) = t[open + 1..open + close].trim().parse::<u8>() else { continue };
        if (1..=14).contains(&ch) && !ch24.contains(&ch) {
            ch24.push(ch);
        } else if ch >= 36 && !ch5.contains(&ch) {
            ch5.push(ch);
        }
    }
}

pub fn spawn(
    iface: String,
    current_channel: Arc<AtomicU8>,
    hop_interval_ms: Arc<AtomicU32>,
    hopping_enabled: Arc<AtomicBool>,
    band_mode: Arc<AtomicU8>,
    channel_pin: Arc<ChannelPin>,
) {
    thread::spawn(move || {
        let (ch24, ch5) = discover_channels(&iface);
        let mut idx: usize = 0;
        loop {
            let interval = Duration::from_millis(hop_interval_ms.load(Ordering::Acquire).clamp(100, 5000) as u64);
            if let Some(pin_ch) = channel_pin.active_channel() {
                if Path::new(&format!("/sys/class/net/{}", iface)).exists() {
                    if current_channel.load(Ordering::Acquire) != pin_ch {
                        set_channel(&iface, pin_ch);
                        current_channel.store(pin_ch, Ordering::Release);
                    }
                }
                thread::sleep(Duration::from_millis(250));
                continue;
            }
            if !hopping_enabled.load(Ordering::Acquire) {
                thread::sleep(interval);
                continue;
            }
            let mode = band_mode.load(Ordering::Acquire);
            let pool: Vec<u8> = match mode {
                1 => ch5.clone(),
                2 => ch24.iter().copied().chain(ch5.iter().copied()).collect(),
                _ => ch24.clone(),
            };
            if !pool.is_empty() {
                let ch = pool[idx % pool.len()];
                idx = idx.wrapping_add(1);
                if Path::new(&format!("/sys/class/net/{}", iface)).exists() {
                    set_channel(&iface, ch);
                    current_channel.store(ch, Ordering::Release);
                }
            }
            thread::sleep(interval);
        }
    });
}

fn set_channel(iface: &str, channel: u8) {
    let _ = Command::new("iw")
        .args(["dev", iface, "set", "channel", &channel.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_iw_channels_and_skips_disabled() {
        let sample = "\
\t\t\t* 2412 MHz [1] (20.0 dBm)
\t\t\t* 2437 MHz [6] (20.0 dBm)
\t\t\t* 2484 MHz [14] (disabled)
\t\t\t* 5180 MHz [36] (20.0 dBm)
\t\t\t* 5260 MHz [52] (disabled)
\t\t\t* 5745 MHz [149] (20.0 dBm)";
        let (mut c24, mut c5) = (Vec::new(), Vec::new());
        parse_iw_channels(sample, &mut c24, &mut c5);
        assert_eq!(c24, vec![1, 6]);
        assert_eq!(c5, vec![36, 149]);
    }
}
