use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::net::{IpAddr, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebhookConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_min_sev")]
    pub min_severity: String, // "Critical" | "High" | "Medium"
    #[serde(default)]
    pub secret: String,
}

fn default_min_sev() -> String {
    "Critical".to_string()
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            min_severity: default_min_sev(),
            secret: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WebhookPublicView {
    pub enabled: bool,
    pub url: String,
    pub min_severity: String,
    pub has_secret: bool,
}

impl WebhookConfig {
    pub fn to_public(&self) -> WebhookPublicView {
        WebhookPublicView {
            enabled: self.enabled,
            url: self.url.clone(),
            min_severity: self.min_severity.clone(),
            has_secret: !self.secret.is_empty(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WebhookEvent {
    pub event: &'static str,
    pub timestamp: String,
    pub detector: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
}

pub fn severity_rank(s: &str) -> u8 {
    match s {
        "Critical" => 3,
        "High" => 2,
        "Medium" => 1,
        _ => 0,
    }
}

pub fn severity_meets_min(sev: &str, min_sev: &str) -> bool {
    severity_rank(sev) >= severity_rank(min_sev)
}

fn parse_host_port(url: &str) -> Result<(String, u16, bool), String> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("webhook URL must start with https:// or http://".into());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("webhook URL must contain a valid host without embedded credentials".into());
    }
    let default_port = if is_https { 443 } else { 80 };
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ip6, tail)) = after_open.split_once(']') else {
            return Err("invalid IPv6 bracket notation in webhook URL".into());
        };
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| "invalid port in webhook URL")?
        } else {
            return Err("invalid authority in webhook URL".into());
        };
        Ok((ip6.to_ascii_lowercase(), port, is_https))
    } else if let Some((h, p)) = authority.split_once(':') {
        let port = p.parse::<u16>().map_err(|_| "invalid port in webhook URL")?;
        Ok((h.to_ascii_lowercase(), port, is_https))
    } else {
        Ok((authority.to_ascii_lowercase(), default_port, is_https))
    }
}

fn is_blocked_ip(ip: IpAddr, allow_local: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (v4.is_loopback() && !allow_local)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let link_local = (segs[0] & 0xffc0) == 0xfe80;
            let aws_meta = segs[0] == 0xfd00 && segs[1] == 0x0ec2;
            v6.is_unspecified()
                || link_local
                || aws_meta
                || v6.is_multicast()
                || (v6.is_loopback() && !allow_local)
        }
    }
}

pub fn validate_webhook_url(raw: &str) -> Result<String, String> {
    let url = raw.trim();
    if url.is_empty() {
        return Ok(String::new());
    }
    if url.len() > 512 || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("webhook URL must be at most 512 printable non-space characters".into());
    }
    let (host, _port, _is_https) = parse_host_port(url)?;
    if host.is_empty()
        || host.contains("metadata.google.internal")
        || host.ends_with(".local")
        || host.bytes().all(|b| b.is_ascii_digit())
        || host.starts_with("0x")
    {
        return Err("webhook host is invalid or points to a blocked internal/metadata name".into());
    }
    let allow_local = std::env::var("WIDPS_ALLOW_LOCAL_WEBHOOK").as_deref() == Ok("1");
    if (host == "localhost" || host.ends_with(".localhost")) && !allow_local {
        return Err("loopback webhook hosts require WIDPS_ALLOW_LOCAL_WEBHOOK=1".into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_blocked_ip(ip, allow_local) {
            return Err("webhook IP is blocked (loopback/link-local/unspecified/metadata)".into());
        }
    }
    Ok(url.to_string())
}

pub fn sign_payload(secret: &str, body: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(body.as_bytes());
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

pub type SharedWebhookConfig = Arc<Mutex<WebhookConfig>>;

#[derive(Clone)]
pub struct WebhookDispatcher {
    tx: SyncSender<WebhookEvent>,
    pub config: SharedWebhookConfig,
}

impl WebhookDispatcher {
    pub fn spawn(initial: WebhookConfig) -> Self {
        let cfg = Arc::new(Mutex::new(initial));
        let cfg_worker = Arc::clone(&cfg);
        let (tx, rx) = sync_channel::<WebhookEvent>(128);
        let _ = std::thread::Builder::new()
            .name("widps-webhook".into())
            .spawn(move || {
                for ev in rx {
                    let snapshot = cfg_worker.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    if !snapshot.enabled || snapshot.url.is_empty() {
                        continue;
                    }
                    if !severity_meets_min(&ev.severity, &snapshot.min_severity) {
                        continue;
                    }
                    if let Err(e) = deliver_once(&snapshot, &ev) {
                        crate::log_warn!("webhook", "Webhook delivery failed", "url" => snapshot.url, "error" => e);
                    }
                }
            });
        Self { tx, config: cfg }
    }

    pub fn enqueue(&self, ev: WebhookEvent) {
        if let Err(TrySendError::Full(_)) = self.tx.try_send(ev) {
            eprintln!("[webhook] queue full, dropping event");
            crate::log_warn!("webhook", "Webhook dispatch queue full, dropping event");
        }
    }
}

pub fn deliver_once(cfg: &WebhookConfig, ev: &WebhookEvent) -> Result<(), String> {
    let valid_url = validate_webhook_url(&cfg.url)?;
    if valid_url.is_empty() {
        return Err("webhook URL is empty".into());
    }
    let (host, port, _) = parse_host_port(&valid_url)?;
    let allow_local = std::env::var("WIDPS_ALLOW_LOCAL_WEBHOOK").as_deref() == Ok("1");
    let addrs: Vec<_> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed: {}", e))?
        .collect();
    if addrs.is_empty() {
        return Err("webhook hostname resolved to no addresses".into());
    }
    for addr in &addrs {
        if is_blocked_ip(addr.ip(), allow_local) {
            return Err(format!("webhook resolved to blocked address {}", addr.ip()));
        }
    }
    let pinned_ip = addrs[0].ip();

    let body = serde_json::to_string(ev).map_err(|e| e.to_string())?;
    let mut args = vec![
        "-sS".to_string(),
        "-f".to_string(),
        "--proto".to_string(),
        "=http,https".to_string(),
        "--max-redirs".to_string(),
        "0".to_string(),
        "--noproxy".to_string(),
        "*".to_string(),
        "--resolve".to_string(),
        format!("{}:{}:{}", host, port, pinned_ip),
        "-m".to_string(),
        "5".to_string(),
        "-X".to_string(),
        "POST".to_string(),
        "-H".to_string(),
        "Content-Type: application/json".to_string(),
    ];
    if !cfg.secret.is_empty() {
        args.push("-H".to_string());
        args.push(format!("X-WIDPS-Signature: {}", sign_payload(&cfg.secret, &body)));
    }
    args.push("-d".to_string());
    args.push(body);
    args.push(valid_url);

    let output = Command::new("curl")
        .args(&args)
        .stdout(Stdio::null())
        .output()
        .map_err(|e| format!("failed to invoke curl: {}", e))?;
    if output.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(if err.is_empty() { format!("curl exited {}", output.status) } else { err })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_urls_and_blocks_metadata_endpoints() {
        assert!(validate_webhook_url("").is_ok());
        assert!(validate_webhook_url("https://hooks.slack.com/services/T0/B0/XYZ").is_ok());
        assert!(validate_webhook_url("http://192.168.1.50:9000/widps").is_ok());
        assert!(validate_webhook_url("file:///etc/passwd").is_err());
        assert!(validate_webhook_url("https://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_webhook_url("https://127.0.0.1:8787/api/webhook").is_err());
        assert!(validate_webhook_url("http://localhost:8080/hook").is_err());
        assert!(validate_webhook_url("http://[::1]:8080/hook").is_err());
        assert!(validate_webhook_url("http://2130706433/hook").is_err());
        assert!(validate_webhook_url("https://user:pass@example.com/hook").is_err());
    }

    #[test]
    fn severity_threshold_and_hmac_work() {
        assert!(severity_meets_min("Critical", "High"));
        assert!(severity_meets_min("High", "High"));
        assert!(!severity_meets_min("Medium", "High"));
        let sig = sign_payload("topsecret", r#"{"hello":"world"}"#);
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);
    }
}
