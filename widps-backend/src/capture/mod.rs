// Capture: monitor-mode pcap source, channel hopping and 802.11 frame parsing.
pub mod channel_hopper;
pub mod frame;
pub mod ie_parser;
pub mod packet_stats;
pub mod radiotap;
pub mod replay;

use crate::api::legacy::{CaptureMode, RuntimeState};
use pcap::{Active, Capture};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

const CAPTURE_BPF_FILTER: &str = "type mgt or (type data and ether proto 0x888e)";
const MANAGEMENT_ONLY_FILTER: &str = "type mgt";
pub const FRAME_QUEUE_CAPACITY: usize = 4096;
const REOPEN_INTERVAL: Duration = Duration::from_secs(5);

static LAST_OPEN_ERR: Mutex<Option<String>> = Mutex::new(None);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenMonitorError {
    PermissionDenied(String),
    Unavailable(String),
}

fn is_permission_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("cap_net_raw")
        || lower.contains("operation not permitted")
        || lower.contains("permission denied")
        || lower.contains("eperm")
}

/// One frame copied out of libpcap's buffer, with the channel and the kernel capture time.
pub struct CapturedFrame {
    pub data: Vec<u8>,
    pub channel: u8,
    pub ts: f64,
}

/// Attempts to open `iface` for raw 802.11 capture without emitting log lines.
pub fn try_open_monitor(iface: &str) -> Result<Capture<Active>, OpenMonitorError> {
    match Capture::from_device(iface) {
        Ok(builder) => match builder.immediate_mode(true).open() {
            Ok(mut cap) => {
                if cap.filter(CAPTURE_BPF_FILTER, true).is_err() {
                    if let Err(e) = cap.filter(MANAGEMENT_ONLY_FILTER, true) {
                        eprintln!("[capture] Could not apply BPF filter '{}': {} (continuing unfiltered)", MANAGEMENT_ONLY_FILTER, e);
                        crate::log_warn!("capture", "Could not apply BPF filter", "filter" => MANAGEMENT_ONLY_FILTER, "error" => e.to_string());
                    }
                }
                if let Ok(mut last) = LAST_OPEN_ERR.lock() {
                    *last = None;
                }
                Ok(cap)
            }
            Err(e) => {
                let msg = e.to_string();
                if is_permission_error(&msg) {
                    Err(OpenMonitorError::PermissionDenied(msg))
                } else {
                    Err(OpenMonitorError::Unavailable(msg))
                }
            }
        },
        Err(e) => Err(OpenMonitorError::Unavailable(e.to_string())),
    }
}

/// Attempts to open `iface` and logs once per distinct failure state (suppressing repeated poll spam).
pub fn open_monitor_once(iface: &str) -> Result<Capture<Active>, OpenMonitorError> {
    match try_open_monitor(iface) {
        Ok(cap) => Ok(cap),
        Err(err) => {
            let key = match &err {
                OpenMonitorError::PermissionDenied(m) => format!("perm:{}:{}", iface, m),
                OpenMonitorError::Unavailable(m) => format!("unavail:{}:{}", iface, m),
            };
            let should_log = LAST_OPEN_ERR
                .lock()
                .map(|mut last| {
                    if last.as_deref() == Some(&key) {
                        false
                    } else {
                        *last = Some(key);
                        true
                    }
                })
                .unwrap_or(true);

            if should_log {
                match &err {
                    OpenMonitorError::PermissionDenied(msg) => {
                        eprintln!(
                            "[capture] Capture on '{}' requires CAP_NET_RAW ({}). Staying in standby. Fix: sudo setcap cap_net_raw,cap_net_admin=eip <widps-binary>",
                            iface, msg
                        );
                        crate::log_warn!(
                            "capture",
                            "Live capture requires CAP_NET_RAW; sensor staying in standby",
                            "interface" => iface,
                            "hint" => "sudo setcap cap_net_raw,cap_net_admin=eip <widps-binary>",
                            "error" => msg.clone()
                        );
                    }
                    OpenMonitorError::Unavailable(msg) => {
                        eprintln!("[capture] Monitor interface '{}' unavailable: {} (waiting in standby)", iface, msg);
                        crate::log_info!(
                            "capture",
                            "Monitor interface not attached; waiting in standby",
                            "interface" => iface,
                            "detail" => msg.clone()
                        );
                    }
                }
            }
            Err(err)
        }
    }
}

#[allow(dead_code)]
pub fn open_monitor(iface: &str) -> Option<Capture<Active>> {
    open_monitor_once(iface).ok()
}

/// Hands each frame to `tx` without ever blocking; a full queue drops the frame and counts it.
pub fn offer(tx: &SyncSender<CapturedFrame>, frame: CapturedFrame, runtime: &RuntimeState) -> bool {
    match tx.try_send(frame) {
        Ok(()) => {
            runtime.note_enqueued();
            true
        }
        Err(TrySendError::Full(_)) => {
            runtime.note_dropped();
            true
        }
        Err(TrySendError::Disconnected(_)) => false,
    }
}

/// Capture thread: reads frames and queues them. If the adapter fails, reopens it every 2 s.
pub fn run(iface: &str, mut cap: Capture<Active>, tx: SyncSender<CapturedFrame>, channel: Arc<AtomicU8>, runtime: Arc<RuntimeState>) {
    loop {
        match cap.next_packet() {
            Ok(p) => {
                runtime.note_captured();
                let ts = p.header.ts.tv_sec as f64 + p.header.ts.tv_usec as f64 / 1e6;
                let frame = CapturedFrame { data: p.data.to_vec(), channel: channel.load(Ordering::Acquire), ts };
                if !offer(&tx, frame, &runtime) {
                    return;
                }
            }
            Err(pcap::Error::TimeoutExpired) => continue,
            Err(e) => {
                eprintln!("[capture] capture on {} failed: {}; reopening every {:?}", iface, e, REOPEN_INTERVAL);
                crate::log_error!("capture", "Monitor interface capture error, reopening", "interface" => iface, "error" => e.to_string());
                runtime.set_capture_mode(CaptureMode::Error);
                drop(cap);
                cap = loop {
                    std::thread::sleep(REOPEN_INTERVAL);
                    if let Ok(c) = open_monitor_once(iface) {
                        break c;
                    }
                };
                eprintln!("[capture] {} reopened", iface);
                crate::log_info!("capture", "Monitor interface reopened", "interface" => iface);
                runtime.set_capture_mode(CaptureMode::Live);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::sync_channel;

    #[test]
    fn full_queue_drops_and_counts_without_blocking() {
        let rt = RuntimeState::new("wlan1mon");
        let (tx, rx) = sync_channel::<CapturedFrame>(8);
        let start = std::time::Instant::now();
        for i in 0..1000 {
            assert!(offer(&tx, CapturedFrame { data: vec![0; 64], channel: 6, ts: i as f64 }, &rt));
        }
        assert!(start.elapsed() < Duration::from_secs(1), "offer must never block");
        let s = rt.pipeline_stats();
        assert_eq!((s.enqueued, s.dropped), (8, 992));
        assert_eq!(rx.try_iter().count(), 8);
        drop(rx);
        assert!(!offer(&tx, CapturedFrame { data: vec![], channel: 1, ts: 0.0 }, &rt), "a closed queue stops the capture loop");
    }

    #[test]
    fn permission_errors_are_detected_for_clean_standby() {
        assert!(is_permission_error("libpcap error: Attempt to create packet socket failed - CAP_NET_RAW may be required"));
        assert!(is_permission_error("Operation not permitted"));
        assert!(!is_permission_error("No such device"));
    }
}
