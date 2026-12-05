use crate::api::legacy::{CaptureMode, RuntimeState};
use crate::capture::{offer, CapturedFrame};
use pcap::Capture;
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::Arc;
use std::time::Duration;

pub fn open_pcap_file(path: &str) -> Option<Capture<pcap::Offline>> {
    if !Path::new(path).exists() {
        eprintln!("[replay] File not found: {}", path);
        return None;
    }

    match Capture::from_file(path) {
        Ok(cap) => {
            println!("[replay] Opened pcap: {}", path);
            Some(cap)
        }
        Err(e) => {
            eprintln!("[replay] Failed to open {}: {}", path, e);
            None
        }
    }
}

/// Streams packets from an offline PCAP trace through the live detection pipeline.
pub fn run_pcap_file(
    path: &str,
    loop_replay: bool,
    tx: SyncSender<CapturedFrame>,
    channel: Arc<AtomicU8>,
    runtime: Arc<RuntimeState>,
) {
    loop {
        let Some(mut cap) = open_pcap_file(path) else {
            runtime.set_capture_mode(CaptureMode::Error);
            return;
        };
        runtime.set_capture_mode(CaptureMode::Live);
        let mut prev_ts: Option<f64> = None;

        while let Ok(p) = cap.next_packet() {
            runtime.note_captured();
            let ts = p.header.ts.tv_sec as f64 + p.header.ts.tv_usec as f64 / 1e6;
            if let Some(prev) = prev_ts {
                let delta = (ts - prev).clamp(0.0, 0.25);
                if delta > 0.0005 {
                    std::thread::sleep(Duration::from_secs_f64(delta));
                }
            }
            prev_ts = Some(ts);

            let frame = CapturedFrame {
                data: p.data.to_vec(),
                channel: channel.load(Ordering::Acquire),
                ts,
            };
            if !offer(&tx, frame, &runtime) {
                return;
            }
        }

        if !loop_replay {
            println!("[replay] Finished replaying {} (keeping web UI online in standby)", path);
            runtime.set_capture_mode(CaptureMode::Idle);
            loop {
                std::thread::sleep(Duration::from_secs(5));
            }
        }
    }
}
