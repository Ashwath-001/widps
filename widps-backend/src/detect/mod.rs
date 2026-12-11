// Detection: rule detectors, threat scoring, reputation, honeypot correlation.
pub mod detectors;
pub mod threat_scorer;
pub mod fingerprint;
pub mod behavioral_profiler;
pub mod client_tracker;
pub mod threat_intel;
pub mod honeypot;
pub mod recon;
pub mod passive_block;
pub mod containment;
pub mod whitelist;
pub mod active;
pub mod oui;

#[cfg(test)]
mod bench {
    use std::time::Instant;
    use crate::capture::{frame, radiotap};
    use crate::detect::{
        detectors::{
            auth_flood::AuthFloodDetector,
            beacon_flood::BeaconFloodDetector,
            deauth_flood::DeauthFloodDetector,
            eapol_flood::EapolDetector,
            karma::KarmaDetector,
            probe_flood::ProbeFloodDetector,
            rogue_ap::RogueApDetector,
            sequence_anomaly::SequenceAnomalyDetector,
        },
        fingerprint::{self, FingerprintStore},
        oui::OuiDb,
        threat_scorer::ThreatScorer,
        whitelist::Whitelist,
    };

    fn sample_beacon(seq: u16, rssi: i8, ch: u8) -> Vec<u8> {
        let mut v = vec![0u8, 0, 12, 0, 0x20, 0x00, 0x00, 0x00, 0, 0, 0, rssi as u8];
        v.extend_from_slice(&[0x80, 0x00, 0x00, 0x00]); // Beacon
        v.extend_from_slice(&[0xFF; 6]); // dst
        v.extend_from_slice(&[0x60, 0xBD, 0x2C, 0xC7, 0x0A, 0xD9]); // src
        v.extend_from_slice(&[0x60, 0xBD, 0x2C, 0xC7, 0x0A, 0xD9]); // bssid
        v.extend_from_slice(&(seq << 4).to_le_bytes());
        v.extend_from_slice(&[0u8; 12]); // fixed beacon params
        v.extend_from_slice(&[0, 10, b'C', b'a', b'm', b'p', b'u', b's', b'W', b'i', b'F', b'i']);
        v.extend_from_slice(&[3, 1, ch]);
        v
    }

    #[test]
    fn rule_pipeline_latency_and_scenario_eval() {
        let oui_db = OuiDb::load("config/oui.csv");
        let wl = Whitelist::load("config/whitelist.toml");
        let mut rogue = RogueApDetector::new();
        let mut deauth = DeauthFloodDetector::new();
        let mut auth = AuthFloodDetector::new();
        let mut beacon_f = BeaconFloodDetector::new();
        let mut probe_f = ProbeFloodDetector::new();
        let mut karma = KarmaDetector::new();
        let mut seq_det = SequenceAnomalyDetector::new();
        let mut eapol = EapolDetector::new();
        let mut fp_store = FingerprintStore::new();
        let mut scorer = ThreatScorer::new();

        // Scenario checks (precision / FP guard across 100 benign neighbor BSSIDs, 10 beacons each < 50/s flood threshold)
        let mut benign_fps = 0usize;
        for i in 0..1_000u16 {
            let ap_idx = (i / 10) as u8;
            let rssi = if i % 5 == 0 { -78 } else { -40 };
            let rx_ch = if i % 5 == 0 { 8 } else { 6 };
            let mut pkt = sample_beacon((i % 10) + 1, rssi, 6);
            pkt[27] = ap_idx;
            pkt[33] = ap_idx;
            let rt = radiotap::parse(&pkt).unwrap();
            let pf = frame::parse_frame(&pkt, rt.header_len, rt.rssi).unwrap();
            let is_rogue = rogue.process(&format!("NeighborAP-{}", ap_idx), &pf.bssid, pf.ds_channel.unwrap_or(6), pf.rssi, "RSN", &oui_db, &wl);
            let fp = fingerprint::extract_fingerprint(&pkt, rt.header_len + 36);
            let fp_hit = fp_store.check_and_store(&pf.bssid, &fp).is_some();
            let bf_hit = beacon_f.process(&pf.bssid, &format!("NeighborAP-{}", ap_idx));
            let seq_hit = seq_det.process(&pf.bssid, pf.seq_num.unwrap(), pf.frame_type, "Beacon", pf.ssid.as_deref(), pf.retry, pf.is_qos, pf.rssi).is_some();
            scorer.observe_rssi(&pf.bssid, pf.ssid.as_deref(), rssi, rx_ch, pf.ds_channel, false);
            if is_rogue || fp_hit || bf_hit || seq_hit || scorer.get_score(&pf.bssid) > 0.0 {
                benign_fps += 1;
            }
        }
        assert_eq!(benign_fps, 0, "benign beacons + off-channel hops must produce zero FPs");

        // Trigger known rule scenarios
        let mut deauth_triggered = false;
        for _ in 0..15 {
            if deauth.process(frame::FrameType::Deauth, "AA:BB:CC:11:22:33", "FF:FF:FF:FF:FF:FF", 7) {
                deauth_triggered = true;
            }
        }
        let mut auth_triggered = false;
        for i in 0..25 {
            // A real auth flood randomises the source MAC, so use distinct sources.
            if auth.process("AA:BB:CC:11:22:33", &format!("11:22:33:44:55:{:02X}", i)) {
                auth_triggered = true;
            }
        }
        let mut probe_triggered = false;
        for _ in 0..35 {
            if probe_f.process("11:22:33:44:55:66", "FreeWiFi") {
                probe_triggered = true;
            }
        }
        let mut karma_triggered = false;
        for s in ["Corp1", "Corp2", "Corp3", "Corp4", "Corp5"] {
            if karma.process_probe_response(s, "DE:AD:BE:EF:00:01", "11:22:33:44:55:66") {
                karma_triggered = true;
            }
        }
        let mut eapol_triggered = false;
        for _ in 0..4 {
            if eapol.process("AA:BB:CC:11:22:33", "AA:BB:CC:11:22:33", "11:22:33:44:55:66", 3, true) {
                eapol_triggered = true;
            }
        }
        assert!(deauth_triggered && auth_triggered && probe_triggered && karma_triggered && eapol_triggered);

        // Microbenchmark: 10,000 beacon frames through radiotap + frame::parse_frame + detectors
        let frames: Vec<Vec<u8>> = (0..10_000u16).map(|i| sample_beacon(i % 4096, -42, 6)).collect();
        let t0 = Instant::now();
        for pkt in &frames {
            let rt = radiotap::parse(pkt).unwrap();
            let pf = frame::parse_frame(pkt, rt.header_len, rt.rssi).unwrap();
            let _ = rogue.process("CampusWiFi", &pf.bssid, pf.ds_channel.unwrap_or(6), pf.rssi, "RSN", &oui_db, &wl);
            let fp = fingerprint::extract_fingerprint(pkt, rt.header_len + 36);
            let _ = fp_store.check_and_store(&pf.bssid, &fp);
            let _ = seq_det.process(&pf.bssid, pf.seq_num.unwrap(), pf.frame_type, "Beacon", pf.ssid.as_deref(), pf.retry, pf.is_qos, pf.rssi);
            scorer.observe_rssi(&pf.bssid, Some("CampusWiFi"), -42, 6, pf.ds_channel, false);
        }
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let us_per_frame = (elapsed_ms * 1000.0) / frames.len() as f64;
        let fps = frames.len() as f64 / (elapsed_ms / 1000.0);
        println!(
            "[RUST_BENCH] arch={} frames={} elapsed_ms={:.3} us_per_frame={:.3} throughput_fps={:.0} benign_fps={}",
            std::env::consts::ARCH,
            frames.len(),
            elapsed_ms,
            us_per_frame,
            fps,
            benign_fps
        );
    }
}
