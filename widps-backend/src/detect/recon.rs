
use crate::capture::frame::{Dot11Frame, FrameType};
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

const MAX_DOSSIERS: usize = 1024;
const NAV_ABUSE_US: u16 = 25_000;
const NAV_BURST_THRESHOLD: usize = 8;
const CSA_BURST_THRESHOLD: usize = 2;
const SLOW_DEAUTH_THRESHOLD: usize = 8;
const ARP_REFRESH_INTERVAL: Duration = Duration::from_secs(15);
const INCONCLUSIVE_TIMEOUT: Duration = Duration::from_secs(120);
const PROBING_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconState { Passive, Observing, Probing, VerifiedThreat, Cleared, Inconclusive }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome { VerifiedThreat, Cleared, Inconclusive }

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApReconSnapshot {
    pub bssid: String,
    pub ssid: String,
    pub vendor: String,
    pub channel: u8,
    pub rssi: i8,
    pub state: ReconState,
    pub note: String,
    pub tsf_uptime_secs: Option<u64>,
    pub tsf_resets: u32,
    pub beacon_interval_tu: Option<u16>,
    pub country_code: Option<String>,
    pub pmf_status: String,
    pub has_wps: bool,
    pub randomized_mac: bool,
    pub lan_arp_match: bool,
    pub beacons_observed: u64,
    pub probe_responses: u64,
    pub distinct_probe_ssids: usize,
    pub deauths_sent: u64,
    pub deauth_reasons: Vec<u16>,
    pub auth_frames: u64,
    pub eapol_m1: u64,
    pub eapol_m3: u64,
    pub csa_injections: u32,
    pub nav_abuse_frames: u32,
    pub kill_chain_stages: Vec<String>,
    pub activity_summary: String,
    pub pinned_until_ms: u64,
    pub last_seen_secs_ago: u64,
}

struct Dossier {
    bssid: String,
    ssid: String,
    vendor: String,
    channel: u8,
    rssi: i8,
    state: ReconState,
    note: String,
    last_tsf_us: Option<u64>,
    tsf_uptime_secs: Option<u64>,
    tsf_resets: u32,
    beacon_interval_tu: Option<u16>,
    country_code: Option<String>,
    pmf_status: String,
    has_wps: bool,
    randomized_mac: bool,
    lan_arp_match: bool,
    beacons_observed: u64,
    probe_responses: u64,
    probe_ssids: HashSet<String>,
    deauths_sent: u64,
    deauth_reasons: Vec<u16>,
    auth_frames: u64,
    eapol_m1: u64,
    eapol_m3: u64,
    csa_injections: u32,
    nav_abuse_frames: u32,
    kill_chain_stages: Vec<String>,
    csa_times: VecDeque<Instant>,
    nav_times: VecDeque<Instant>,
    slow_deauth_times: VecDeque<Instant>,
    last_csa_alert: Option<Instant>,
    last_nav_alert: Option<Instant>,
    last_slow_deauth_alert: Option<Instant>,
    pinned_until_ms: u64,
    last_seen: Instant,
    state_since: Instant,
}

impl Dossier {
    fn new(bssid: &str) -> Self {
        let first_octet = bssid
            .split(':')
            .next()
            .and_then(|h| u8::from_str_radix(h, 16).ok())
            .unwrap_or(0);
        Self {
            bssid: bssid.to_string(),
            ssid: String::new(),
            vendor: "Unknown".to_string(),
            channel: 0,
            rssi: -90,
            state: ReconState::Passive,
            note: String::new(),
            last_tsf_us: None,
            tsf_uptime_secs: None,
            tsf_resets: 0,
            beacon_interval_tu: None,
            country_code: None,
            pmf_status: "Unknown".to_string(),
            has_wps: false,
            randomized_mac: (first_octet & 0x02) != 0,
            lan_arp_match: false,
            beacons_observed: 0,
            probe_responses: 0,
            probe_ssids: HashSet::new(),
            deauths_sent: 0,
            deauth_reasons: Vec::new(),
            auth_frames: 0,
            eapol_m1: 0,
            eapol_m3: 0,
            csa_injections: 0,
            nav_abuse_frames: 0,
            kill_chain_stages: Vec::new(),
            csa_times: VecDeque::new(),
            nav_times: VecDeque::new(),
            slow_deauth_times: VecDeque::new(),
            last_csa_alert: None,
            last_nav_alert: None,
            last_slow_deauth_alert: None,
            pinned_until_ms: 0,
            last_seen: Instant::now(),
            state_since: Instant::now(),
        }
    }

    fn set_state(&mut self, state: ReconState, now: Instant) { if self.state != state { self.state = state; self.state_since = now; } }

    fn expire_transient(&mut self, now: Instant) -> bool {
        let limit = match self.state { ReconState::Probing => PROBING_TIMEOUT, ReconState::Inconclusive => INCONCLUSIVE_TIMEOUT, _ => return false };
        if now.duration_since(self.state_since) < limit { return false; }
        self.set_state(ReconState::Observing, now);
        self.note = "Returned to Observing after active-test timeout".to_string();
        true
    }

    fn push_stage(&mut self, stage: &str) {
        if !self.kill_chain_stages.iter().any(|s| s == stage) {
            if self.kill_chain_stages.len() >= 10 {
                self.kill_chain_stages.remove(0);
            }
            self.kill_chain_stages.push(stage.to_string());
        }
    }

    fn build_summary(&self) -> String {
        if !self.kill_chain_stages.is_empty() {
            return format!(
                "Kill-chain indicators: {} | Beacons {}, Deauths {}, EAPOL M1/M3 {}/{}",
                self.kill_chain_stages.join(" + "),
                self.beacons_observed,
                self.deauths_sent,
                self.eapol_m1,
                self.eapol_m3,
            );
        }
        let tsf_note = match self.tsf_uptime_secs {
            Some(sec) if sec >= 3600 => format!("steady TSF uptime {:.1}h", sec as f64 / 3600.0),
            Some(sec) => format!("TSF uptime {}s", sec),
            None => "no beacon TSF yet".to_string(),
        };
        format!(
            "Normal passive traffic ({}, {} beacons, 0 deauths, {})",
            tsf_note,
            self.beacons_observed,
            if self.lan_arp_match { "on local LAN ARP" } else { "airgapped neighbor" }
        )
    }

    fn snapshot(&self, now: Instant) -> ApReconSnapshot {
        ApReconSnapshot {
            bssid: self.bssid.clone(),
            ssid: if self.ssid.is_empty() { "<hidden>".to_string() } else { self.ssid.clone() },
            vendor: self.vendor.clone(),
            channel: self.channel,
            rssi: self.rssi,
            state: self.state,
            note: self.note.clone(),
            tsf_uptime_secs: self.tsf_uptime_secs,
            tsf_resets: self.tsf_resets,
            beacon_interval_tu: self.beacon_interval_tu,
            country_code: self.country_code.clone(),
            pmf_status: self.pmf_status.clone(),
            has_wps: self.has_wps,
            randomized_mac: self.randomized_mac,
            lan_arp_match: self.lan_arp_match,
            beacons_observed: self.beacons_observed,
            probe_responses: self.probe_responses,
            distinct_probe_ssids: self.probe_ssids.len(),
            deauths_sent: self.deauths_sent,
            deauth_reasons: self.deauth_reasons.clone(),
            auth_frames: self.auth_frames,
            eapol_m1: self.eapol_m1,
            eapol_m3: self.eapol_m3,
            csa_injections: self.csa_injections,
            nav_abuse_frames: self.nav_abuse_frames,
            kill_chain_stages: self.kill_chain_stages.clone(),
            activity_summary: self.build_summary(),
            pinned_until_ms: self.pinned_until_ms,
            last_seen_secs_ago: now.duration_since(self.last_seen).as_secs(),
        }
    }
}

#[derive(Debug, Default)]
pub struct ReconOutcome {
    pub nav_abuse_alert: bool,
    pub csa_hijack_alert: bool,
    pub slow_deauth_alert: bool,
    pub tsf_reset_alert: bool,
}

pub struct ReconTracker {
    dossiers: HashMap<String, Dossier>,
    arp_macs: HashSet<String>,
    last_arp_refresh: Option<Instant>,
}

impl ReconTracker {
    pub fn new() -> Self {
        Self {
            dossiers: HashMap::new(),
            arp_macs: HashSet::new(),
            last_arp_refresh: None,
        }
    }

    fn maybe_refresh_arp(&mut self, now: Instant) {
        if self.last_arp_refresh.is_some_and(|t| now.duration_since(t) < ARP_REFRESH_INTERVAL) {
            return;
        }
        self.last_arp_refresh = Some(now);
        if let Ok(text) = std::fs::read_to_string("/proc/net/arp") {
            let mut set = HashSet::new();
            for line in text.lines().skip(1) {
                let mut cols = line.split_whitespace();
                let _ip = cols.next();
                let _hw = cols.next();
                let _flags = cols.next();
                if let Some(mac) = cols.next() {
                    let up = mac.to_ascii_uppercase();
                    if up != "00:00:00:00:00:00" && up.len() == 17 {
                        set.insert(up);
                    }
                }
            }
            self.arp_macs = set;
        }
    }

    fn matches_lan_arp(&self, bssid: &str) -> bool {
        let up = bssid.to_ascii_uppercase();
        if self.arp_macs.contains(&up) {
            return true;
        }
        up.get(..14).is_some_and(|prefix| self.arp_macs.iter().any(|m| m.starts_with(prefix)))
    }

    fn ensure_slot(&mut self, bssid: &str, _now: Instant) -> &mut Dossier {
        if !self.dossiers.contains_key(bssid) && self.dossiers.len() >= MAX_DOSSIERS {
            if let Some(evict) = self
                .dossiers
                .iter()
                .filter(|(_, d)| d.state == ReconState::Passive)
                .min_by_key(|(_, d)| d.last_seen)
                .map(|(k, _)| k.clone())
            {
                self.dossiers.remove(&evict);
            }
        }
        self.dossiers.entry(bssid.to_string()).or_insert_with(|| Dossier::new(bssid))
    }

    pub fn observe_frame(
        &mut self,
        f: &Dot11Frame,
        rx_channel: u8,
        vendor: &str,
        is_whitelisted: bool,
    ) -> ReconOutcome {
        let now = Instant::now();
        self.maybe_refresh_arp(now);

        let key = f.bssid.to_ascii_uppercase();
        if key.is_empty() || key == "FF:FF:FF:FF:FF:FF" || key == "00:00:00:00:00:00" {
            return ReconOutcome::default();
        }
        let lan_match = self.matches_lan_arp(&key);
        let d = self.ensure_slot(&key, now);
        d.last_seen = now;
        d.expire_transient(now);
        d.lan_arp_match = lan_match;
        if lan_match && !is_whitelisted {
            d.push_stage("On-Wire LAN ARP Match");
        }
        if !vendor.is_empty() && vendor != "Unknown" {
            d.vendor = vendor.to_string();
        }
        if let Some(ref s) = f.ssid {
            if !s.is_empty() && s != "<hidden>" {
                d.ssid = s.clone();
            }
        }
        if let Some(ch) = f.ds_channel {
            d.channel = ch;
        } else if d.channel == 0 {
            d.channel = rx_channel;
        }
        if let Some(r) = f.rssi {
            d.rssi = r;
        }
        if let Some(sec) = &f.security {
            d.pmf_status = if sec.contains("pmf=Req") {
                "Required (802.11w)".to_string()
            } else if sec.contains("pmf=Cap") {
                "Capable".to_string()
            } else if sec == "OPEN" {
                "OPEN (Unencrypted)".to_string()
            } else {
                "None".to_string()
            };
        }
        if let Some(iv) = f.beacon_interval_tu {
            d.beacon_interval_tu = Some(iv);
        }
        if let Some(ref cc) = f.country_code {
            d.country_code = Some(cc.clone());
        }
        if f.has_wps {
            d.has_wps = true;
        }

        let mut outcome = ReconOutcome::default();

        match f.frame_type {
            FrameType::Beacon => {
                d.beacons_observed += 1;
            }
            FrameType::ProbeResponse => {
                d.probe_responses += 1;
                if let Some(ref s) = f.ssid {
                    if !s.is_empty() && s != "<hidden>" && d.probe_ssids.len() < 32 {
                        d.probe_ssids.insert(s.clone());
                    }
                }
            }
            FrameType::Deauth | FrameType::Disassoc => {
                d.deauths_sent += 1;
                if f.reason_code > 0 && !d.deauth_reasons.contains(&f.reason_code) && d.deauth_reasons.len() < 8 {
                    d.deauth_reasons.push(f.reason_code);
                }
                d.slow_deauth_times.push_back(now);
                while d.slow_deauth_times.front().is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60)) {
                    d.slow_deauth_times.pop_front();
                }
                if d.slow_deauth_times.len() >= SLOW_DEAUTH_THRESHOLD
                    && d.last_slow_deauth_alert.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(20))
                {
                    d.last_slow_deauth_alert = Some(now);
                    d.push_stage(&format!("Slow Deauth Coercion (Reason {})", f.reason_code));
                    outcome.slow_deauth_alert = true;
                }
            }
            FrameType::Auth => {
                d.auth_frames += 1;
            }
            _ => {}
        }

        if let Some(tsf) = f.tsf_us {
            if let Some(prev) = d.last_tsf_us {
                if prev > tsf.saturating_add(5_000_000) {
                    d.tsf_resets += 1;
                    d.push_stage("Hardware TSF Clock Reset");
                    if d.tsf_resets >= 2 {
                        outcome.tsf_reset_alert = true;
                    }
                }
            }
            d.last_tsf_us = Some(tsf);
            d.tsf_uptime_secs = Some(tsf / 1_000_000);
        }

        if f.csa_channel.is_some() || f.has_quiet_ie {
            d.csa_injections += 1;
            d.csa_times.push_back(now);
            while d.csa_times.front().is_some_and(|t| now.duration_since(*t) > Duration::from_secs(10)) {
                d.csa_times.pop_front();
            }
            if d.csa_times.len() >= CSA_BURST_THRESHOLD
                && d.last_csa_alert.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(20))
            {
                d.last_csa_alert = Some(now);
                d.push_stage("CSA / Quiet Channel Hijack IE");
                outcome.csa_hijack_alert = true;
            }
        }

        if f.duration >= NAV_ABUSE_US && f.duration <= 32_767 {
            d.nav_abuse_frames += 1;
            d.nav_times.push_back(now);
            while d.nav_times.front().is_some_and(|t| now.duration_since(*t) > Duration::from_secs(5)) {
                d.nav_times.pop_front();
            }
            if d.nav_times.len() >= NAV_BURST_THRESHOLD
                && d.last_nav_alert.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(20))
            {
                d.last_nav_alert = Some(now);
                d.push_stage("Virtual Carrier-Sense NAV Abuse");
                outcome.nav_abuse_alert = true;
            }
        }

        outcome
    }

    pub fn observe_eapol(&mut self, bssid: &str, msg_num: u8) {
        let key = bssid.to_ascii_uppercase();
        let d = self.ensure_slot(&key, Instant::now());
        if msg_num == 1 {
            d.eapol_m1 += 1;
        } else if msg_num == 3 {
            d.eapol_m3 += 1;
        }
    }

    pub fn note_stage(&mut self, bssid: &str, stage: &str) {
        let key = bssid.to_ascii_uppercase();
        if key.is_empty() || key == "FF:FF:FF:FF:FF:FF" {
            return;
        }
        let d = self.ensure_slot(&key, Instant::now());
        d.push_stage(stage);
    }

    pub fn is_observing(&self, bssid: &str) -> bool {
        self.dossiers
            .get(&bssid.to_ascii_uppercase())
            .is_some_and(|d| d.state == ReconState::Observing)
    }

    pub fn isolate_to_observe(&mut self, bssid: &str, ssid: Option<&str>, note: &str) -> ApReconSnapshot {
        let now = Instant::now();
        let key = bssid.to_ascii_uppercase();
        let d = self.ensure_slot(&key, now);
        if let Some(s) = ssid {
            if !s.is_empty() && s != "<hidden>" && d.ssid.is_empty() {
                d.ssid = s.to_string();
            }
        }
        d.set_state(ReconState::Observing, now);
        d.note = note.to_string();
        d.last_seen = now;
        d.snapshot(now)
    }

    pub fn begin_probing(&mut self, bssid: &str, note: &str) -> bool {
        let now = Instant::now();
        let Some(d) = self.dossiers.get_mut(&bssid.to_ascii_uppercase()) else { return false };
        if !matches!(d.state, ReconState::Observing | ReconState::Inconclusive) { return false; }
        d.set_state(ReconState::Probing, now);
        d.note = note.to_string();
        true
    }

    pub fn finish_probing(&mut self, bssid: &str, outcome: ProbeOutcome, note: &str) -> Option<ApReconSnapshot> {
        let now = Instant::now();
        let d = self.dossiers.get_mut(&bssid.to_ascii_uppercase())?;
        if d.state != ReconState::Probing { return None; }
        let next = match outcome { ProbeOutcome::VerifiedThreat => ReconState::VerifiedThreat, ProbeOutcome::Cleared => ReconState::Cleared, ProbeOutcome::Inconclusive => ReconState::Inconclusive };
        d.set_state(next, now);
        d.note = note.to_string();
        if outcome == ProbeOutcome::Cleared { d.kill_chain_stages.clear(); }
        Some(d.snapshot(now))
    }

    pub fn abort_probing(&mut self, bssid: &str, note: &str) -> bool {
        let now = Instant::now();
        let Some(d) = self.dossiers.get_mut(&bssid.to_ascii_uppercase()) else { return false };
        if !matches!(d.state, ReconState::Probing | ReconState::Inconclusive) { return false; }
        d.set_state(ReconState::Observing, now);
        d.note = note.to_string();
        true
    }

    pub fn tick(&mut self) -> usize { let now = Instant::now(); self.dossiers.values_mut().filter(|d| d.expire_transient(now)).count() }

    pub fn state_of(&self, bssid: &str) -> Option<ReconState> { self.dossiers.get(&bssid.to_ascii_uppercase()).map(|d| d.state) }

    pub fn set_pin_until(&mut self, bssid: &str, until_ms: u64) {
        let key = bssid.to_ascii_uppercase();
        let d = self.ensure_slot(&key, Instant::now());
        d.pinned_until_ms = until_ms;
    }

    pub fn set_verdict(&mut self, bssid: &str, clear: bool, note: &str) -> Option<ApReconSnapshot> {
        let now = Instant::now();
        let key = bssid.to_ascii_uppercase();
        let d = self.dossiers.get_mut(&key)?;
        d.set_state(if clear { ReconState::Cleared } else { ReconState::VerifiedThreat }, now);
        d.note = note.to_string();
        if clear {
            d.kill_chain_stages.clear();
        }
        Some(d.snapshot(now))
    }

    pub fn channel_for(&self, bssid: &str) -> Option<u8> {
        self.dossiers.get(&bssid.to_ascii_uppercase()).map(|d| d.channel).filter(|&c| c > 0)
    }

    pub fn list_snapshots(&self) -> Vec<ApReconSnapshot> {
        let now = Instant::now();
        let mut out: Vec<ApReconSnapshot> = self.dossiers.values().map(|d| d.snapshot(now)).collect();
        out.sort_by_key(|s| {
            let rank = match s.state { ReconState::Probing | ReconState::Observing => 0, ReconState::Inconclusive | ReconState::VerifiedThreat => 1, ReconState::Passive => 2, ReconState::Cleared => 3 };
            (rank, std::cmp::Reverse(s.kill_chain_stages.len()), s.last_seen_secs_ago)
        });
        out
    }

    pub fn clear_all(&mut self) {
        self.dossiers.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::frame::Dot11Frame;

    fn beacon_frame(bssid: &str, tsf_us: u64, csa: Option<u8>, dur: u16) -> Dot11Frame {
        Dot11Frame {
            frame_type: FrameType::Beacon,
            bssid: bssid.to_string(),
            src: bssid.to_string(),
            dst: "FF:FF:FF:FF:FF:FF".to_string(),
            ssid: Some("NeighborNet".to_string()),
            ds_channel: Some(6),
            tsf_us: Some(tsf_us),
            beacon_interval_tu: Some(100),
            csa_channel: csa,
            has_quiet_ie: false,
            country_code: Some("IN".to_string()),
            has_wps: true,
            security: Some("RSN[pmf=Req]".to_string()),
            rssi: Some(-45),
            seq_num: Some(10),
            retry: false,
            is_qos: false,
            protected: false,
            duration: dur,
            reason_code: 0,
        }
    }

    #[test]
    fn detects_tsf_reset_csa_nav_and_slow_deauth() {
        let mut tracker = ReconTracker::new();
        let bssid = "60:BD:2C:C7:0A:D9";

        let out = tracker.observe_frame(&beacon_frame(bssid, 500_000_000, None, 0), 6, "Nokia", false);
        assert!(!out.tsf_reset_alert && !out.csa_hijack_alert && !out.nav_abuse_alert);

        let _ = tracker.observe_frame(&beacon_frame(bssid, 100_000, None, 0), 6, "Nokia", false);
        let _ = tracker.observe_frame(&beacon_frame(bssid, 600_000_000, None, 0), 6, "Nokia", false);
        let out_tsf = tracker.observe_frame(&beacon_frame(bssid, 200_000, None, 0), 6, "Nokia", false);
        assert!(out_tsf.tsf_reset_alert);

        let _ = tracker.observe_frame(&beacon_frame(bssid, 300_000, Some(11), 0), 6, "Nokia", false);
        let out_csa = tracker.observe_frame(&beacon_frame(bssid, 400_000, Some(11), 0), 6, "Nokia", false);
        assert!(out_csa.csa_hijack_alert);

        let mut nav_fired = false;
        for _ in 0..8 {
            if tracker.observe_frame(&beacon_frame(bssid, 500_000, None, 32_767), 6, "Nokia", false).nav_abuse_alert {
                nav_fired = true;
            }
        }
        assert!(nav_fired);

        let mut deauth = beacon_frame(bssid, 500_000, None, 0);
        deauth.frame_type = FrameType::Deauth;
        deauth.reason_code = 7;
        let mut slow_fired = false;
        for _ in 0..8 {
            if tracker.observe_frame(&deauth, 6, "Nokia", false).slow_deauth_alert {
                slow_fired = true;
            }
        }
        assert!(slow_fired);
    }

    #[test]
    fn observation_bay_isolation_and_verdict_lifecycle() {
        let mut tracker = ReconTracker::new();
        let bssid = "AA:BB:CC:11:22:33";
        let snap = tracker.isolate_to_observe(bssid, Some("OfficeGuest"), "SOC triage");
        assert_eq!(snap.state, ReconState::Observing);
        assert!(tracker.is_observing(bssid));

        let cleared = tracker.set_verdict(bssid, true, "Verified ISP router").unwrap();
        assert_eq!(cleared.state, ReconState::Cleared);
        assert!(!tracker.is_observing(bssid));
    }
    #[test]
    fn probing_state_machine_transitions() {
        let mut t = ReconTracker::new();
        let b = "AA:BB:CC:11:22:44";
        assert!(!t.begin_probing(b, "x"));
        t.isolate_to_observe(b, Some("Net"), "triage");
        assert!(t.begin_probing(b, "approved"));
        assert_eq!(t.state_of(b), Some(ReconState::Probing));
        assert!(!t.begin_probing(b, "again"));
        let snap = t.finish_probing(b, ProbeOutcome::Inconclusive, "mixed").unwrap();
        assert_eq!(snap.state, ReconState::Inconclusive);
        assert!(t.finish_probing(b, ProbeOutcome::Cleared, "no").is_none());
        assert!(t.begin_probing(b, "retry"));
        assert_eq!(t.finish_probing(b, ProbeOutcome::VerifiedThreat, "hard fail").unwrap().state, ReconState::VerifiedThreat);
        assert!(!t.abort_probing(b, "n/a"));
    }

    #[test]
    fn abort_probing_returns_to_observing() {
        let mut t = ReconTracker::new();
        let b = "AA:BB:CC:11:22:55";
        t.isolate_to_observe(b, None, "triage");
        assert!(t.begin_probing(b, "go"));
        assert!(t.abort_probing(b, "operator denied"));
        assert_eq!(t.state_of(b), Some(ReconState::Observing));
    }

    #[test]
    fn transient_states_time_out_to_observing() {
        let mut t = ReconTracker::new();
        let b = "AA:BB:CC:11:22:66";
        t.isolate_to_observe(b, None, "triage");
        assert!(t.begin_probing(b, "go"));
        assert_eq!(t.tick(), 0);
        t.dossiers.get_mut(b).unwrap().state_since = Instant::now() - PROBING_TIMEOUT - Duration::from_secs(1);
        assert_eq!(t.tick(), 1);
        assert_eq!(t.state_of(b), Some(ReconState::Observing));
        assert!(t.begin_probing(b, "go"));
        t.finish_probing(b, ProbeOutcome::Inconclusive, "mixed").unwrap();
        t.dossiers.get_mut(b).unwrap().state_since = Instant::now() - PROBING_TIMEOUT - Duration::from_secs(1);
        assert_eq!(t.tick(), 0, "Inconclusive must outlive the Probing timeout");
        t.dossiers.get_mut(b).unwrap().state_since = Instant::now() - INCONCLUSIVE_TIMEOUT - Duration::from_secs(1);
        assert_eq!(t.tick(), 1);
        assert_eq!(t.state_of(b), Some(ReconState::Observing));
    }

    #[test]
    fn new_states_serialize_as_snake_case() {
        assert_eq!(serde_json::to_string(&ReconState::Probing).unwrap(), "\"probing\"");
        assert_eq!(serde_json::to_string(&ReconState::Inconclusive).unwrap(), "\"inconclusive\"");
    }
}
