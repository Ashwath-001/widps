#[macro_use]
mod store;
mod api;
mod app;
mod capture;
mod detect;
mod ml;

use api::{auth, legacy, siem_forwarder, sse, web};
use app::{admin_cli, config, dotenv};
use capture::{channel_hopper, frame, packet_stats, radiotap};
use detect::{behavioral_profiler, client_tracker, containment, detectors, fingerprint, honeypot, oui, passive_block, threat_intel, threat_scorer, whitelist};
use ml::bridge as ml_bridge;
use store::{alert, audit, db, logger, snapshot};
use legacy::{ScannedAp, SharedApStore};
use client_tracker::ClientTracker;
use config::ConfigFlags;
use db::Database;
use detectors::auth_flood::AuthFloodDetector;
use detectors::beacon_flood::BeaconFloodDetector;
use detectors::deauth_flood::DeauthFloodDetector;
use detectors::eapol_flood::EapolDetector;
use detectors::karma::KarmaDetector;
use detectors::rogue_ap::RogueApDetector;
use detectors::sequence_anomaly::SequenceAnomalyDetector;
use detectors::probe_flood::ProbeFloodDetector;
use frame::FrameType;
use fingerprint::FingerprintStore;
use ml_bridge::{FrameForMl, MlBridge};
use oui::OuiDb;
use packet_stats::PacketCounters;
use sse::SseBroadcaster;
use threat_scorer::ThreatScorer;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use whitelist::Whitelist;

const DEFAULT_IFACE: &str = "wlan1mon";

fn capture_iface() -> String {
    std::env::var("WIDPS_IFACE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_IFACE.to_string())
}

fn db_path() -> String {
    std::env::var("WIDPS_DB").unwrap_or_else(|_| "data/widps.db".to_string())
}

/// Classifies an AP purely from 802.11 wireless metadata:
/// - `AuthorizedInfra`: matches whitelist.toml / trusted_infra rules
/// - `RogueThreat`: actively flagged by a wireless detector or high ML confidence
/// - `PersonalHotspot`: locally-administered MAC (Windows/macOS/Android/iOS mobile hotspot) or mobile/tethered SSID
/// - `ObservedAp`: normal non-campus neighbor AP with no attack indicators
fn classify_ap_category(
    ssid: &str,
    bssid: &str,
    security: &str,
    vendor: &str,
    whitelist: &Whitelist,
    is_threat: bool,
) -> (&'static str, bool) {
    let randomized = client_tracker::is_randomized_mac(bssid);
    if is_threat {
        return ("RogueThreat", randomized);
    }
    if whitelist.is_trusted_with_security(ssid, bssid, security) {
        return ("AuthorizedInfra", randomized);
    }
    let ssid_lower = ssid.to_ascii_lowercase();
    let vendor_lower = vendor.to_ascii_lowercase();
    let hotspot_hint = randomized
        || ssid_lower.contains("iphone")
        || ssid_lower.contains("galaxy")
        || ssid_lower.contains("pixel")
        || ssid_lower.contains("oneplus")
        || ssid_lower.contains("android")
        || ssid_lower.contains("hotspot")
        || ssid_lower.starts_with("direct-")
        || vendor_lower.contains("apple")
        || vendor_lower.contains("samsung")
        || vendor_lower.contains("oneplus")
        || vendor_lower.contains("xiaomi");
    if hotspot_hint {
        ("PersonalHotspot", randomized)
    } else {
        ("ObservedAp", randomized)
    }
}

fn mark_ap_threat(ap_store: &SharedApStore, bssid: &str, status: &str) {
    if let Ok(mut store) = ap_store.lock() {
        if let Some(ap) = store.get_mut(bssid) {
            ap.status = status.to_string();
            ap.category = "RogueThreat".to_string();
        }
    }
}

fn maybe_auto_quarantine(
    bssid: &str,
    source: &str,
    reason: &str,
    threat_scorer: &legacy::SharedThreatScorer,
    containment: &containment::SharedContainment,
) {
    let (threshold, _) = containment.auto_threshold_and_mode();
    if threshold == 0 {
        return;
    }
    let score = threat_scorer
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_score(bssid);
    if score >= threshold as f32 && !containment.is_quarantined(bssid) {
        let _ = containment.contain_mac(
            bssid,
            reason,
            source,
            score.round() as u32,
            None,
            "auto_policy",
        );
    }
}

const MAX_AP_STORE: usize = 1024;
const AP_STALE_SECS: u64 = 1800;

fn prune_ap_store(
    ap_store: &SharedApStore,
    ap_last_seen: &mut HashMap<String, Instant>,
    seen_aps: &mut HashSet<String>,
    now: Instant,
) {
    let mut removed_bssids: Vec<String> = Vec::new();
    {
        let mut store = ap_store.lock().unwrap_or_else(|e| e.into_inner());
        store.retain(|bssid, ap| {
            let keep = ap.category == "AuthorizedInfra"
                || ap.status != "Normal"
                || ap_last_seen
                    .get(bssid)
                    .is_some_and(|ts| now.duration_since(*ts).as_secs() < AP_STALE_SECS);
            if !keep {
                removed_bssids.push(bssid.clone());
            }
            keep
        });
        if store.len() > MAX_AP_STORE {
            let mut candidates: Vec<(String, Instant)> = store
                .iter()
                .filter(|(_, ap)| ap.category != "AuthorizedInfra" && ap.status == "Normal")
                .map(|(b, _)| (b.clone(), ap_last_seen.get(b).copied().unwrap_or(now)))
                .collect();
            candidates.sort_by_key(|(_, ts)| *ts);
            let drop_n = store.len().saturating_sub(MAX_AP_STORE * 3 / 4);
            for (bssid, _) in candidates.into_iter().take(drop_n) {
                store.remove(&bssid);
                removed_bssids.push(bssid);
            }
        }
    }
    for b in &removed_bssids {
        ap_last_seen.remove(b);
    }
    if seen_aps.len() > MAX_AP_STORE * 2 {
        seen_aps.retain(|k| {
            k.rsplit_once('|')
                .is_some_and(|(_, bssid)| ap_last_seen.contains_key(bssid))
        });
    }
}

fn main() {
    // .env first (before any thread starts); variables from the shell or systemd take precedence.
    let from_env_file = dotenv::load();
    if !from_env_file.is_empty() {
        eprintln!("[config] loaded {} setting(s) from .env: {}", from_env_file.len(), from_env_file.join(", "));
    }

    // Alert and audit records are HMAC-chained; refuse to start without a real key.
    match audit::load_key_from_env() {
        Ok(key) => {
            audit::init(key);
        }
        Err(e) => {
            eprintln!("[audit] FATAL: {}", e);
            std::process::exit(2);
        }
    }

    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("admin") {
        std::process::exit(admin_cli::run(&args[2..], &db_path()));
    }
    let replay_path: Option<String> = args
        .windows(2)
        .find(|w| w[0] == "--replay")
        .map(|w| w[1].clone());
    let replay_loop = args.iter().any(|a| a == "--loop");

    // Initialize structured logging system
    logger::init(logger::Level::Info);
    log_info!("main", "WIDPS starting up");

    let current_channel = Arc::new(AtomicU8::new(1));
    let ap_store: SharedApStore = Arc::new(Mutex::new(HashMap::new()));
    let client_tracker = Arc::new(Mutex::new(ClientTracker::new()));
    snapshot::spawn(Arc::clone(&ap_store), "widps_networks.json", Duration::from_secs(10));
    let packets_per_second = Arc::new(AtomicU32::new(0));

    let counters = PacketCounters::new();
    let traffic_history = packet_stats::spawn_reporter(&counters, Arc::clone(&packets_per_second));

    let db_path = db_path();
    let database = Arc::new(Mutex::new(Database::open(&db_path)));
    log_info!("main", "Database opened", "path" => db_path.as_str());
    if auth::user_count(&database.lock().unwrap()) == 0 {
        eprintln!("[auth] WARNING: no users exist; the API rejects every request. Create one with: widps admin create <name> --role admin");
    }

    let whitelist = Arc::new(Mutex::new(Whitelist::load("config/whitelist.toml")));
    *whitelist::SHARED_WHITELIST.lock().unwrap() = Some(Arc::clone(&whitelist));
    let oui_db = OuiDb::load("config/oui.csv");
    log_info!("main", "Configuration loaded", "whitelist" => "config/whitelist.toml", "oui" => "config/oui.csv");

    let iface = if let Some(ref rp) = replay_path {
        let name = std::path::Path::new(rp)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("trace.pcap");
        format!("replay:{}", name)
    } else {
        capture_iface()
    };
    let config_flags = Arc::new(ConfigFlags::new());
    if let Some(saved_json) = database.lock().unwrap().load_setting("runtime_config") {
        if let Ok(saved_cfg) = serde_json::from_str::<config::RuntimeConfig>(&saved_json) {
            config_flags.apply(&saved_cfg);
            log_info!("main", "Loaded persisted runtime_config from SQLite");
        }
    }

    let webhook_cfg: api::webhook::WebhookConfig = database
        .lock()
        .unwrap()
        .load_setting("webhook_config")
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let webhook_dispatcher = api::webhook::WebhookDispatcher::spawn(webhook_cfg);
    let webhook_config = Arc::clone(&webhook_dispatcher.config);

    let runtime = Arc::new(legacy::RuntimeState::new(&iface));
    // Supervised: restarted with backoff if it exits or stalls; frames are dropped (counted) when it is slow.
    let (ml_py, ml_script) = MlBridge::resolve_ml_paths();
    let ml = Arc::new(MlBridge::start_python(&ml_py, &ml_script, Arc::clone(&runtime)));
    let ml_prediction = Arc::clone(&ml.latest_prediction);

    let threat_scorer = Arc::new(Mutex::new(ThreatScorer::new()));
    let recon_tracker = Arc::new(Mutex::new(detect::recon::ReconTracker::new()));
    let channel_pin = Arc::new(capture::channel_hopper::ChannelPin::new());
    let sse_broadcaster = Arc::new(Mutex::new(SseBroadcaster::new()));
    alert::set_broadcaster(Arc::clone(&sse_broadcaster));
    alert::set_database(Arc::clone(&database));
    alert::set_webhook(webhook_dispatcher);

    // SIEM forwarder — reads config from environment or defaults to disabled
    let siem_config = siem_forwarder::SiemConfig {
        enabled: std::env::var("WIDPS_SIEM_ENABLED").unwrap_or_default() == "1",
        target_host: std::env::var("WIDPS_SIEM_HOST").unwrap_or_else(|_| "127.0.0.1".to_string()),
        target_port: std::env::var("WIDPS_SIEM_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(514),
        protocol: if std::env::var("WIDPS_SIEM_TCP").unwrap_or_default() == "1" {
            siem_forwarder::SiemProtocol::Tcp
        } else {
            siem_forwarder::SiemProtocol::Udp
        },
        format: match std::env::var("WIDPS_SIEM_FORMAT").unwrap_or_default().as_str() {
            "cef" => siem_forwarder::SiemFormat::Cef,
            "syslog" => siem_forwarder::SiemFormat::Syslog,
            _ => siem_forwarder::SiemFormat::Json,
        },
        ..Default::default()
    };
    let _siem = siem_forwarder::spawn_siem_listener(Arc::clone(&sse_broadcaster), siem_config);

    // Honeypot monitor — watches for devices connecting to the fake AP
    let _honeypot = honeypot::spawn_monitor(
        Arc::clone(&threat_scorer),
        Arc::clone(&sse_broadcaster),
    );

    // Behavioral profiler — tracks per-device long-term patterns
    let profiler: behavioral_profiler::SharedProfiler = Arc::new(Mutex::new(behavioral_profiler::BehavioralProfiler::new()));
    log_info!("main", "Behavioral profiler initialized");

    // Set global reference for API access
    *behavioral_profiler::SHARED_PROFILER.lock().unwrap() = Some(Arc::clone(&profiler));

    // Threat Intelligence Platform
    let threat_intel: threat_intel::SharedThreatIntel = Arc::new(Mutex::new(threat_intel::ThreatIntelPlatform::new()));
    *threat_intel::SHARED_INTEL.lock().unwrap() = Some(Arc::clone(&threat_intel));
    // Register known SSIDs for similarity detection
    {
        let wl = whitelist.lock().unwrap();
        let known_ssids: Vec<String> = wl.get_all().into_iter().map(|(ssid, _)| ssid).collect();
        threat_intel.lock().unwrap().register_known_ssids(&known_ssids);
    }
    log_info!("main", "Threat intelligence platform initialized");

    let contain_policy = containment::ContainmentEngine::load_policy_from_db(&database.lock().unwrap());
    let containment: containment::SharedContainment = Arc::new(containment::ContainmentEngine::new(
        contain_policy,
        Arc::clone(&database),
        Some(Arc::clone(&whitelist)),
    ));
    let active: detect::active::SharedActive = Arc::new(detect::active::ActiveEngine::new(detect::active::ActiveEngine::load_or_init(&database), detect::active::KillSwitch::from_env(), Box::new(Arc::clone(&database))));

    // Background maintenance thread (containment TTL, sensor drop watchdog, data/log retention + auto-archive)
    {
        let db_clone = Arc::clone(&database);
        let flags_clone = Arc::clone(&config_flags);
        let contain_clone = Arc::clone(&containment);
        let runtime_clone = Arc::clone(&runtime);
        std::thread::spawn(move || {
            let mut tick: u64 = 0;
            let mut prev_dropped: u64 = 0;
            loop {
                std::thread::sleep(Duration::from_secs(60));
                tick = tick.wrapping_add(1);

                let expired = contain_clone.expire_stale();
                if expired > 0 {
                    log_info!("containment", "Expired temporary quarantines", "count" => expired);
                }

                // Sensor self-protection watchdog: monitor capture queue drops
                let stats = runtime_clone.pipeline_stats();
                let drop_delta = stats.dropped.saturating_sub(prev_dropped);
                prev_dropped = stats.dropped;
                if drop_delta >= 25 {
                    log_warn!(
                        "sensor_watchdog",
                        "Frame capture queue experienced sustained packet drops",
                        "dropped_last_60s" => drop_delta,
                        "total_dropped" => stats.dropped
                    );
                    alert::fire_from(
                        "sensor_watchdog",
                        None,
                        alert::Severity::Medium,
                        "Sensor Watchdog: Frame Queue Drops",
                        &format!("Dropped {} frames in the last 60s (total dropped: {}). Check CPU load or RF saturation.", drop_delta, stats.dropped),
                    );
                }

                if tick % 5 != 0 {
                    continue;
                }

                let retention = flags_clone.retention_days.load(std::sync::atomic::Ordering::Acquire);
                let archive_hours = flags_clone.auto_archive_hours.load(std::sync::atomic::Ordering::Acquire);

                if let Ok(db) = db_clone.lock() {
                    if retention > 0 {
                        let pruned_alerts = db.prune_alerts_older_than(retention);
                        let pruned_preds = db.prune_predictions_older_than(retention);
                        let pruned_logs = logger::prune_logs_older_than(retention);
                        if pruned_alerts > 0 || pruned_preds > 0 || pruned_logs > 0 {
                            log_info!(
                                "maintenance",
                                "Retention pruning complete",
                                "alerts" => pruned_alerts,
                                "predictions" => pruned_preds,
                                "log_files" => pruned_logs,
                                "retention_days" => retention
                            );
                        }
                    }

                    if archive_hours > 0 {
                        let archived = db.auto_archive_older_than(archive_hours);
                        if archived > 0 {
                            log_info!("maintenance", "Auto-archived aged alerts", "archived" => archived, "hours" => archive_hours);
                        }
                    }
                }
            }
        });
        log_info!("main", "Background maintenance thread started");
    }

    web::spawn(
        std::env::var("WIDPS_BIND").unwrap_or_else(|_| "127.0.0.1:8787".to_string()),
        legacy::ApiCtx {
            runtime: Arc::clone(&runtime),
            ap_store: Arc::clone(&ap_store),
            current_channel: Arc::clone(&current_channel),
            client_tracker: Arc::clone(&client_tracker),
            packets_per_second: Arc::clone(&packets_per_second),
            traffic_history: Arc::clone(&traffic_history),
            ml_prediction: Arc::clone(&ml_prediction),
            ml_bridge: Some(Arc::clone(&ml)),
            threat_scorer: Arc::clone(&threat_scorer),
            sse_broadcaster: Arc::clone(&sse_broadcaster),
            config_flags: Arc::clone(&config_flags),
            database: Arc::clone(&database),
            webhook_config: Arc::clone(&webhook_config),
            containment: Arc::clone(&containment),
            recon_tracker: Arc::clone(&recon_tracker),
            channel_pin: Arc::clone(&channel_pin),
            active: Arc::clone(&active),
        },
        auth::AuthConfig::from_env(),
    );

    let (cap_opt, cap_perm_denied) = if replay_path.is_some() {
        (None, false)
    } else {
        match capture::open_monitor_once(&iface) {
            Ok(cap) => (Some(cap), false),
            Err(capture::OpenMonitorError::PermissionDenied(_)) => (None, true),
            Err(capture::OpenMonitorError::Unavailable(_)) => (None, false),
        }
    };

    runtime.set_capture_mode(if cap_opt.is_some() || replay_path.is_some() {
        legacy::CaptureMode::Live
    } else {
        legacy::CaptureMode::Simulated
    });

    let sim_attacks = std::env::var("WIDPS_SIMULATE_ATTACKS").as_deref() == Ok("1");
    if replay_path.is_some() || cap_opt.is_some() || !sim_attacks {
        if replay_path.is_none() {
            channel_hopper::spawn(
                iface.clone(),
                Arc::clone(&current_channel),
                Arc::clone(&config_flags.hop_interval_ms),
                Arc::clone(&config_flags.hopping_enabled),
                Arc::clone(&config_flags.band_mode),
                Arc::clone(&channel_pin),
            );
        }
        if cap_opt.is_some() {
            let watchdog_pps = Arc::clone(&packets_per_second);
            let watchdog_iface = iface.clone();
            std::thread::Builder::new().name("widps-rf-watchdog".into()).spawn(move || {
                let mut active_baseline = false;
                let mut zero_secs: u64 = 0;
                let mut last_alert: Option<Instant> = None;
                loop {
                    std::thread::sleep(Duration::from_secs(5));
                    let pps = watchdog_pps.load(Ordering::Relaxed);
                    if pps >= 5 {
                        active_baseline = true;
                        zero_secs = 0;
                    } else if active_baseline && pps == 0 && std::path::Path::new(&format!("/sys/class/net/{}", watchdog_iface)).exists() {
                        zero_secs += 5;
                        if zero_secs >= 15 && last_alert.is_none_or(|t| t.elapsed() >= Duration::from_secs(120)) {
                            last_alert = Some(Instant::now());
                            alert::fire_from(
                                "rf_watchdog",
                                None,
                                alert::Severity::High,
                                "Sensor Blind / Possible RF Jamming",
                                &format!("Interface {} dropped to 0 pkt/s for {}s after prior active traffic (possible broadband RF jamming or driver stall).", watchdog_iface, zero_secs),
                            );
                        }
                    } else {
                        zero_secs = 0;
                    }
                }
            }).ok();
        }
        let mut seen_aps: HashSet<String> = HashSet::new();
        // Phones rotate the hotspot BSSID, so alert once per SSID per hour, not once per BSSID.
        let mut hotspot_last_alert: HashMap<String, Instant> = HashMap::new();
        let mut known_ssids_live: HashSet<String> = HashSet::new();
        let mut rogue_detector = RogueApDetector::new();
        let mut deauth_detector = DeauthFloodDetector::new();
        let mut eapol_detector = EapolDetector::new();
        let mut karma_detector = KarmaDetector::new();
        let mut sequence_detector = SequenceAnomalyDetector::new();
        let mut probe_flood_detector = ProbeFloodDetector::new();
        let mut beacon_flood_detector = BeaconFloodDetector::new();
        let mut auth_flood_detector = AuthFloodDetector::new();
        let mut fingerprint_store = FingerprintStore::new();
        let mut ml_gate = ml_bridge::PredictionGate::new();
        let mut blacklist_watch = passive_block::BlacklistWatch::new(passive_block::REALERT_INTERVAL);
        let mut quarantine_watch = passive_block::BlacklistWatch::new(passive_block::REALERT_INTERVAL);
        let mut ml_attribution = ml_bridge::WindowAttribution::new();
        let mut ml_frame_timer = ml_bridge::InterFrameTimer::new();
        let mut ap_last_seen: HashMap<String, Instant> = HashMap::new();
        let mut last_ap_prune = Instant::now();
        let mut cached_quarantines: HashSet<String> = HashSet::new();
        let mut last_q_refresh = Instant::now() - Duration::from_secs(10);
        let mut ml_persistence: HashMap<String, (String, Instant, u8)> = HashMap::new();

        if let Some(ref rp) = replay_path {
            println!("WIDPS Offline PCAP Replay Started on {} (loop={})", rp, replay_loop);
        } else if cap_opt.is_some() {
            println!("WIDPS Hardware Scanner Started on {} (monitor mode active)", iface);
        } else {
            println!("[WIDPS] Interface {} not available at startup. Watching for hot-plug attachment...", iface);
        }

        let (frame_tx, frame_rx) = std::sync::mpsc::sync_channel::<capture::CapturedFrame>(capture::FRAME_QUEUE_CAPACITY);
        let (cap_channel, cap_runtime, proc_runtime) = (Arc::clone(&current_channel), Arc::clone(&runtime), Arc::clone(&runtime));
        let proc_containment = Arc::clone(&containment);
        let proc_recon = Arc::clone(&recon_tracker);
        let mut last_reset_epoch = proc_runtime.reset_epoch();
        // Detection runs on its own thread so a slow detector, lock or disk write never stalls libpcap.
        let processor = std::thread::Builder::new().name("widps-processor".into()).spawn(move || {
        for captured in frame_rx {
            let cur_epoch = proc_runtime.reset_epoch();
            if cur_epoch != last_reset_epoch {
                last_reset_epoch = cur_epoch;
                seen_aps.clear();
                known_ssids_live.clear();
                ap_last_seen.clear();
                rogue_detector = RogueApDetector::new();
                deauth_detector = DeauthFloodDetector::new();
                eapol_detector = EapolDetector::new();
                karma_detector = KarmaDetector::new();
                sequence_detector = SequenceAnomalyDetector::new();
                probe_flood_detector = ProbeFloodDetector::new();
                beacon_flood_detector = BeaconFloodDetector::new();
                auth_flood_detector = AuthFloodDetector::new();
                fingerprint_store = FingerprintStore::new();
                blacklist_watch = passive_block::BlacklistWatch::new(passive_block::REALERT_INTERVAL);
                quarantine_watch = passive_block::BlacklistWatch::new(passive_block::REALERT_INTERVAL);
                let _ = ml_attribution.take_dominant();
                ml_persistence.clear();
                proc_recon.lock().unwrap().clear_all();
                log_info!("processor", "Cleared runtime detector state after capture reset");
            }
            if last_q_refresh.elapsed() >= Duration::from_secs(2) {
                cached_quarantines = proc_containment.active_mac_set();
                last_q_refresh = Instant::now();
            }
            if last_ap_prune.elapsed() >= Duration::from_secs(60) {
                last_ap_prune = Instant::now();
                prune_ap_store(&ap_store, &mut ap_last_seen, &mut seen_aps, last_ap_prune);
            }
            proc_runtime.note_processed();
            let data: &[u8] = &captured.data;
            let channel = captured.channel;

            let rt = match radiotap::parse(data) {
                Some(r) => r,
                None => continue,
            };

            let parsed = match frame::parse_frame(data, rt.header_len, rt.rssi) {
                Some(f) => f,
                None => {
                    if let Some(eapol) = frame::parse_eapol_frame(data, rt.header_len) {
                        proc_recon.lock().unwrap().observe_eapol(&eapol.bssid, eapol.message_num);
                        if eapol_detector.process(&eapol.bssid, &eapol.src, &eapol.dst, eapol.message_num, eapol.retry) {
                            proc_recon.lock().unwrap().note_stage(&eapol.bssid, &format!("EAPOL M{} Replay / PMKID Burst", eapol.message_num));
                            threat_scorer.lock().unwrap().add_evidence(
                                &eapol.bssid,
                                None,
                                "eapol_detector",
                                35.0,
                                &format!("EAPOL M{} anomaly/replay detected with peer {}", eapol.message_num, eapol.dst),
                            );
                            mark_ap_threat(&ap_store, &eapol.bssid, if eapol.message_num == 3 { "Malicious" } else { "Suspicious" });
                            threat_intel.lock().unwrap().report_detection(&eapol.bssid, "eapol_detector", if eapol.message_num == 3 { "Critical" } else { "High" });
                            maybe_auto_quarantine(&eapol.bssid, "eapol_detector", "EAPOL handshake hijack/replay threshold exceeded", &threat_scorer, &proc_containment);
                        }
                    }
                    continue;
                }
            };

            let frame_ts = captured.ts;
            {
                let is_wl_mac = whitelist.lock().unwrap().has_bssid(&parsed.bssid);
                let recon_out = proc_recon.lock().unwrap().observe_frame(
                    &parsed,
                    channel,
                    &oui_db.lookup(&parsed.bssid),
                    is_wl_mac,
                );
                if recon_out.tsf_reset_alert {
                    alert::fire_from(
                        "recon_forensics",
                        Some(&parsed.bssid),
                        alert::Severity::High,
                        "Hardware TSF Clock Reset Detected",
                        &format!("BSSID {} (SSID: '{}') reset its 64-bit hardware TSF timestamp repeatedly on Ch {} — strong indicator of BSSID spoofing.", parsed.bssid, parsed.ssid.as_deref().unwrap_or("<hidden>"), channel),
                    );
                    threat_scorer.lock().unwrap().add_evidence(&parsed.bssid, parsed.ssid.as_deref(), "fingerprint", 25.0, "Repeated 64-bit TSF hardware clock reset");
                }
                if recon_out.csa_hijack_alert {
                    alert::fire_from(
                        "csa_detector",
                        Some(&parsed.bssid),
                        alert::Severity::High,
                        "Forged CSA / Quiet Channel-Switch Injection",
                        &format!("BSSID {} transmitted repeated 802.11h CSA/Quiet channel-switch directives (target Ch {:?}) — possible channel-hijack or Kr00k trigger.", parsed.bssid, parsed.csa_channel),
                    );
                    threat_scorer.lock().unwrap().add_evidence(&parsed.bssid, parsed.ssid.as_deref(), "rogue_ap", 24.0, "Repeated CSA/Quiet channel-switch IE burst");
                }
                if recon_out.nav_abuse_alert {
                    alert::fire_from(
                        "nav_abuse",
                        Some(&parsed.bssid),
                        alert::Severity::High,
                        "Virtual Carrier-Sense NAV Jamming",
                        &format!("BSSID {} flooded high Duration/NAV values ({} us) on Ch {} to silence neighboring stations.", parsed.bssid, parsed.duration, channel),
                    );
                    threat_scorer.lock().unwrap().add_evidence(&parsed.bssid, parsed.ssid.as_deref(), "beacon_flood", 22.0, "High-duration NAV reservation flood");
                }
                if recon_out.slow_deauth_alert {
                    alert::fire_from(
                        "deauth_slow",
                        Some(&parsed.bssid),
                        alert::Severity::High,
                        "Low-and-Slow Deauthentication Coercion",
                        &format!("BSSID {} emitted sustained low-rate Deauth/Disassoc frames (Reason {}) within 60s.", parsed.bssid, parsed.reason_code),
                    );
                    threat_scorer.lock().unwrap().add_evidence(&parsed.bssid, parsed.ssid.as_deref(), "deauth_detector", 24.0, "Low-and-slow deauth coercion across 60s");
                }
            }

            {
                let bridge = ml.as_ref();
                let ml_frame = FrameForMl {
                    fc_type: 0, // frame::parse_frame only returns 802.11 management frames
                    fc_subtype: match parsed.frame_type {
                        FrameType::Beacon => 8,
                        FrameType::ProbeRequest => 4,
                        FrameType::ProbeResponse => 5,
                        FrameType::Deauth => 12,
                        FrameType::Disassoc => 10,
                        FrameType::Auth => 11,
                        FrameType::AssocRequest => 0,
                        FrameType::Other => 13,
                    },
                    bssid: parsed.bssid.clone(),
                    channel,
                    dst: parsed.dst.clone(),
                    src: parsed.src.clone(),
                    rssi: parsed.rssi.unwrap_or(-90),
                    frame_length: data.len() as u16,
                    duration: parsed.duration,
                    protected: if parsed.protected { 1 } else { 0 },
                    retry: if parsed.retry { 1 } else { 0 },
                    reason_code: parsed.reason_code,
                    seq_num: parsed.seq_num.unwrap_or(0),
                    inter_frame_time: ml_frame_timer.next(frame_ts),
                    timestamp: frame_ts,
                };
                bridge.send_frame(&ml_frame);
            }

            // Remember which BSSID produced the attack-type frames in this ML window.
            ml_attribution.record(
                &parsed.bssid,
                matches!(
                    parsed.frame_type,
                    FrameType::Deauth | FrameType::Disassoc | FrameType::Auth | FrameType::AssocRequest
                ),
            );

            match parsed.frame_type {
                FrameType::Beacon => {
                    counters.beacon.fetch_add(1, Ordering::Relaxed);
                    let ssid = parsed.ssid.clone().unwrap_or_else(|| "<hidden>".to_string());
                    let now_str = chrono::Local::now().format("%H:%M:%S").to_string();
                    let vendor = oui_db.lookup(&parsed.bssid);
                    let rssi_val = parsed.rssi.unwrap_or(-70);
                    let security = parsed.security.clone().unwrap_or_else(|| "OPEN".to_string());
                    let ap_channel = parsed.ds_channel.unwrap_or(channel);

                    let is_rogue = rogue_detector.process(
                        &ssid,
                        &parsed.bssid,
                        ap_channel,
                        parsed.rssi,
                        &security,
                        &oui_db,
                        &whitelist.lock().unwrap(),
                    );
                    let (cat, randomized_mac) = {
                        let wl = whitelist.lock().unwrap();
                        classify_ap_category(&ssid, &parsed.bssid, &security, &vendor, &wl, is_rogue)
                    };

                    {
                        let mut store = ap_store.lock().unwrap();
                        let entry = store.entry(parsed.bssid.clone()).or_insert_with(|| ScannedAp {
                            id: format!("ap-{}", parsed.bssid.replace(':', "")),
                            ssid: ssid.clone(),
                            bssid: parsed.bssid.clone(),
                            channel: ap_channel,
                            rssi: rssi_val,
                            vendor: vendor.clone(),
                            encryption: security.clone(),
                            beacon_interval_ms: 100,
                            client_count: 0,
                            status: if is_rogue { "Malicious".into() } else { "Normal".into() },
                            category: cat.to_string(),
                            randomized_mac,
                            is_quarantined: false,
                            first_seen: now_str.clone(),
                            last_seen: now_str.clone(),
                            rssi_history: Vec::with_capacity(20),
                        });
                        ap_last_seen.insert(parsed.bssid.clone(), Instant::now());

                        if (!ssid.is_empty() && ssid != "<hidden>" && !ssid.starts_with("<unresolved")) || entry.ssid == "<hidden>" || entry.ssid.starts_with("<unresolved") {
                            entry.ssid = ssid.clone();
                        }
                        entry.channel = ap_channel;
                        entry.rssi = rssi_val;
                        entry.encryption = security.clone();
                        entry.last_seen = now_str;
                        if is_rogue {
                            entry.status = "Malicious".into();
                            entry.category = "RogueThreat".into();
                        } else if entry.status == "Normal" {
                            entry.category = cat.to_string();
                        }
                        entry.push_rssi(rssi_val);
                    }

                    if !ssid.is_empty() && ssid != "<hidden>" {
                        known_ssids_live.insert(ssid.clone());
                    }
                    threat_intel.lock().unwrap().observe(
                        &parsed.bssid,
                        Some(&ssid),
                        ap_channel,
                        Some(&security),
                        &oui_db,
                    );

                    let key = format!("{}|{}", ssid, parsed.bssid);
                    if seen_aps.insert(key) {
                        println!(
                            "[NEW AP] CH:{} | SSID:{} | BSSID:{} | RSSI:{} | Vendor:{} | Category:{}",
                            ap_channel,
                            ssid,
                            parsed.bssid,
                            parsed.rssi.map(|r| r.to_string()).unwrap_or_else(|| "?".into()),
                            vendor,
                            cat
                        );
                        database.lock().unwrap().insert_network(
                            &parsed.bssid, &ssid, ap_channel, rssi_val, &vendor, &security,
                            if is_rogue { "Malicious" } else { "Normal" },
                        );
                        let hotspot_due = cat == "PersonalHotspot"
                            && hotspot_last_alert
                                .get(&ssid)
                                .is_none_or(|t| t.elapsed() >= Duration::from_secs(3600));
                        if hotspot_due && config_flags.hotspot_alerts_enabled.load(Ordering::Relaxed) {
                            if hotspot_last_alert.len() > 1024 {
                                hotspot_last_alert.retain(|_, t| t.elapsed() < Duration::from_secs(3600));
                            }
                            hotspot_last_alert.insert(ssid.clone(), Instant::now());
                            alert::fire_from(
                                "hotspot_monitor",
                                Some(&parsed.bssid),
                                alert::Severity::Low,
                                "Personal Hotspot Detected",
                                &format!("SSID: {} | BSSID: {} | CH: {} | Vendor: {} | Sec: {}", ssid, parsed.bssid, ap_channel, vendor, security),
                            );
                        }
                    }

                    let is_observing_ap = proc_recon.lock().unwrap().is_observing(&parsed.bssid);
                    if parsed.rssi.is_some() && !is_observing_ap {
                        threat_scorer.lock().unwrap().observe_rssi(&parsed.bssid, Some(&ssid), rssi_val, channel, parsed.ds_channel, cat == "AuthorizedInfra");
                    }
                    if is_rogue {
                        proc_recon.lock().unwrap().note_stage(&parsed.bssid, "Shared SSID / Cipher Mismatch");
                        if !is_observing_ap {
                            threat_scorer.lock().unwrap().add_evidence(
                                &parsed.bssid, Some(&ssid), "rogue_ap", 22.0,
                                "Rogue AP / Evil Twin rule triggered on shared/existing SSID",
                            );
                            threat_intel.lock().unwrap().report_detection(&parsed.bssid, "rogue_ap", "High");
                            maybe_auto_quarantine(&parsed.bssid, "rogue_ap", &format!("Rogue AP / Evil Twin rule triggered on {}", ssid), &threat_scorer, &proc_containment);
                        }
                        if let Ok(guard) = honeypot::SHARED_MONITOR.lock() {
                            if let Some(ref hm) = *guard {
                                hm.lock().unwrap().mark_suspected_rogue_operator(&parsed.bssid, &format!("Evil Twin candidate on {}", ssid));
                            }
                        }
                    }

                    if data.len() > rt.header_len + 36 {
                        let fp = fingerprint::extract_fingerprint(data, rt.header_len + 36);
                        if let Some(mismatch) = fingerprint_store.check_and_store(&parsed.bssid, &fp) {
                            proc_recon.lock().unwrap().note_stage(&mismatch.bssid, "IE Fingerprint Drift");
                            if !is_observing_ap {
                                threat_scorer.lock().unwrap().add_evidence(
                                    &mismatch.bssid,
                                    Some(&ssid),
                                    "fingerprint",
                                    20.0,
                                    &format!("Device fingerprint changed (hash {:x} → {:x}) — possible hardware swap or Evil Twin", mismatch.old_hash, mismatch.new_hash),
                                );
                                mark_ap_threat(&ap_store, &mismatch.bssid, "Suspicious");
                            }
                        }
                    }

                    karma_detector.register_beacon_ssid(&ssid);
                    if beacon_flood_detector.process(&parsed.bssid, &ssid) {
                        threat_scorer.lock().unwrap().add_evidence(
                            &parsed.bssid, Some(&ssid), "beacon_flood", 25.0,
                            "Excessive beacon rate detected (>=50/s)",
                        );
                        mark_ap_threat(&ap_store, &parsed.bssid, "Suspicious");
                    }
                    if let Some(seq) = parsed.seq_num {
                        if let Some(seq_score) = sequence_detector.process(&parsed.bssid, seq, FrameType::Beacon, "Beacon", Some(&ssid), parsed.retry, parsed.is_qos, parsed.rssi) {
                            threat_scorer.lock().unwrap().add_evidence(
                                &parsed.bssid, Some(&ssid), "sequence_anomaly", 25.0,
                                &format!("802.11 sequence number spoofing detected (anomaly {:.1})", seq_score),
                            );
                            mark_ap_threat(&ap_store, &parsed.bssid, "Suspicious");
                            maybe_auto_quarantine(&parsed.bssid, "sequence_anomaly", "802.11 sequence anomaly threshold exceeded", &threat_scorer, &proc_containment);
                        }
                    }
                }
                FrameType::ProbeResponse => {
                    counters.probe_resp.fetch_add(1, Ordering::Relaxed);
                    let ssid = parsed.ssid.clone().unwrap_or_else(|| "<hidden>".to_string());
                    let now_str = chrono::Local::now().format("%H:%M:%S").to_string();
                    let vendor = oui_db.lookup(&parsed.bssid);
                    let rssi_val = parsed.rssi.unwrap_or(-70);
                    let security = parsed.security.clone().unwrap_or_else(|| "OPEN".to_string());
                    let ap_channel = parsed.ds_channel.unwrap_or(channel);
                    let is_karma = karma_detector.process_probe_response(&ssid, &parsed.bssid, &parsed.dst);
                    let (cat, randomized_mac) = {
                        let wl = whitelist.lock().unwrap();
                        classify_ap_category(&ssid, &parsed.bssid, &security, &vendor, &wl, is_karma)
                    };

                    {
                        let mut store = ap_store.lock().unwrap();
                        let entry = store.entry(parsed.bssid.clone()).or_insert_with(|| ScannedAp {
                            id: format!("ap-{}", parsed.bssid.replace(':', "")),
                            ssid: ssid.clone(),
                            bssid: parsed.bssid.clone(),
                            channel: ap_channel,
                            rssi: rssi_val,
                            vendor: vendor.clone(),
                            encryption: security.clone(),
                            beacon_interval_ms: 100,
                            client_count: 0,
                            status: if is_karma { "Malicious".into() } else { "Normal".into() },
                            category: cat.to_string(),
                            randomized_mac,
                            is_quarantined: false,
                            first_seen: now_str.clone(),
                            last_seen: now_str.clone(),
                            rssi_history: Vec::with_capacity(20),
                        });
                        ap_last_seen.insert(parsed.bssid.clone(), Instant::now());

                        if (!ssid.is_empty() && ssid != "<hidden>" && !ssid.starts_with("<unresolved")) || entry.ssid == "<hidden>" || entry.ssid.starts_with("<unresolved") {
                            entry.ssid = ssid.clone();
                        }
                        entry.channel = ap_channel;
                        entry.rssi = rssi_val;
                        entry.encryption = security.clone();
                        entry.last_seen = now_str;
                        if is_karma {
                            entry.status = "Malicious".into();
                            entry.category = "RogueThreat".into();
                        } else if entry.status == "Normal" {
                            entry.category = cat.to_string();
                        }
                        entry.push_rssi(rssi_val);
                    }

                    if !ssid.is_empty() && ssid != "<hidden>" {
                        known_ssids_live.insert(ssid.clone());
                    }
                    threat_intel.lock().unwrap().observe(
                        &parsed.bssid,
                        Some(&ssid),
                        ap_channel,
                        Some(&security),
                        &oui_db,
                    );

                    if parsed.rssi.is_some() {
                        threat_scorer.lock().unwrap().observe_rssi(&parsed.bssid, Some(&ssid), rssi_val, channel, parsed.ds_channel, cat == "AuthorizedInfra");
                    }
                    if is_karma {
                        threat_scorer.lock().unwrap().add_evidence(
                            &parsed.bssid, Some(&ssid), "karma_detector", 35.0,
                            "Karma/MANA behavior: answered 5+ distinct unadvertised SSIDs",
                        );
                        threat_intel.lock().unwrap().report_detection(&parsed.bssid, "karma", "High");
                        maybe_auto_quarantine(&parsed.bssid, "karma_detector", "Karma/MANA probe-response attack detected", &threat_scorer, &proc_containment);
                    }
                    if config_flags.client_tracking_enabled.load(Ordering::Relaxed) {
                        client_tracker.lock().unwrap().record_association(&parsed.dst, &parsed.bssid, Some(&ssid), channel, parsed.rssi);
                    }
                    if let Some(seq) = parsed.seq_num {
                        if let Some(seq_score) = sequence_detector.process(&parsed.bssid, seq, FrameType::ProbeResponse, "ProbeResponse", Some(&ssid), parsed.retry, parsed.is_qos, parsed.rssi) {
                            threat_scorer.lock().unwrap().add_evidence(
                                &parsed.bssid, Some(&ssid), "sequence_anomaly", 25.0,
                                &format!("ProbeResponse sequence anomaly detected (anomaly {:.1})", seq_score),
                            );
                            mark_ap_threat(&ap_store, &parsed.bssid, "Suspicious");
                            maybe_auto_quarantine(&parsed.bssid, "sequence_anomaly", "802.11 sequence anomaly threshold exceeded", &threat_scorer, &proc_containment);
                        }
                    }
                }
                FrameType::ProbeRequest => {
                    counters.probe_req.fetch_add(1, Ordering::Relaxed);
                    let ssid_str = parsed.ssid.clone().unwrap_or_else(|| "<hidden>".to_string());
                    if probe_flood_detector.process(&parsed.src, &ssid_str) {
                        threat_scorer.lock().unwrap().add_evidence(
                            &parsed.src, parsed.ssid.as_deref(), "probe_flood", 20.0,
                            "High-rate probe request flood detected",
                        );
                    }
                    if let Some(seq) = parsed.seq_num {
                        if let Some(seq_score) = sequence_detector.process(&parsed.src, seq, FrameType::ProbeRequest, "ProbeRequest", parsed.ssid.as_deref(), parsed.retry, parsed.is_qos, parsed.rssi) {
                            threat_scorer.lock().unwrap().add_evidence(
                                &parsed.src, parsed.ssid.as_deref(), "sequence_anomaly", 20.0,
                                &format!("ProbeRequest sequence anomaly detected (anomaly {:.1})", seq_score),
                            );
                        }
                    }
                    if config_flags.client_tracking_enabled.load(Ordering::Relaxed) {
                        client_tracker.lock().unwrap().record_probe(&parsed.src, &ssid_str, channel, parsed.rssi);
                    }
                    if !ssid_str.is_empty() && ssid_str != "<hidden>" && !known_ssids_live.contains(&ssid_str) {
                        if let Ok(guard) = honeypot::SHARED_MONITOR.lock() {
                            if let Some(ref hm) = *guard {
                                hm.lock().unwrap().record_unserved_probe(&ssid_str, &parsed.src);
                            }
                        }
                    }
                    // Behavioral profiler: observe this device's probe behavior
                    {
                        let anomalies = profiler.lock().unwrap().observe(
                            &parsed.src,
                            parsed.ssid.as_deref(),
                            channel,
                            parsed.rssi,
                        );
                        if !anomalies.is_empty() {
                            behavioral_profiler::handle_anomalies(&parsed.src, &anomalies, &threat_scorer);
                        }
                    }
                }
                FrameType::Deauth | FrameType::Disassoc => {
                    if parsed.frame_type == FrameType::Deauth {
                        counters.deauth.fetch_add(1, Ordering::Relaxed);
                    } else {
                        counters.disassoc.fetch_add(1, Ordering::Relaxed);
                    }
                    let deauth_thresh = config_flags.deauth_threshold.load(Ordering::Relaxed);
                    let is_flood = deauth_detector.process_with_threshold(
                        parsed.frame_type,
                        &parsed.bssid,
                        &parsed.dst,
                        parsed.reason_code,
                        deauth_thresh,
                    );
                    if is_flood {
                        proc_recon.lock().unwrap().note_stage(&parsed.bssid, &format!("Deauth Flood Burst (Reason {})", parsed.reason_code));
                        threat_scorer.lock().unwrap().add_evidence(
                            &parsed.bssid, None, "deauth_detector", 35.0,
                            "Deauth/disassoc flood threshold exceeded",
                        );
                        mark_ap_threat(&ap_store, &parsed.bssid, "Malicious");
                        threat_intel.lock().unwrap().report_detection(&parsed.bssid, "deauth_flood", "Critical");
                        maybe_auto_quarantine(&parsed.bssid, "deauth_detector", "Deauth/Disassoc flood threshold exceeded", &threat_scorer, &proc_containment);
                        if let Ok(guard) = honeypot::SHARED_MONITOR.lock() {
                            if let Some(ref hm) = *guard {
                                hm.lock().unwrap().mark_deauth_source(&parsed.src);
                            }
                        }
                    }
                    if let Some(seq) = parsed.seq_num {
                        if let Some(seq_score) = sequence_detector.process(&parsed.bssid, seq, FrameType::Deauth, "Deauth/Disassoc", None, parsed.retry, parsed.is_qos, parsed.rssi) {
                            threat_scorer.lock().unwrap().add_evidence(
                                &parsed.bssid, None, "sequence_anomaly", 25.0,
                                &format!("Deauth sequence anomaly detected (anomaly {:.1})", seq_score),
                            );
                            mark_ap_threat(&ap_store, &parsed.bssid, "Suspicious");
                        }
                    }
                    if config_flags.client_tracking_enabled.load(Ordering::Relaxed) {
                        client_tracker.lock().unwrap().record_deauth_victim(&parsed.dst);
                    }
                }
                FrameType::Auth | FrameType::AssocRequest => {
                    counters.auth.fetch_add(1, Ordering::Relaxed);
                    if config_flags.client_tracking_enabled.load(Ordering::Relaxed) {
                        client_tracker.lock().unwrap().record_association(
                            &parsed.src,
                            &parsed.bssid,
                            parsed.ssid.as_deref(),
                            channel,
                            parsed.rssi,
                        );
                    }
                    if auth_flood_detector.process(&parsed.bssid, &parsed.src) {
                        threat_scorer.lock().unwrap().add_evidence(
                            &parsed.bssid, None, "auth_flood", 30.0,
                            "Authentication/association flood threshold exceeded",
                        );
                        mark_ap_threat(&ap_store, &parsed.bssid, "Suspicious");
                    }
                    if let Some(seq) = parsed.seq_num {
                        if let Some(seq_score) = sequence_detector.process(&parsed.src, seq, FrameType::Auth, "Auth/Assoc", None, parsed.retry, parsed.is_qos, parsed.rssi) {
                            threat_scorer.lock().unwrap().add_evidence(
                                &parsed.src, None, "sequence_anomaly", 20.0,
                                &format!("Auth/Assoc sequence anomaly detected (anomaly {:.1})", seq_score),
                            );
                        }
                    }
                }
                FrameType::Other => {
                    counters.other.fetch_add(1, Ordering::Relaxed);
                }
            }

            karma_detector.flush_pending();

            // Active quarantine watch: alert (rate-limited) if an already-quarantined transmitter stays active.
            if !cached_quarantines.is_empty() {
                let mut q_hits: Vec<String> = [&parsed.src, &parsed.bssid]
                    .iter()
                    .map(|m| m.to_ascii_uppercase())
                    .filter(|m| cached_quarantines.contains(m))
                    .collect();
                q_hits.dedup();
                for mac in q_hits {
                    if quarantine_watch.should_alert(&mac, Instant::now()) {
                        log_warn!("containment_watch", "Quarantined transmitter active on air", "mac" => mac.clone(), "channel" => channel);
                        alert::fire_from(
                            "containment_watch",
                            Some(&mac),
                            alert::Severity::High,
                            "Quarantined Device Active on Air",
                            &format!(
                                "Quarantined MAC {} transmitted {:?} on channel {} (BSSID {}, RSSI {}). Verify upstream AP/NAC enforcement.",
                                mac,
                                parsed.frame_type,
                                channel,
                                parsed.bssid,
                                parsed.rssi.map(|r| format!("{} dBm", r)).unwrap_or_else(|| "?".into())
                            ),
                        );
                    }
                }
            }

            // Passive blocking: alert (rate-limited) when a blacklisted transmitter or BSSID is active.
            if config_flags.passive_blocking_enabled.load(Ordering::Relaxed) {
                let mut hits: Vec<String> = {
                    let ti = threat_intel.lock().unwrap_or_else(|e| e.into_inner());
                    [&parsed.src, &parsed.bssid].iter().filter(|m| ti.is_blacklisted(m)).map(|m| m.to_string()).collect()
                };
                hits.dedup();
                for mac in hits {
                    if blacklist_watch.should_alert(&mac, std::time::Instant::now()) {
                        alert::fire_from("passive_blocking", Some(&mac), alert::Severity::Critical, "Blacklisted Device Active",
                            &format!("Blacklisted MAC {} transmitted a {:?} frame on channel {} (BSSID {}, RSSI {}). \
                                The sensor is passive and sends nothing; contain the device manually.",
                                mac, parsed.frame_type, channel, parsed.bssid,
                                parsed.rssi.map(|r| format!("{} dBm", r)).unwrap_or_else(|| "?".into())));
                    }
                }
            }

            // Feed ML predictions & SHAP explanations via Observation Gate + Multi-Window Persistence
            if let Some(pred) = ml_gate.take_new(&ml_prediction) {
                let window_bssid = ml_attribution.take_dominant();
                let target_bssid = pred.bssid.as_deref().or(window_bssid.as_deref());
                let min_conf = (config_flags.ml_confidence_pct.load(Ordering::Relaxed).clamp(50, 99) as f64) / 100.0;
                if pred.label != "Normal" && pred.confidence >= min_conf && pred.frame_count >= 8 {
                    if let Some(bssid) = target_bssid {
                        let bssid_up = bssid.to_ascii_uppercase();
                        let ap_ssid = ap_store.lock().unwrap().get(&bssid_up).map(|ap| ap.ssid.clone());
                        let is_trusted_ap = ap_ssid
                            .as_deref()
                            .is_some_and(|s| whitelist.lock().unwrap().is_trusted(s, &bssid_up));
                        let is_observing = proc_recon.lock().unwrap().is_observing(&bssid_up);

                        if !is_trusted_ap {
                            let now_ml = Instant::now();
                            let hits = match ml_persistence.get_mut(&bssid_up) {
                                Some((prev_lbl, ts, count)) if *prev_lbl == pred.label && now_ml.duration_since(*ts) <= Duration::from_secs(20) => {
                                    *ts = now_ml;
                                    *count = count.saturating_add(1);
                                    *count
                                }
                                _ => {
                                    ml_persistence.insert(bssid_up.clone(), (pred.label.clone(), now_ml, 1));
                                    1
                                }
                            };

                            let note = format!(
                                "ML classified {} ({:.0}% on {} frames)",
                                pred.label,
                                pred.confidence * 100.0,
                                pred.frame_count
                            );
                            proc_recon.lock().unwrap().note_stage(&bssid_up, &note);

                            if hits == 1 && !is_observing {
                                // First uncorroborated hit goes to Observation Bay instead of blind 70+ scoring
                                proc_recon.lock().unwrap().isolate_to_observe(&bssid_up, ap_ssid.as_deref(), &note);
                            } else if hits >= 2 && !is_observing {
                                threat_scorer.lock().unwrap().add_ml_evidence(
                                    &bssid_up,
                                    &pred.label,
                                    pred.confidence,
                                    pred.threat_score,
                                );
                                mark_ap_threat(&ap_store, &bssid_up, "Suspicious");
                                maybe_auto_quarantine(
                                    &bssid_up,
                                    "ml_onnx",
                                    &note,
                                    &threat_scorer,
                                    &proc_containment,
                                );
                            }
                        }
                    }
                    ml_bridge::persist_prediction(&database.lock().unwrap(), &pred, target_bssid);
                    if let Ok(json) = serde_json::to_string(&pred) {
                        sse_broadcaster.lock().unwrap().push("ml_prediction", &json);
                    }
                }
            }
        }
        }).expect("failed to start the frame processor");
        if let Some(ref rp) = replay_path {
            capture::replay::run_pcap_file(rp, replay_loop, frame_tx, cap_channel, cap_runtime);
        } else if let Some(cap) = cap_opt {
            capture::run(&iface, cap, frame_tx, cap_channel, cap_runtime);
        } else if cap_perm_denied {
            // Current process lacks CAP_NET_RAW; remain cleanly in standby without log spam.
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        } else {
            let cap = loop {
                std::thread::sleep(Duration::from_secs(5));
                match capture::open_monitor_once(&iface) {
                    Ok(c) => {
                        log_info!("capture", "Monitor interface attached dynamically", "interface" => iface.as_str());
                        cap_runtime.set_capture_mode(legacy::CaptureMode::Live);
                        break c;
                    }
                    Err(capture::OpenMonitorError::PermissionDenied(_)) => {
                        loop {
                            std::thread::sleep(Duration::from_secs(60));
                        }
                    }
                    Err(capture::OpenMonitorError::Unavailable(_)) => {}
                }
            };
            capture::run(&iface, cap, frame_tx, cap_channel, cap_runtime);
        }
        let _ = processor.join();
    } else {
        println!("[WIDPS] Interface {} not available. WIDPS_SIMULATE_ATTACKS=1 -> starting attack simulator...", iface);
            let initial_sim_aps = vec![
              ("CollegeWiFi", "AA:BB:CC:DD:EE:FF", 6, -42, "Cisco Systems", "WPA2-Enterprise"),
              ("CollegeWiFi-5G", "AA:BB:CC:DD:EE:00", 44, -55, "Cisco Systems", "WPA2-Enterprise"),
              ("Hostel_Block_C", "5C:F9:38:22:AB:10", 11, -62, "TP-Link", "WPA2-PSK"),
              ("eduroam", "00:1A:2B:3C:4D:5E", 1, -48, "Aruba Networks", "WPA2-Enterprise"),
              ("Lab304_IoT", "B8:27:EB:77:2C:19", 9, -65, "Raspberry Pi Foundation", "WPA2-PSK"),
              ("FreeCollegeWiFi", "3C:71:BF:44:21:98", 6, -38, "Espressif Inc.", "Open"),
            ];

            let now_str = chrono::Local::now().format("%H:%M:%S").to_string();
            {
                let mut store = ap_store.lock().unwrap();
                for (ssid, bssid, channel, rssi, vendor, enc) in initial_sim_aps {
                    store.insert(bssid.to_string(), ScannedAp {
                        id: format!("ap-{}", bssid.replace(':', "")),
                        ssid: ssid.to_string(),
                        bssid: bssid.to_string(),
                        channel,
                        rssi,
                        vendor: vendor.to_string(),
                        encryption: enc.to_string(),
                        beacon_interval_ms: 100,
                        client_count: 4,
                        status: if ssid.contains("Free") { "Suspicious".into() } else { "Normal".into() },
                        category: if ssid.contains("Free") { "RogueThreat".into() } else { "AuthorizedInfra".into() },
                        randomized_mac: client_tracker::is_randomized_mac(bssid),
                        is_quarantined: false,
                        first_seen: now_str.clone(),
                        last_seen: now_str.clone(),
                        rssi_history: vec![rssi],
                    });
                }
            }

            let mut loop_counter = 0;
            loop {
                std::thread::sleep(Duration::from_secs(2));
                let ch = (current_channel.load(Ordering::Relaxed) % 11) + 1;
                current_channel.store(ch, Ordering::Relaxed);

                let now = chrono::Local::now().format("%H:%M:%S").to_string();
                {
                    let mut store = ap_store.lock().unwrap();
                    for ap in store.values_mut() {
                        ap.last_seen = now.clone();
                        let jitter = (loop_counter as i8 % 7) - 3;
                        let new_rssi = (ap.rssi as i16 + jitter as i16).clamp(-95, -20) as i8;
                        ap.push_rssi(new_rssi);
                    }
                }

                loop_counter += 1;
                if loop_counter % 5 == 0 {
                    match loop_counter % 25 {
                        5 => alert::fire_from("simulator", None,
                            alert::Severity::Critical,
                            "Deauthentication Flood Detected (Simulated)",
                            "45 deauth/disassoc frames from BSSID AA:BB:CC:DD:EE:FF within 5s (target client: 00:11:22:33:44:55)",
                        ),
                        10 => alert::fire_from("simulator", None,
                            alert::Severity::High,
                            "Possible Rogue AP / Evil Twin (Simulated)",
                            "SSID: CollegeWiFi | BSSID: AA:BB:CC:DD:EE:FF | CH: 6 | RSSI: -42 | Vendor: Cisco Systems\nSSID: CollegeWiFi | BSSID: 99:88:77:66:55:44 | CH: 6 | RSSI: -45 | Vendor: Unknown\n>> Security differs between BSSIDs - strong Evil Twin indicator.",
                        ),
                        15 => alert::fire_from("simulator", None,
                            alert::Severity::High,
                            "MAC Spoofing / Sequence Anomaly Detected (Simulated)",
                            "Device MAC AA:BB:CC:DD:EE:FF (SSID: 'CollegeWiFi') exhibits severe sequence number anomalies.\nReason: Sequence number went backwards from 1205 to 452 (diff: -753) in 0.8s",
                        ),
                        20 => alert::fire_from("simulator", None,
                            alert::Severity::Medium,
                            "Probe Request Flood / Reconnaissance (Simulated)",
                            "Device MAC 00:11:22:33:44:55 sent 42 Probe Requests within 5s (latest requested SSID: 'CollegeWiFi').",
                        ),
                        0 => alert::fire_from("simulator", None,
                            alert::Severity::Medium,
                            "Possible Karma Attack (Simulated)",
                            "BSSID AA:BB:CC:DD:EE:FF answered client 00:11:22:33:44:55's probe for SSID 'MyHomeWiFi', which has no known legitimate beacon",
                        ),
                        _ => {}
                    }
                }
            }
        }
    }
