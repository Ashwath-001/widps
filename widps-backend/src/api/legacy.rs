use crate::detect::client_tracker::ClientTracker;
use crate::app::config::ConfigFlags;
use crate::store::db::Database;
use crate::ml::bridge::SharedPrediction;
use crate::capture::packet_stats::SharedTrafficHistory;
use crate::api::sse::SharedBroadcaster;
use crate::detect::threat_scorer::ThreatScorer;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};


pub type SharedConfigFlags = Arc<ConfigFlags>;
pub type SharedRuntimeState = Arc<RuntimeState>;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CaptureMode {
    Starting,
    Live,
    Simulated,
    Error,
    Idle,
}

impl CaptureMode {
    pub fn as_str(self) -> &'static str {
        match self {
            CaptureMode::Starting => "starting",
            CaptureMode::Live => "live",
            CaptureMode::Simulated => "simulated",
            CaptureMode::Error => "error",
            CaptureMode::Idle => "idle",
        }
    }
}

/// What the sensor is actually doing, so /api/status never reports a healthy default.
pub struct RuntimeState {
    mode: std::sync::atomic::AtomicU8,
    ml_running: std::sync::atomic::AtomicBool,
    iface: String,
    captured: std::sync::atomic::AtomicU64,
    enqueued: std::sync::atomic::AtomicU64,
    dropped: std::sync::atomic::AtomicU64,
    processed: std::sync::atomic::AtomicU64,
    ml_dropped: std::sync::atomic::AtomicU64,
    ml_restarts: std::sync::atomic::AtomicU64,
    reset_epoch: std::sync::atomic::AtomicU64,
}

/// Counters for the capture -> processing -> ML pipeline (frames since start).
#[derive(Debug, Clone, Copy, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PipelineStats {
    pub captured: u64,
    pub enqueued: u64,
    pub dropped: u64,
    pub processed: u64,
    pub queue_depth: u64,
    pub ml_dropped: u64,
    pub ml_restarts: u64,
}

impl RuntimeState {
    pub fn new(iface: &str) -> Self {
        use std::sync::atomic::AtomicU64;
        Self {
            mode: std::sync::atomic::AtomicU8::new(0),
            ml_running: std::sync::atomic::AtomicBool::new(false),
            iface: iface.to_string(),
            captured: AtomicU64::new(0),
            enqueued: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            processed: AtomicU64::new(0),
            ml_dropped: AtomicU64::new(0),
            ml_restarts: AtomicU64::new(0),
            reset_epoch: AtomicU64::new(0),
        }
    }
    pub fn bump_reset_epoch(&self) {
        self.reset_epoch.fetch_add(1, Ordering::Release);
    }
    pub fn reset_epoch(&self) -> u64 {
        self.reset_epoch.load(Ordering::Acquire)
    }
    pub fn note_captured(&self) {
        self.captured.fetch_add(1, Ordering::Relaxed);
    }
    pub fn note_enqueued(&self) {
        self.enqueued.fetch_add(1, Ordering::Relaxed);
    }
    pub fn note_dropped(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }
    pub fn note_processed(&self) {
        self.processed.fetch_add(1, Ordering::Relaxed);
    }
    pub fn note_ml_dropped(&self) {
        self.ml_dropped.fetch_add(1, Ordering::Relaxed);
    }
    pub fn note_ml_restart(&self) {
        self.ml_restarts.fetch_add(1, Ordering::Relaxed);
    }
    pub fn pipeline_stats(&self) -> PipelineStats {
        let enqueued = self.enqueued.load(Ordering::Relaxed);
        let processed = self.processed.load(Ordering::Relaxed);
        PipelineStats {
            captured: self.captured.load(Ordering::Relaxed),
            enqueued,
            dropped: self.dropped.load(Ordering::Relaxed),
            processed,
            queue_depth: enqueued.saturating_sub(processed),
            ml_dropped: self.ml_dropped.load(Ordering::Relaxed),
            ml_restarts: self.ml_restarts.load(Ordering::Relaxed),
        }
    }
    pub fn set_capture_mode(&self, m: CaptureMode) {
        self.mode.store(m as u8, Ordering::Release);
    }
    pub fn capture_mode(&self) -> CaptureMode {
        match self.mode.load(Ordering::Acquire) {
            1 => CaptureMode::Live,
            2 => CaptureMode::Simulated,
            3 => CaptureMode::Error,
            4 => CaptureMode::Idle,
            _ => CaptureMode::Starting,
        }
    }
    pub fn set_ml_running(&self, v: bool) {
        self.ml_running.store(v, Ordering::Release);
    }
    pub fn ml_running(&self) -> bool {
        self.ml_running.load(Ordering::Acquire)
    }
    pub fn interface_name(&self) -> String {
        match self.capture_mode() {
            CaptureMode::Simulated => format!("{} (not available)", self.iface),
            _ => self.iface.clone(),
        }
    }
}
pub type SharedDatabase = Arc<Mutex<Database>>;

/// Read CPU usage from /proc/stat (Linux-specific)
fn read_cpu_usage() -> u32 {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f32>().ok())
        .map(|load| (load * 25.0).min(100.0) as u32) // 4-core Pi: load 4.0 = 100%
        .unwrap_or(0)
}

/// Read memory usage from /proc/meminfo (Linux-specific)
fn read_memory_usage() -> u32 {
    let content = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mut total: u64 = 0;
    let mut available: u64 = 0;
    for line in content.lines() {
        if line.starts_with("MemTotal:") {
            total = line.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0);
        } else if line.starts_with("MemAvailable:") {
            available = line.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0);
        }
    }
    if total == 0 { return 0; }
    ((total - available) * 100 / total) as u32
}

/// Read Pi temperature from thermal zone (Linux-specific)
fn read_pi_temperature() -> u32 {
    std::fs::read_to_string("/sys/class/thermal/thermal_zone0/temp")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .map(|millideg| millideg / 1000)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannedAp {
    pub id: String,
    pub ssid: String,
    pub bssid: String,
    pub channel: u8,
    pub rssi: i8,
    pub vendor: String,
    pub encryption: String,
    pub beacon_interval_ms: u16,
    pub client_count: u32,
    pub status: String,
    pub category: String,
    pub randomized_mac: bool,
    pub is_quarantined: bool,
    pub first_seen: String,
    pub last_seen: String,
    /// Last 20 RSSI readings for sparkline visualization
    pub rssi_history: Vec<i8>,
}

const RSSI_HISTORY_SIZE: usize = 20;

impl ScannedAp {
    /// Push a new RSSI value into the ring buffer (keeps last 20)
    pub fn push_rssi(&mut self, rssi: i8) {
        self.rssi_history.push(rssi);
        if self.rssi_history.len() > RSSI_HISTORY_SIZE {
            self.rssi_history.remove(0);
        }
    }
}

pub type SharedApStore = Arc<Mutex<HashMap<String, ScannedAp>>>;
pub type SharedClientTracker = Arc<Mutex<ClientTracker>>;
pub type SharedThreatScorer = Arc<Mutex<ThreatScorer>>;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemStatusResponse {
    pub monitoring_active: bool,
    pub capture_mode: String,
    pub interface_name: String,
    pub current_channel: u8,
    pub nearby_ap_count: usize,
    pub connected_station_count: u32,
    pub packets_per_second: u32,
    pub ai_model_status: String,
    pub cpu_usage_pct: u32,
    pub memory_usage_pct: u32,
    pub pi_temperature_c: u32,
    pub detection_engine_status: String,
    pub sse_subscribers: usize,
    pub pipeline: PipelineStats,
}

/// Shared state the legacy JSON routes read.
#[derive(Clone)]
pub struct ApiCtx {
    pub runtime: SharedRuntimeState,
    pub ap_store: SharedApStore,
    pub current_channel: Arc<AtomicU8>,
    pub client_tracker: SharedClientTracker,
    pub packets_per_second: Arc<AtomicU32>,
    pub traffic_history: SharedTrafficHistory,
    pub ml_prediction: SharedPrediction,
    pub ml_bridge: Option<Arc<crate::ml::bridge::MlBridge>>,
    pub threat_scorer: SharedThreatScorer,
    pub sse_broadcaster: SharedBroadcaster,
    pub config_flags: SharedConfigFlags,
    pub database: SharedDatabase,
    pub webhook_config: crate::api::webhook::SharedWebhookConfig,
    pub containment: crate::detect::containment::SharedContainment,
    pub recon_tracker: Arc<Mutex<crate::detect::recon::ReconTracker>>,
    pub channel_pin: Arc<crate::capture::channel_hopper::ChannelPin>,
    pub active: crate::detect::active::SharedActive,
}

pub struct ApiResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
    pub csp: Option<&'static str>,
}

impl ApiResponse {
    pub fn json(status: u16, body: String) -> Self {
        Self { status, content_type: "application/json", body, csp: None }
    }
    fn html(body: String) -> Self {
        Self {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body,
            csp: Some("default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
        }
    }
}

/// Every pre-existing /api route, unchanged; authentication and CSRF run before this in web.rs.
pub fn handle(ctx: &ApiCtx, method: &str, raw_url: &str, body: &str, actor: &str) -> ApiResponse {
    let ApiCtx {
        runtime, ap_store, current_channel, client_tracker, packets_per_second, traffic_history,
        ml_prediction, ml_bridge, threat_scorer, sse_broadcaster, config_flags, database, webhook_config, containment,
        recon_tracker, channel_pin: _, active: _,
    } = ctx;
    let url_path = raw_url.split('?').next().unwrap_or(raw_url).trim_end_matches('/');
    let (status, body) = match url_path {
        "/api/alerts" => {
            if method == "POST" {
                // Check if this is a clear request
                let body_str = body.to_string();
                let payload = serde_json::from_str::<serde_json::Value>(&body_str).unwrap_or_default();
                if payload["action"] == "clear" && payload["confirm"] == "CLEAR" {
                    match archive_alerts(database, actor) {
                        Ok((n, file)) => {
                            (200, serde_json::json!({"status": "archived", "archived": n, "archive_file": file}).to_string())
                        }
                        Err(e) => (500, serde_json::json!({"error": "archive failed", "detail": e}).to_string()),
                    }
                } else if payload["action"] == "clear" {
                    (400, "{\"error\":\"confirmation required: send {\\\"action\\\":\\\"clear\\\",\\\"confirm\\\":\\\"CLEAR\\\"}\"}".to_string())
                } else {
                    (400, "{\"error\":\"unknown action\"}".to_string())
                }
            } else {
                let db = database.lock().unwrap();
                let rows = db.get_recent_alerts(200);
                (200, serde_json::to_string(&rows.iter().map(|r| {
                    serde_json::json!({
                        "id": r.id,
                        "time": r.timestamp,
                        "severity": r.severity,
                        "title": r.title,
                        "detail": r.detail,
                        "acknowledged": r.acknowledged,
                        "hmac_signature": r.hmac_signature,
                    })
                }).collect::<Vec<_>>()).unwrap_or_else(|_| "[]".into()))
            }
        }
        "/api/networks" | "/api/aps" => {
            let active_q = containment.active_mac_set();
            let tracker = client_tracker.lock().unwrap();
            let list: Vec<ScannedAp> = {
                let store = ap_store.lock().unwrap();
                store
                    .values()
                    .cloned()
                    .map(|mut ap| {
                        ap.client_count = tracker.clients_for_bssid(&ap.bssid);
                        ap.is_quarantined = active_q.contains(&ap.bssid.to_ascii_uppercase());
                        ap
                    })
                    .collect()
            };
            drop(tracker);
            (200, serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()))
        }
        "/api/status" => {
            let ap_count = ap_store.lock().unwrap().len();
            let ch = current_channel.load(Ordering::Acquire);
            let station_count = client_tracker.lock().unwrap().client_count() as u32;
            let pps = packets_per_second.load(Ordering::Acquire);
            let subs = sse_broadcaster.lock().unwrap().subscriber_count();

            let mode = runtime.capture_mode();
            let sys = SystemStatusResponse {
                monitoring_active: mode == CaptureMode::Live,
                capture_mode: mode.as_str().into(),
                interface_name: runtime.interface_name(),
                current_channel: ch,
                nearby_ap_count: ap_count,
                connected_station_count: station_count,
                packets_per_second: pps,
                ai_model_status: if runtime.ml_running() { "Running (Random Forest)".into() } else { "Not running".into() },
                cpu_usage_pct: read_cpu_usage(),
                memory_usage_pct: read_memory_usage(),
                pi_temperature_c: read_pi_temperature(),
                detection_engine_status: match mode {
                    CaptureMode::Live => "Running (live capture)".into(),
                    CaptureMode::Simulated => "Simulated data (no monitor interface)".into(),
                    CaptureMode::Starting => "Starting / Waiting for monitor adapter".into(),
                    CaptureMode::Error => "Capture error: monitor interface lost, reopening".into(),
                    CaptureMode::Idle => "Replay complete (standby)".into(),
                },
                pipeline: runtime.pipeline_stats(),
                sse_subscribers: subs,
            };
            (200, serde_json::to_string(&sys).unwrap_or_else(|_| "{}".into()))
        }
        "/api/traffic" => {
            let history = traffic_history.lock().unwrap();
            let points: Vec<_> = history.iter().cloned().collect();
            (200, serde_json::to_string(&points).unwrap_or_else(|_| "[]".into()))
        }
        "/api/clients" => {
            let tracker = client_tracker.lock().unwrap();
            let clients = tracker.get_all_clients();
            (200, serde_json::to_string(&clients).unwrap_or_else(|_| "[]".into()))
        }
        "/api/ai/predict" => {
            let pred = ml_prediction.lock().unwrap();
            match &*pred {
                Some(p) => (200, serde_json::to_string(p).unwrap_or_else(|_| "{}".into())),
                None => (200, "{\"label\":\"Normal\",\"confidence\":1.0,\"threat_score\":0,\"inference_ms\":0,\"frame_count\":0}".to_string()),
            }
        }
        "/api/ai/shap" => {
            let db = database.lock().unwrap();
            let rows = db.get_recent_shap(20);
            (200, serde_json::to_string(&rows).unwrap_or_else(|_| "[]".into()))
        }
        "/api/ai/history" => {
            let db = database.lock().unwrap();
            let rows = db.get_ml_predictions(100);
            (200, serde_json::to_string(&rows).unwrap_or_else(|_| "[]".into()))
        }
        "/api/ai/accuracy" => {
            // Cached evaluation of the model in use (written at training time); never runs Python per request.
            match crate::ml::bridge::load_evaluation(&crate::ml::bridge::model_dir()) {
                Ok(v) => (200, v.to_string()),
                Err(e) => (404, serde_json::json!({"error": e}).to_string()),
            }
        }
        "/api/threats" => {
            let scorer = threat_scorer.lock().unwrap();
            let profiles = scorer.get_all_profiles();
            (200, serde_json::to_string(&profiles).unwrap_or_else(|_| "[]".into()))
        }
        "/api/events" => {
            let last_id_str = raw_url.split("last_id=").nth(1).unwrap_or("0");
            let last_id: u64 = last_id_str.parse().unwrap_or(0);
            let broadcaster = sse_broadcaster.lock().unwrap();
            let events = if last_id == 0 {
                broadcaster.latest_events(20)
            } else {
                broadcaster.events_since(last_id)
            };
            let payload: Vec<serde_json::Value> = events.iter().map(|e| {
                serde_json::json!({
                    "id": e.id,
                    "type": e.event_type,
                    "data": e.data,
                })
            }).collect();
            (200, serde_json::to_string(&payload).unwrap_or_else(|_| "[]".into()))
        }
        "/api/audit/integrity" => {
            let db = database.lock().unwrap();
            let alerts = db.verify_alert_chain();
            let audit_log = db.verify_audit_chain();
            let clean = alerts.is_clean() && audit_log.is_clean();
            (200, serde_json::to_string(&serde_json::json!({
                "total_signed_alerts": alerts.chained,
                "valid": alerts.valid,
                "tampered": alerts.broken,
                "integrity_status": if clean { "CLEAN" } else { "TAMPERED" },
                "alert_chain": alerts,
                "audit_chain": audit_log,
                "limits": "Detects edits, reordering and deletions inside the chain by anyone without the key. Deleting the newest records (the tail) is only detectable against an exported head hash.",
            })).unwrap_or_else(|_| "{}".into()))
        }
        "/api/audit/log" => {
            let rows = database.lock().unwrap().recent_audit(200);
            (200, serde_json::to_string(&rows).unwrap_or_else(|_| "[]".into()))
        }
        "/api/profiles" => {
            // Behavioral profiler device summaries
            let guard = crate::detect::behavioral_profiler::SHARED_PROFILER.lock();
            match guard {
                Ok(opt) => {
                    if let Some(ref profiler_arc) = *opt {
                        let p = profiler_arc.lock().unwrap();
                        let summaries = p.get_profiles_summary();
                        (200, serde_json::to_string(&serde_json::json!({
                            "device_count": p.device_count(),
                            "profiles": summaries,
                        })).unwrap_or_else(|_| "{}".into()))
                    } else {
                        (200, "{\"device_count\":0,\"profiles\":[]}".into())
                    }
                }
                Err(_) => (500, "{\"error\":\"lock\"}".into()),
            }
        }
        "/api/honeypot/status" => {
            // Honeypot stats + connections + pending deployments
            let hp = crate::detect::honeypot::SHARED_MONITOR.lock();
            match hp {
                Ok(guard) => {
                    if let Some(ref monitor_arc) = *guard {
                        let m = monitor_arc.lock().unwrap();
                        let stats = m.get_stats();
                        let connections = m.get_all_connections();
                        let pending = m.get_pending_deployments();
                        (200, serde_json::to_string(&serde_json::json!({
                            "stats": stats,
                            "connections": connections,
                            "pending_dynamic_ssids": pending,
                        })).unwrap_or_else(|_| "{}".into()))
                    } else {
                        (200, "{\"stats\":null,\"connections\":[],\"pending_dynamic_ssids\":[]}".into())
                    }
                }
                Err(_) => (500, "{\"error\":\"lock poisoned\"}".into()),
            }
        }
        "/api/siem/status" => {
            let enabled = std::env::var("WIDPS_SIEM_ENABLED").unwrap_or_default() == "1";
            let host = std::env::var("WIDPS_SIEM_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
            let port = std::env::var("WIDPS_SIEM_PORT").unwrap_or_else(|_| "514".to_string());
            let format = std::env::var("WIDPS_SIEM_FORMAT").unwrap_or_else(|_| "json".to_string());
            (200, serde_json::to_string(&serde_json::json!({
                "enabled": enabled,
                "target_host": host,
                "target_port": port,
                "format": format,
                "protocol": if std::env::var("WIDPS_SIEM_TCP").unwrap_or_default() == "1" { "TCP" } else { "UDP" },
            })).unwrap_or_else(|_| "{}".into()))
        }
        "/api/report" => {
            let ch = current_channel.load(Ordering::Acquire);
            let pps = packets_per_second.load(Ordering::Acquire);
            let station_count = client_tracker.lock().unwrap_or_else(|e| e.into_inner()).client_count() as u32;
            let hostname = hostname::get()
                .map(|h| h.to_string_lossy().to_string())
                .unwrap_or_else(|_| "widps-sensor".to_string());

            let active_q = containment.active_mac_set();
            let tracker = client_tracker.lock().unwrap_or_else(|e| e.into_inner());
            let networks: Vec<ScannedAp> = ap_store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .map(|mut ap| {
                    ap.client_count = tracker.clients_for_bssid(&ap.bssid);
                    ap.is_quarantined = active_q.contains(&ap.bssid.to_ascii_uppercase());
                    ap
                })
                .collect();
            drop(tracker);

            let threats = threat_scorer.lock().unwrap_or_else(|e| e.into_inner()).get_all_profiles();
            let policy = containment.public_policy();
            let quarantines = containment.list_quarantines();
            let stats = runtime.pipeline_stats();
            let capture_mode = match runtime.capture_mode() {
                CaptureMode::Live => "Live Monitoring",
                CaptureMode::Simulated => "Standby (Monitor Adapter Detached)",
                CaptureMode::Starting => "Starting",
                CaptureMode::Idle => "Idle",
                CaptureMode::Error => "Capture Error",
            };
            let trusted_ap_count = crate::detect::whitelist::SHARED_WHITELIST
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|wl| wl.lock().unwrap_or_else(|e| e.into_inner()).get_all().len()))
                .unwrap_or(0);
            let model_accuracy_pct = crate::ml::bridge::load_evaluation(&crate::ml::bridge::model_dir())
                .ok()
                .and_then(|v| v["accuracy"].as_f64());

            let sys_info = crate::api::report_generator::SystemInfo {
                hostname,
                requested_by: actor.to_string(),
                interface_name: runtime.interface_name(),
                capture_mode: capture_mode.to_string(),
                current_channel: ch,
                packets_per_second: pps,
                captured_frames: stats.captured,
                processed_frames: stats.processed,
                dropped_frames: stats.dropped,
                ml_running: runtime.ml_running(),
                station_count,
                containment_mode: if policy.mode == "enforce" {
                    "Auto-Block Active".to_string()
                } else {
                    "Alert-Only Mode".to_string()
                },
                auto_quarantine_score: policy.auto_quarantine_score,
                trusted_ap_count,
                model_accuracy_pct,
                networks,
                threats,
                quarantines,
            };

            let html = {
                let db = database.lock().unwrap_or_else(|e| e.into_inner());
                crate::api::report_generator::generate_incident_report(&db, &sys_info)
            };

            return ApiResponse::html(html);
        }
        "/api/logs" => {
            let query_str = raw_url.split('?').nth(1).unwrap_or("");
            let params: std::collections::HashMap<&str, &str> = query_str
                .split('&')
                .filter_map(|p| p.split_once('='))
                .collect();

            let limit: usize = params.get("limit").and_then(|v| v.parse().ok()).unwrap_or(100).clamp(1, 500);
            let level_filter = params.get("level").map(|s| s.to_uppercase());
            let service_filter = params.get("service").copied();

            let log_path = format!("data/logs/widps-{}.jsonl", chrono::Local::now().format("%Y-%m-%d"));
            let content = read_log_tail(&log_path, 4 * 1024 * 1024);

            let items: Vec<serde_json::Value> = content
                .lines()
                .rev()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .filter(|v| {
                    level_filter.as_deref().is_none_or(|lv| v["level"].as_str() == Some(lv))
                        && service_filter.is_none_or(|svc| v["service"].as_str() == Some(svc))
                })
                .take(limit)
                .collect();
            (200, serde_json::to_string(&items).unwrap_or_else(|_| "[]".into()))
        }
        "/api/logs/services" => {
            let log_path = format!("data/logs/widps-{}.jsonl", chrono::Local::now().format("%Y-%m-%d"));
            let content = read_log_tail(&log_path, 1024 * 1024);

            let mut services: std::collections::HashSet<String> = std::collections::HashSet::new();
            for line in content.lines().rev().take(2000) {
                if let Some(start) = line.find("\"service\":\"") {
                    let after = &line[start + 11..];
                    if let Some(end) = after.find('"') {
                        services.insert(after[..end].to_string());
                    }
                }
            }

            let list: Vec<&str> = services.iter().map(|s| s.as_str()).collect();
            (200, serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()))
        }
        "/api/config" => {
            if method == "POST" {
                // Partial update: only the keys sent change, so one toggle cannot reset the others.
                let patch = serde_json::from_str::<serde_json::Value>(body).unwrap_or(serde_json::Value::Null);
                match crate::app::config::merge_patch(&config_flags.to_runtime_config(), &patch) {
                    Ok((cfg, changed)) => {
                        config_flags.apply(&cfg);
                        if !changed.is_empty() {
                            let detail = serde_json::to_value(&cfg).ok()
                                .map(|v| changed.iter().map(|k| format!("{}={}", k, v[k])).collect::<Vec<_>>().join(", "))
                                .unwrap_or_default();
                            let db = database.lock().unwrap();
                            if let Ok(cfg_json) = serde_json::to_string(&cfg) {
                                let _ = db.save_setting("runtime_config", &cfg_json);
                            }
                            db.record_audit(actor, "config_change", "runtime_config", &detail);
                        }
                        (200, serde_json::json!({"status": "ok", "changed": changed, "config": cfg}).to_string())
                    }
                    Err(e) => (400, serde_json::json!({"error": e}).to_string()),
                }
            } else {
                let cfg = config_flags.to_runtime_config();
                (200, serde_json::to_string(&cfg).unwrap_or_else(|_| "{}".into()))
            }
        }
        _ if url_path.starts_with("/api/alerts/") && url_path.ends_with("/ack") => {
            let id_str = url_path.trim_start_matches("/api/alerts/").trim_end_matches("/ack");
            if method != "POST" {
                (405, "{\"error\":\"POST required\"}".to_string())
            } else if let Ok(alert_id) = id_str.parse::<i64>() {
                let db = database.lock().unwrap();
                let success = db.ack_alert(alert_id, actor) != crate::store::db::AckResult::NotFound;
                if success {
                    db.record_audit(&actor, "alert_ack", &alert_id.to_string(), "");
                    (200, "{\"status\":\"acknowledged\"}".to_string())
                } else {
                    (404, "{\"error\":\"alert not found\"}".to_string())
                }
            } else {
                (400, "{\"error\":\"invalid alert id\"}".to_string())
            }
        }
        _ if url_path.starts_with("/api/alerts/") && url_path.ends_with("/confirm") => {
            // Online Learning: admin confirms an alert as a true attack
            if method == "POST" {
                let body_str = body.to_string();

                // Expect: {"label": "Deauth_Flood", "features": [...]}
                if let Ok(payload) = serde_json::from_str::<serde_json::Value>(&body_str) {
                    let label = payload["label"].as_str().unwrap_or("");
                    let valid_label = !label.is_empty()
                        && label.len() <= 40
                        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
                    let features_val = payload.get("features");
                    let valid_features = match features_val {
                        None => true,
                        Some(v) => match v.as_array() {
                            Some(arr) if arr.is_empty() => true,
                            Some(arr) if arr.len() == 120 => arr.iter().all(|x| x.as_f64().is_some_and(f64::is_finite)),
                            _ => false,
                        },
                    };
                    if !valid_label {
                        return ApiResponse::json(400, r#"{"error":"label must be 1-40 ASCII alphanumeric or '_' characters"}"#.to_string());
                    }
                    if !valid_features {
                        return ApiResponse::json(400, r#"{"error":"features must be empty or an array of 120 finite numbers"}"#.to_string());
                    }
                    let features = features_val
                        .map(|f| f.to_string())
                        .unwrap_or_else(|| "[]".to_string());

                    let alert_id = url_path.trim_start_matches("/api/alerts/").trim_end_matches("/confirm");
                    let db = database.lock().unwrap();
                    db.insert_confirmed_sample(label, &features);
                    db.record_audit(&actor, "alert_confirm", alert_id, &format!("label={}", label));
                    (200, "{\"status\":\"confirmed\",\"message\":\"Sample saved for retraining\"}".to_string())
                } else {
                    (400, "{\"error\":\"invalid JSON body\"}".to_string())
                }
            } else {
                (405, "{\"error\":\"POST required\"}".to_string())
            }
        }
        "/api/online-learning/status" => {
            let db = database.lock().unwrap();
            let (total, pending) = db.get_confirmed_sample_count();
            let (retraining, last_result) = crate::ml::bridge::online_retrain_status();
            let state = if retraining {
                "retraining"
            } else if pending >= 10 {
                "ready_to_retrain"
            } else {
                "collecting"
            };
            (200, serde_json::to_string(&serde_json::json!({
                "total_confirmed_samples": total,
                "pending_retrain": pending,
                "retrain_threshold": 10,
                "status": state,
                "retraining": retraining,
                "last_result": last_result,
            })).unwrap_or_else(|_| "{}".into()))
        }
        "/api/online-learning/retrain" => {
            if method != "POST" {
                (405, "{\"error\":\"POST required\"}".to_string())
            } else {
                let payload = if body.trim().is_empty() {
                    serde_json::json!({})
                } else if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
                    v
                } else {
                    return ApiResponse::json(400, "{\"error\":\"invalid JSON body\"}".to_string());
                };
                let force = payload["force"].as_bool().unwrap_or(false);
                match crate::ml::bridge::trigger_online_retrain(
                    ml_bridge.clone(),
                    Arc::clone(database),
                    force,
                    actor.to_string(),
                ) {
                    Ok(()) => (202, serde_json::json!({"status": "started", "force": force}).to_string()),
                    Err(e) => (409, serde_json::json!({"error": e}).to_string()),
                }
            }
        }
        _ if url_path.starts_with("/api/ai/predictions/") && url_path.ends_with("/benign") => {
            if method != "POST" {
                (405, "{\"error\":\"POST required\"}".to_string())
            } else {
                let id_str = url_path
                    .trim_start_matches("/api/ai/predictions/")
                    .trim_end_matches("/benign");
                let Ok(pid) = id_str.parse::<i64>() else {
                    return ApiResponse::json(400, "{\"error\":\"invalid prediction id\"}".to_string());
                };
                if pid <= 0 {
                    return ApiResponse::json(400, "{\"error\":\"prediction id must be positive\"}".to_string());
                }
                let payload = if body.trim().is_empty() {
                    serde_json::json!({})
                } else if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
                    v
                } else {
                    return ApiResponse::json(400, "{\"error\":\"invalid JSON body\"}".to_string());
                };
                let want_whitelist = payload.get("whitelist").and_then(|v| v.as_bool()).unwrap_or(true);
                let explicit_ssid = payload.get("ssid").and_then(|v| v.as_str()).map(|s| s.trim());
                if let Some(s) = explicit_ssid {
                    if s.len() > 32 || s.chars().any(|c| c.is_control()) {
                        return ApiResponse::json(400, "{\"error\":\"ssid must be at most 32 bytes without control characters\"}".to_string());
                    }
                }
                let explicit_bssid = match payload.get("bssid").and_then(|v| v.as_str()) {
                    Some(raw) => match normalize_mac(raw) {
                        Some(mac) => Some(mac),
                        None => return ApiResponse::json(400, "{\"error\":\"invalid bssid format\"}".to_string()),
                    },
                    None => None,
                };

                let lookup = database.lock().unwrap_or_else(|e| e.into_inner()).get_prediction_features(pid);
                let Some((orig_label, stored_bssid, maybe_features)) = lookup else {
                    return ApiResponse::json(404, "{\"error\":\"prediction not found\"}".to_string());
                };
                let Some(features_json) = maybe_features.filter(|s| !s.trim().is_empty()) else {
                    return ApiResponse::json(400, "{\"error\":\"prediction does not contain stored 120-feature vector\"}".to_string());
                };
                let Ok(vec_f) = serde_json::from_str::<Vec<f64>>(&features_json) else {
                    return ApiResponse::json(400, "{\"error\":\"stored feature vector is corrupt\"}".to_string());
                };
                if vec_f.len() != 120 || !vec_f.iter().all(|x| x.is_finite()) {
                    return ApiResponse::json(400, "{\"error\":\"stored feature vector must contain 120 finite numbers\"}".to_string());
                }

                let target_bssid = explicit_bssid.or_else(|| stored_bssid.as_deref().and_then(normalize_mac));
                let mut whitelisted = false;

                if want_whitelist {
                    if let Some(ref mac) = target_bssid {
                        let resolved_ssid = explicit_ssid
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string())
                            .or_else(|| {
                                ap_store.lock().unwrap_or_else(|e| e.into_inner()).get(mac).map(|ap| ap.ssid.clone()).filter(|s| !s.is_empty())
                            })
                            .unwrap_or_else(|| "LearnedSafeAP".to_string());

                        if let Some(ref wl) = *crate::detect::whitelist::SHARED_WHITELIST.lock().unwrap_or_else(|e| e.into_inner()) {
                            wl.lock().unwrap_or_else(|e| e.into_inner()).add_trusted(&resolved_ssid, mac);
                            whitelisted = true;
                        }
                        if let Some(ap) = ap_store.lock().unwrap_or_else(|e| e.into_inner()).get_mut(mac) {
                            ap.status = "Normal".to_string();
                        }
                        threat_scorer.lock().unwrap_or_else(|e| e.into_inner()).clear_device(mac);
                        if let Some(ref intel) = *crate::detect::threat_intel::SHARED_INTEL.lock().unwrap_or_else(|e| e.into_inner()) {
                            intel.lock().unwrap_or_else(|e| e.into_inner()).admin_whitelist(mac, Some("Marked benign from AI history"));
                        }
                        let _ = containment.release_mac(mac, actor);
                    }
                }

                let detail = format!(
                    "pred_id={} orig_label={} bssid={} whitelisted={}",
                    pid,
                    orig_label,
                    target_bssid.as_deref().unwrap_or("unknown"),
                    whitelisted
                );
                let db = database.lock().unwrap_or_else(|e| e.into_inner());
                match db.queue_confirmed_sample("Normal", actor, &detail, &features_json) {
                    Ok(sample_id) => {
                        let (total, pending) = db.get_confirmed_sample_count();
                        (200, serde_json::json!({
                            "status": "queued_benign",
                            "prediction_id": pid,
                            "original_label": orig_label,
                            "bssid": target_bssid,
                            "whitelisted": whitelisted,
                            "sample_id": sample_id,
                            "total_confirmed_samples": total,
                            "pending_retrain": pending,
                            "retrain_threshold": 10,
                        }).to_string())
                    }
                    Err(e) => (500, serde_json::json!({"error": e}).to_string()),
                }
            }
        }
        "/api/intel" => {
            // Full threat intelligence — all devices with reputation
            let guard = crate::detect::threat_intel::SHARED_INTEL.lock().unwrap();
            if let Some(ref intel) = *guard {
                let i = intel.lock().unwrap();
                let all = i.get_all_intel();
                let stats = i.stats();
                (200, serde_json::to_string(&serde_json::json!({
                    "stats": stats,
                    "devices": all,
                })).unwrap_or_else(|_| "{}".into()))
            } else {
                (200, "{\"stats\":{},\"devices\":[]}".into())
            }
        }
        "/api/intel/threats" => {
            let guard = crate::detect::threat_intel::SHARED_INTEL.lock().unwrap();
            if let Some(ref intel) = *guard {
                let threats = intel.lock().unwrap().get_threats();
                (200, serde_json::to_string(&threats).unwrap_or_else(|_| "[]".into()))
            } else {
                (200, "[]".into())
            }
        }
        "/api/intel/feed" => {
            // STIX-compatible threat feed export
            let guard = crate::detect::threat_intel::SHARED_INTEL.lock().unwrap();
            if let Some(ref intel) = *guard {
                let feed = intel.lock().unwrap().export_feed();
                (200, serde_json::to_string_pretty(&feed).unwrap_or_else(|_| "{}".into()))
            } else {
                (200, "{}".into())
            }
        }
        _ if url_path.starts_with("/api/intel/") && method == "POST" => {
            // Admin actions: /api/intel/<MAC>/whitelist, /api/intel/<MAC>/blacklist, /api/intel/<MAC>/reset
            let path_parts: Vec<&str> = url_path.trim_start_matches("/api/intel/").split('/').collect();
            if path_parts.len() == 2 {
                let Some(mac) = normalize_mac(&path_parts[0].replace('-', ":")) else {
                    return ApiResponse::json(400, r#"{"error":"invalid MAC address"}"#.to_string());
                };
                let action = path_parts[1];

                let body_str = body.to_string();
                let reason = serde_json::from_str::<serde_json::Value>(&body_str).ok()
                    .and_then(|v| v["reason"].as_str().map(|s| s.to_string()));

                let guard = crate::detect::threat_intel::SHARED_INTEL.lock().unwrap();
                if matches!(action, "whitelist" | "blacklist" | "reset") {
                    database.lock().unwrap().record_audit(&actor, &format!("intel_{}", action), &mac,
                        reason.as_deref().unwrap_or(""));
                }
                if let Some(ref intel) = *guard {
                    let mut i = intel.lock().unwrap();
                    match action {
                        "whitelist" => {
                            i.admin_whitelist(&mac, reason.as_deref());
                            (200, serde_json::json!({"status": "whitelisted", "mac": mac}).to_string())
                        }
                        "blacklist" => {
                            i.admin_blacklist(&mac, reason.as_deref());
                            (200, serde_json::json!({"status": "blacklisted", "mac": mac}).to_string())
                        }
                        "reset" => {
                            i.admin_reset(&mac, reason.as_deref());
                            (200, serde_json::json!({"status": "reset", "mac": mac}).to_string())
                        }
                        _ => (400, "{\"error\":\"unknown action\"}".to_string()),
                    }
                } else {
                    (500, "{\"error\":\"intel not initialized\"}".to_string())
                }
            } else {
                (400, "{\"error\":\"invalid path format\"}".to_string())
            }
        }
        "/api/whitelist" => {
            if method == "POST" {
                let body_str = body.to_string();
                if let Ok(payload) = serde_json::from_str::<serde_json::Value>(&body_str) {
                    let ssid = payload["ssid"].as_str().unwrap_or("");
                    let bssid_norm = normalize_mac(payload["bssid"].as_str().unwrap_or(""));
                    let bssid = bssid_norm.as_deref().unwrap_or("");
                    if ssid.is_empty() || bssid.is_empty() {
                        (400, "{\"error\":\"ssid and a valid bssid (AA:BB:CC:DD:EE:FF) required\"}".to_string())
                    } else if ssid.len() > 32 || ssid.chars().any(|c| c.is_control()) {
                        (400, "{\"error\":\"ssid must be at most 32 bytes without control characters\"}".to_string())
                    } else {
                        let guard = crate::detect::whitelist::SHARED_WHITELIST.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(ref wl) = *guard {
                            let added = wl.lock().unwrap_or_else(|e| e.into_inner()).add_trusted(ssid, bssid);
                            if added {
                                database.lock().unwrap_or_else(|e| e.into_inner()).record_audit(&actor, "whitelist_add", bssid, ssid);
                                {
                                    let mut store = ap_store.lock().unwrap_or_else(|e| e.into_inner());
                                    if let Some(ap) = store.get_mut(bssid) {
                                        ap.status = "Normal".to_string();
                                    }
                                }
                                {
                                    let mut scorer = threat_scorer.lock().unwrap_or_else(|e| e.into_inner());
                                    scorer.clear_device(bssid);
                                }
                                (200, serde_json::json!({"status": "added", "ssid": ssid, "bssid": bssid}).to_string())
                            } else {
                                (200, "{\"status\":\"already_trusted\"}".to_string())
                            }
                        } else {
                            (500, "{\"error\":\"whitelist not initialized\"}".to_string())
                        }
                    }
                } else {
                    (400, "{\"error\":\"invalid JSON\"}".to_string())
                }
            } else {
                let guard = crate::detect::whitelist::SHARED_WHITELIST.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref wl) = *guard {
                    let entries = wl.lock().unwrap_or_else(|e| e.into_inner()).get_all();
                    let list: Vec<serde_json::Value> = entries.into_iter()
                        .map(|(ssid, bssid)| serde_json::json!({"ssid": ssid, "bssid": bssid}))
                        .collect();
                    (200, serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()))
                } else {
                    (200, "[]".to_string())
                }
            }
        }
        "/api/whitelist/remove" => {
            if method != "POST" {
                (405, "{\"error\":\"POST required\"}".to_string())
            } else if let Ok(payload) = serde_json::from_str::<serde_json::Value>(body) {
                let ssid = payload["ssid"].as_str().unwrap_or("");
                let bssid_norm = normalize_mac(payload["bssid"].as_str().unwrap_or(""));
                let bssid = bssid_norm.as_deref().unwrap_or("");
                if ssid.is_empty() || bssid.is_empty() {
                    (400, "{\"error\":\"ssid and a valid bssid required\"}".to_string())
                } else {
                    let guard = crate::detect::whitelist::SHARED_WHITELIST.lock().unwrap();
                    if let Some(ref wl) = *guard {
                        let removed = wl.lock().unwrap().remove_trusted(ssid, bssid);
                        if removed {
                            database.lock().unwrap().record_audit(actor, "whitelist_remove", bssid, ssid);
                            (200, serde_json::json!({"status": "removed", "ssid": ssid, "bssid": bssid}).to_string())
                        } else {
                            (404, "{\"error\":\"entry not found in whitelist\"}".to_string())
                        }
                    } else {
                        (500, "{\"error\":\"whitelist not initialized\"}".to_string())
                    }
                }
            } else {
                (400, "{\"error\":\"invalid JSON\"}".to_string())
            }
        }
        "/api/whitelist/infra" => {
            let guard = crate::detect::whitelist::SHARED_WHITELIST.lock().unwrap();
            if let Some(ref wl) = *guard {
                let rules = wl.lock().unwrap().get_infra_rules();
                (200, serde_json::to_string(&rules).unwrap_or_else(|_| "[]".into()))
            } else {
                (200, "[]".to_string())
            }
        }
        "/api/data/summary" => {
            let db = database.lock().unwrap();
            let summary = db.data_summary();
            (200, summary.to_string())
        }
        "/api/data/reset" => {
            if method != "POST" {
                (405, "{\"error\":\"POST required\"}".to_string())
            } else if std::env::var("WIDPS_FORENSIC_IMMUTABLE").as_deref() == Ok("1") {
                (403, "{\"error\":\"data reset disabled under WIDPS_FORENSIC_IMMUTABLE=1; use /api/v1/alerts/archive\"}".to_string())
            } else {
                let payload = serde_json::from_str::<serde_json::Value>(body).unwrap_or_default();
                if payload["confirm"] != "RESET" {
                    (400, "{\"error\":\"confirmation required: send {\\\"confirm\\\":\\\"RESET\\\"}\"}".to_string())
                } else {
                    let cleared = {
                        let db = database.lock().unwrap();
                        db.reset_capture_data(actor)
                    };
                    match cleared {
                        Ok(counts) => {
                            ap_store.lock().unwrap().clear();
                            client_tracker.lock().unwrap().clear();
                            threat_scorer.lock().unwrap().clear();
                            recon_tracker.lock().unwrap().clear_all();
                            traffic_history.lock().unwrap().clear();
                            if let Ok(guard) = crate::detect::threat_intel::SHARED_INTEL.lock() {
                                if let Some(ref ti) = *guard {
                                    ti.lock().unwrap().clear();
                                }
                            }
                            if let Ok(guard) = crate::detect::honeypot::SHARED_MONITOR.lock() {
                                if let Some(ref hm) = *guard {
                                    hm.lock().unwrap().clear();
                                }
                            }
                            runtime.bump_reset_epoch();
                            let _ = std::fs::remove_file(crate::store::alert::alerts_jsonl_path());
                            let _ = std::fs::write("widps_networks.json", "[]");
                            (200, serde_json::json!({"status": "reset", "cleared": counts}).to_string())
                        }
                        Err(e) => (500, serde_json::json!({"error": "reset failed", "detail": e}).to_string()),
                    }
                }
            }
        }
        "/api/interfaces" => {
            let ifaces = crate::capture::channel_hopper::list_wireless_interfaces();
            (200, serde_json::json!({
                "active_interface": runtime.interface_name(),
                "interfaces": ifaces,
            }).to_string())
        }
        "/api/webhook" => {
            if method == "POST" {
                let Ok(payload) = serde_json::from_str::<serde_json::Value>(body) else {
                    return ApiResponse::json(400, "{\"error\":\"invalid JSON\"}".to_string());
                };
                let mut cur = webhook_config.lock().unwrap().clone();
                if let Some(en) = payload["enabled"].as_bool() {
                    cur.enabled = en;
                }
                if let Some(url_str) = payload["url"].as_str() {
                    match crate::api::webhook::validate_webhook_url(url_str) {
                        Ok(u) => cur.url = u,
                        Err(e) => return ApiResponse::json(400, serde_json::json!({"error": e}).to_string()),
                    }
                }
                if let Some(sev) = payload["min_severity"].as_str() {
                    if !matches!(sev, "Critical" | "High" | "Medium") {
                        return ApiResponse::json(400, "{\"error\":\"min_severity must be Critical, High, or Medium\"}".to_string());
                    }
                    cur.min_severity = sev.to_string();
                }
                if payload["clear_secret"].as_bool() == Some(true) {
                    cur.secret.clear();
                } else if let Some(sec) = payload["secret"].as_str() {
                    if !sec.is_empty() {
                        if sec.len() > 256 {
                            return ApiResponse::json(400, "{\"error\":\"secret must be <= 256 bytes\"}".to_string());
                        }
                        cur.secret = sec.to_string();
                    }
                }
                if cur.enabled && cur.url.is_empty() {
                    return ApiResponse::json(400, "{\"error\":\"webhook URL is required when enabled\"}".to_string());
                }
                *webhook_config.lock().unwrap() = cur.clone();
                let db = database.lock().unwrap();
                if let Ok(json_cfg) = serde_json::to_string(&cur) {
                    let _ = db.save_setting("webhook_config", &json_cfg);
                }
                db.record_audit(actor, "webhook_config", &cur.url, &format!("enabled={} min_sev={}", cur.enabled, cur.min_severity));
                (200, serde_json::to_string(&cur.to_public()).unwrap_or_else(|_| "{}".into()))
            } else {
                let pub_view = webhook_config.lock().unwrap().to_public();
                (200, serde_json::to_string(&pub_view).unwrap_or_else(|_| "{}".into()))
            }
        }
        "/api/containment" => {
            let policy = containment.public_policy();
            let quarantines = containment.list_quarantines();
            let active_count = quarantines.iter().filter(|q| q.active).count();
            (200, serde_json::json!({
                "policy": policy,
                "quarantines": quarantines,
                "active_count": active_count,
            }).to_string())
        }
        "/api/containment/policy" => {
            if method != "POST" {
                (405, "{\"error\":\"POST required\"}".to_string())
            } else {
                let Ok(patch) = serde_json::from_str::<crate::detect::containment::ContainmentPolicyPatch>(body) else {
                    return ApiResponse::json(400, "{\"error\":\"invalid JSON payload\"}".to_string());
                };
                match containment.update_policy(patch, actor) {
                    Ok(pub_policy) => (200, serde_json::to_string(&pub_policy).unwrap_or_else(|_| "{}".into())),
                    Err(e) => (400, serde_json::json!({"error": e}).to_string()),
                }
            }
        }
        "/api/containment/block" => {
            if method != "POST" {
                (405, "{\"error\":\"POST required\"}".to_string())
            } else {
                let Ok(payload) = serde_json::from_str::<serde_json::Value>(body) else {
                    return ApiResponse::json(400, "{\"error\":\"invalid JSON payload\"}".to_string());
                };
                let mac = payload["mac"].as_str().unwrap_or("");
                let reason = payload["reason"].as_str().unwrap_or("Manual containment action");
                let source = payload["source"].as_str().unwrap_or("manual");
                let score = payload["score"].as_u64().unwrap_or(95).min(100) as u32;
                let ttl_secs = payload["ttl_secs"].as_u64();
                match containment.contain_mac(mac, reason, source, score, ttl_secs, actor) {
                    Ok(out) => (200, serde_json::to_string(&out).unwrap_or_else(|_| "{}".into())),
                    Err(e) => (400, serde_json::json!({"error": e}).to_string()),
                }
            }
        }
        "/api/containment/release" => {
            if method != "POST" {
                (405, "{\"error\":\"POST required\"}".to_string())
            } else {
                let Ok(payload) = serde_json::from_str::<serde_json::Value>(body) else {
                    return ApiResponse::json(400, "{\"error\":\"invalid JSON payload\"}".to_string());
                };
                let mac = payload["mac"].as_str().unwrap_or("");
                match containment.release_mac(mac, actor) {
                    Ok(true) => (200, serde_json::json!({"status": "released", "mac": crate::detect::containment::normalize_mac(mac).unwrap_or_else(|| mac.to_uppercase())}).to_string()),
                    Ok(false) => (404, "{\"error\":\"MAC is not currently quarantined\"}".to_string()),
                    Err(e) => (400, serde_json::json!({"error": e}).to_string()),
                }
            }
        }
        "/api/webhook/test" => {
            if method != "POST" {
                (405, "{\"error\":\"POST required\"}".to_string())
            } else {
                let cfg = webhook_config.lock().unwrap().clone();
                if cfg.url.is_empty() {
                    (400, "{\"error\":\"save a webhook URL first\"}".to_string())
                } else {
                    let ev = crate::api::webhook::WebhookEvent {
                        event: "widps.webhook_test",
                        timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                        detector: "webhook_test".to_string(),
                        severity: "Medium".to_string(),
                        title: "WIDPS Webhook Connectivity Test".to_string(),
                        detail: format!("Test event triggered by {}", actor),
                        bssid: None,
                    };
                    match crate::api::webhook::deliver_once(&cfg, &ev) {
                        Ok(()) => (200, "{\"status\":\"sent\"}".to_string()),
                        Err(e) => (502, serde_json::json!({"error": "webhook delivery failed", "detail": e}).to_string()),
                    }
                }
            }
        }
        "/api/users" => {
            if method == "POST" {
                let Ok(payload) = serde_json::from_str::<serde_json::Value>(body) else {
                    return ApiResponse::json(400, "{\"error\":\"invalid JSON\"}".to_string());
                };
                let username = payload["username"].as_str().unwrap_or("");
                let password = payload["password"].as_str().unwrap_or("");
                let Some(role) = crate::api::auth::Role::parse(payload["role"].as_str().unwrap_or("viewer")) else {
                    return ApiResponse::json(400, "{\"error\":\"role must be admin or viewer\"}".to_string());
                };
                let db = database.lock().unwrap();
                let now = chrono::Utc::now().timestamp();
                match crate::api::auth::create_user_by(&db, actor, username, password, role, now) {
                    Ok(()) => (201, serde_json::json!({"status": "created", "username": username, "role": role.as_str()}).to_string()),
                    Err(e) => (400, serde_json::json!({"error": e}).to_string()),
                }
            } else {
                let db = database.lock().unwrap();
                let now = chrono::Utc::now().timestamp();
                let list = crate::api::auth::list_users_detailed(&db, now);
                (200, serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()))
            }
        }
        _ if url_path.starts_with("/api/users/") && url_path.ends_with("/status") => {
            if method != "POST" {
                (405, "{\"error\":\"POST required\"}".to_string())
            } else {
                let target = url_path.trim_start_matches("/api/users/").trim_end_matches("/status");
                let self_user = actor.split('@').next().unwrap_or("");
                let Ok(payload) = serde_json::from_str::<serde_json::Value>(body) else {
                    return ApiResponse::json(400, "{\"error\":\"invalid JSON\"}".to_string());
                };
                let Some(disabled) = payload["disabled"].as_bool() else {
                    return ApiResponse::json(400, "{\"error\":\"disabled boolean required\"}".to_string());
                };
                if disabled && target == self_user {
                    return ApiResponse::json(400, "{\"error\":\"cannot disable your own active admin account\"}".to_string());
                }
                let db = database.lock().unwrap();
                match crate::api::auth::set_disabled_by(&db, actor, target, disabled) {
                    Ok(()) => (200, serde_json::json!({"status": if disabled { "disabled" } else { "enabled" }, "username": target}).to_string()),
                    Err(e) => (404, serde_json::json!({"error": e}).to_string()),
                }
            }
        }
        _ if url_path.starts_with("/api/users/") && url_path.ends_with("/password") => {
            if method != "POST" {
                (405, "{\"error\":\"POST required\"}".to_string())
            } else {
                let target = url_path.trim_start_matches("/api/users/").trim_end_matches("/password");
                let Ok(payload) = serde_json::from_str::<serde_json::Value>(body) else {
                    return ApiResponse::json(400, "{\"error\":\"invalid JSON\"}".to_string());
                };
                let pw = payload["password"].as_str().unwrap_or("");
                let db = database.lock().unwrap();
                match crate::api::auth::set_password_by(&db, actor, target, pw) {
                    Ok(()) => (200, serde_json::json!({"status": "password_updated", "username": target}).to_string()),
                    Err(e) => (400, serde_json::json!({"error": e}).to_string()),
                }
            }
        }
        _ => (404, "{\"error\":\"not found\"}".to_string()),
    };
    ApiResponse::json(status, body)
}

/// Exports visible alerts to data/archive and hides them (nothing is deleted); returns (count, file).
pub fn archive_alerts(database: &SharedDatabase, actor: &str) -> Result<(u32, String), String> {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S%.3f").to_string();
    let dir = crate::store::alert::archive_dir();
    let archive = dir.join(format!("alerts-{}.jsonl", stamp));
    let n = database.lock().unwrap_or_else(|e| e.into_inner()).archive_all_alerts(&archive, actor)?;
    let jsonl = crate::store::alert::alerts_jsonl_path();
    if jsonl.exists() {
        let _ = std::fs::rename(&jsonl, dir.join(format!("widps_alerts-{}.jsonl", stamp)));
    }
    Ok((n, archive.display().to_string()))
}

/// Upper-case AA:BB:CC:DD:EE:FF, or None if `s` is not a MAC address.
pub fn normalize_mac(s: &str) -> Option<String> {
    let parts: Vec<&str> = s.trim().split(':').collect();
    let ok = parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
    ok.then(|| s.trim().to_ascii_uppercase())
}

fn read_log_tail(path: &str, max_bytes: u64) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else { return String::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max_bytes);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::new();
    let _ = f.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 { text.split_once('\n').map(|(_, rest)| rest.to_string()).unwrap_or_default() } else { text }
}

#[cfg(test)]
mod tests {
    use super::normalize_mac;

    #[test]
    fn mac_validation() {
        assert_eq!(normalize_mac("aa:bb:cc:dd:ee:ff").as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        for bad in ["", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:fg", "aa:bb:cc:dd:ee:ff:00", "\"},{\"x\":1", "aabbccddeeff"] {
            assert!(normalize_mac(bad).is_none(), "{}", bad);
        }
    }
}
