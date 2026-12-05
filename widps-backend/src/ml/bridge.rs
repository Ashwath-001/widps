use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use crate::api::legacy::RuntimeState;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize)]
pub struct FrameForMl {
    pub fc_type: u8,
    pub fc_subtype: u8,
    pub bssid: String,
    pub channel: u8,
    pub dst: String,
    pub src: String,
    pub rssi: i8,
    pub frame_length: u16,
    pub duration: u16,
    pub protected: u8,
    pub retry: u8,
    pub reason_code: u16,
    pub seq_num: u16,
    pub inter_frame_time: f64,
    pub timestamp: f64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MlPrediction {
    pub label: String,
    pub confidence: f64,
    pub threat_score: u32,
    pub inference_ms: f64,
    pub frame_count: u32,
    #[serde(default)]
    pub bssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probabilities: Option<serde_json::Value>,
    /// SHAP attribution for the predicted label (attached by inference.py for confident attack predictions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shap_explanation: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_forest: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zero_day: Option<bool>,
    /// Monotonic id assigned by the reader thread when a prediction arrives.
    #[serde(default)]
    pub seq: u64,
    /// Full 120-element feature vector attached by inference.py on non-Normal windows
    /// so analysts can confirm false positives and feed them back into online retraining.
    #[serde(default, skip_serializing)]
    pub features: Option<Vec<f64>>,
}

/// Directory with the model the sensor serves; the same value is passed to the Python process.
pub fn model_dir() -> std::path::PathBuf {
    if let Ok(v) = std::env::var("WIDPS_MODEL_DIR") {
        if !v.trim().is_empty() {
            return std::path::PathBuf::from(v);
        }
    }
    for candidate in ["ml/output_mgmt", "../ml/output_mgmt"] {
        let p = std::path::Path::new(candidate);
        if p.join("eval_report.json").exists() || p.join("model_rf.joblib").exists() {
            return p.to_path_buf();
        }
    }
    for candidate in ["ml/output", "../ml/output"] {
        let p = std::path::Path::new(candidate);
        if p.exists() {
            return p.to_path_buf();
        }
    }
    std::path::PathBuf::from("ml/output")
}

/// Stores a prediction and, when present, its SHAP explanation. Returns (prediction id, explanation id).
pub fn persist_prediction(
    db: &crate::store::db::Database,
    pred: &MlPrediction,
    bssid: Option<&str>,
) -> (Option<i64>, Option<i64>) {
    let pid = db.insert_ml_prediction(
        &pred.label,
        pred.confidence,
        pred.threat_score,
        pred.frame_count,
        bssid,
    );
    if let (Some(pid), Some(feats)) = (pid, &pred.features) {
        if feats.len() == 120 {
            if let Ok(json) = serde_json::to_string(feats) {
                db.save_prediction_features(pid, &json);
            }
        }
    }
    let sid = match (&pred.shap_explanation, pid) {
        (Some(exp), Some(pid)) => {
            let top = exp
                .get("top_features")
                .cloned()
                .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
            db.insert_shap_explanation(&crate::store::db::NewExplanation {
                prediction_id: pid,
                bssid,
                label: &pred.label,
                confidence: pred.confidence,
                top_features_json: &top.to_string(),
                full_json: &exp.to_string(),
                base_value: exp.get("base_value").and_then(|v| v.as_f64()),
                explain_ms: exp.get("explain_ms").and_then(|v| v.as_f64()),
                model_dir: exp.get("model_dir").and_then(|v| v.as_str()),
            })
        }
        _ => None,
    };
    (pid, sid)
}

/// The cached evaluation written by ml/train_mgmt_eval.py, reshaped for the dashboard.
pub fn load_evaluation(dir: &std::path::Path) -> Result<serde_json::Value, String> {
    let path = dir.join("eval_report.json");
    let text = std::fs::read_to_string(&path).map_err(|_| {
        format!(
            "no evaluation report at {} (run ml/train_mgmt_eval.py for this model directory)",
            path.display()
        )
    })?;
    let r: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("{}: {}", path.display(), e))?;
    let h = &r["holdout_unseen_files"];
    if !h["confusion_matrix"].is_array() || !h["labels"].is_array() {
        return Err(format!("{} has no hold-out confusion matrix", path.display()));
    }
    let mut out = serde_json::json!({
        "source": path.display().to_string(),
        "model_dir": dir.display().to_string(),
        "method": "Hold-out on capture files never seen in training (whole files in train or test); management frames only; 1 s windows",
        "accuracy": h["accuracy"],
        "f1_macro": h["f1_macro"],
        "labels": h["labels"],
        "matrix": h["confusion_matrix"],
        "per_class": h["per_class"],
        "total_samples": r["test_windows"],
        "train_windows": r["train_windows"],
        "test_windows": r["test_windows"],
        "train_files": r["train_files"],
        "test_files": r["test_files"],
        "grouped_cv": r["grouped_cv"],
        "rules_baseline": r["rules_baseline"],
    });
    if let Ok(extra) = std::fs::read_to_string(dir.join("paper_results_mgmt.json")) {
        if let Ok(x) = serde_json::from_str::<serde_json::Value>(&extra) {
            out["ablation"] = x["ablation"].clone();
            out["isolation_forest"] = x["isolation_forest"].clone();
            out["split_seeds"] = serde_json::json!({
                "accuracy_min": x["split_seeds"]["accuracy_min"],
                "accuracy_max": x["split_seeds"]["accuracy_max"],
                "f1_macro_min": x["split_seeds"]["f1_macro_min"],
                "f1_macro_max": x["split_seeds"]["f1_macro_max"],
            });
        }
    }
    Ok(out)
}

pub type SharedPrediction = Arc<Mutex<Option<MlPrediction>>>;

/// Frames waiting for the ML process; when full, frames are dropped (counted) instead of blocking capture.
pub const ML_QUEUE_CAPACITY: usize = 2048;
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const STARTUP_GRACE: Duration = Duration::from_secs(60);
const STALL_LIMIT: Duration = Duration::from_secs(30);

/// Runs the Python inference process under a supervisor: restarts with backoff, kills it if it stops answering.
pub struct MlBridge {
    tx: SyncSender<String>,
    runtime: Arc<RuntimeState>,
    pub latest_prediction: SharedPrediction,
}

enum Exit {
    Restart(&'static str),
    Shutdown,
}

impl MlBridge {
    /// Resolves Python interpreter and inference script whether invoked from repo root or `widps-backend/`.
    pub fn resolve_ml_paths() -> (String, String) {
        let py = std::env::var("WIDPS_PYTHON").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| {
            for candidate in ["ml/.venv/bin/python", "../ml/.venv/bin/python"] {
                if std::path::Path::new(candidate).exists() {
                    return candidate.to_string();
                }
            }
            "python3".to_string()
        });
        let script = std::env::var("WIDPS_ML_SCRIPT").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| {
            for candidate in ["ml/inference.py", "../ml/inference.py"] {
                if std::path::Path::new(candidate).exists() {
                    return candidate.to_string();
                }
            }
            "ml/inference.py".to_string()
        });
        (py, script)
    }

    pub fn start_python(python_path: &str, script_path: &str, runtime: Arc<RuntimeState>) -> Self {
        let (py, script) = (python_path.to_string(), script_path.to_string());
        Self::start(
            move || {
                let mut c = Command::new(&py);
                let _ = std::fs::create_dir_all("/tmp/widps-matplotlib");
                c.env("MPLCONFIGDIR", "/tmp/widps-matplotlib");
                c.env("WIDPS_MODEL_DIR", model_dir());
                c.args([script.as_str(), "--stdin"]);
                c
            },
            runtime,
        )
    }

    /// `make_command` builds a fresh command for every (re)start.
    pub fn start<F: Fn() -> Command + Send + 'static>(make_command: F, runtime: Arc<RuntimeState>) -> Self {
        let (tx, rx) = sync_channel::<String>(ML_QUEUE_CAPACITY);
        let prediction: SharedPrediction = Arc::new(Mutex::new(None));
        let (pred, rt) = (Arc::clone(&prediction), Arc::clone(&runtime));
        let _ = thread::Builder::new()
            .name("widps-ml-supervisor".into())
            .spawn(move || supervise(make_command, rx, pred, rt));
        Self { tx, runtime, latest_prediction: prediction }
    }

    /// Resolves online_trainer.py whether invoked from repo root or `widps-backend/`.
    pub fn resolve_trainer_path() -> String {
        std::env::var("WIDPS_ONLINE_TRAINER").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| {
            for candidate in ["ml/online_trainer.py", "../ml/online_trainer.py"] {
                if std::path::Path::new(candidate).exists() {
                    return candidate.to_string();
                }
            }
            "ml/online_trainer.py".to_string()
        })
    }

    /// Ask the live Python inference process to reload updated model artifacts in-band.
    pub fn request_reload(&self) -> bool {
        self.tx.try_send(r#"{"__cmd":"reload"}"#.to_string()).is_ok()
    }

    /// Never blocks: a full queue (slow or restarting ML process) drops the frame and counts it.
    pub fn send_frame(&self, frame: &FrameForMl) {
        if let Ok(json) = serde_json::to_string(frame) {
            if let Err(TrySendError::Full(_)) = self.tx.try_send(json) {
                self.runtime.note_ml_dropped();
            }
        }
    }
}

static RETRAIN_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static RETRAIN_LAST_RESULT: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn last_retrain_result() -> &'static Mutex<Option<String>> {
    RETRAIN_LAST_RESULT.get_or_init(|| Mutex::new(None))
}

struct RetrainGuard;
impl Drop for RetrainGuard {
    fn drop(&mut self) {
        RETRAIN_IN_PROGRESS.store(false, Ordering::SeqCst);
    }
}

/// Returns `(retraining_now, last_result_summary)`.
pub fn online_retrain_status() -> (bool, Option<String>) {
    let running = RETRAIN_IN_PROGRESS.load(Ordering::SeqCst);
    let last = last_retrain_result().lock().unwrap_or_else(|e| e.into_inner()).clone();
    (running, last)
}

/// Spawns `ml/online_trainer.py` in a background thread and hot-reloads `MlBridge` if a new model passes gates.
pub fn trigger_online_retrain(
    bridge: Option<Arc<MlBridge>>,
    db: crate::api::legacy::SharedDatabase,
    force: bool,
    actor: String,
) -> Result<(), String> {
    if RETRAIN_IN_PROGRESS
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Online retraining is already in progress".to_string());
    }

    let (py, _) = MlBridge::resolve_ml_paths();
    let trainer = MlBridge::resolve_trainer_path();
    let mdir = model_dir();
    let flag = if force { "--force" } else { "--retrain" };

    thread::Builder::new()
        .name("widps-online-retrain".into())
        .spawn(move || {
            let _guard = RetrainGuard;
            let _ = std::fs::create_dir_all("/tmp/widps-matplotlib");
            let mut cmd = Command::new(&py);
            cmd.env("MPLCONFIGDIR", "/tmp/widps-matplotlib")
                .env("WIDPS_MODEL_DIR", &mdir)
                .args([trainer.as_str(), flag]);

            match cmd.output() {
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    let tail = stdout
                        .lines()
                        .chain(stderr.lines())
                        .rev()
                        .find(|l| !l.trim().is_empty())
                        .unwrap_or("completed")
                        .trim()
                        .to_string();

                    let code = out.status.code().unwrap_or(-1);
                    let summary = if out.status.success() {
                        let reloaded = bridge.as_ref().map(|b| b.request_reload()).unwrap_or(false);
                        let msg = format!("deployed (hot_reload={}): {}", reloaded, tail);
                        crate::log_info!("online_learning", "Online model retrain succeeded", "hot_reloaded" => reloaded, "summary" => tail);
                        if let Ok(guard) = db.lock() {
                            guard.record_audit(&actor, "online_retrain", "model_rf", &msg);
                        }
                        msg
                    } else if code == 2 {
                        let msg = format!("skipped_or_gated: {}", tail);
                        crate::log_warn!("online_learning", "Online retrain skipped or blocked by regression gate", "summary" => tail);
                        if let Ok(guard) = db.lock() {
                            guard.record_audit(&actor, "online_retrain_gated", "model_rf", &msg);
                        }
                        msg
                    } else {
                        let msg = format!("failed (exit {}): {}", code, tail);
                        crate::log_error!("online_learning", "Online model retrain failed", "exit_code" => code, "summary" => tail);
                        if let Ok(guard) = db.lock() {
                            guard.record_audit(&actor, "online_retrain_failed", "model_rf", &msg);
                        }
                        msg
                    };
                    *last_retrain_result().lock().unwrap_or_else(|e| e.into_inner()) = Some(summary);
                }
                Err(e) => {
                    let msg = format!("spawn failed ({}): {}", py, e);
                    crate::log_error!("online_learning", "Failed to spawn online_trainer.py", "error" => e.to_string());
                    *last_retrain_result().lock().unwrap_or_else(|e| e.into_inner()) = Some(msg);
                }
            }
        })
        .map_err(|e| {
            RETRAIN_IN_PROGRESS.store(false, Ordering::SeqCst);
            format!("Failed to spawn retrain thread: {}", e)
        })?;

    Ok(())
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Discards queued frames for `d` (they would be stale after a restart). False if the bridge was dropped.
fn drain_for(rx: &Receiver<String>, d: Duration) -> bool {
    let until = Instant::now() + d;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        match rx.recv_timeout(left) {
            Ok(_) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return false,
        }
    }
}

fn supervise<F: Fn() -> Command>(make_command: F, rx: Receiver<String>, pred: SharedPrediction, runtime: Arc<RuntimeState>) {
    let seq = Arc::new(AtomicU64::new(1));
    let mut backoff = Duration::from_secs(1);
    let mut first = true;
    loop {
        if !first {
            runtime.note_ml_restart();
        }
        first = false;
        let mut cmd = make_command();
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[ml_bridge] cannot start ML process: {} (retrying in {:?})", e, backoff);
                crate::log_error!("ml_bridge", "Failed to start ML inference process", "error" => e.to_string(), "backoff_secs" => backoff.as_secs());
                runtime.set_ml_running(false);
                if !drain_for(&rx, backoff) {
                    return;
                }
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        };
        let started = Instant::now();
        runtime.set_ml_running(true);
        let last_in = Arc::new(AtomicU64::new(0));
        let last_out = Arc::new(AtomicU64::new(now_ms()));

        if let Some(stdout) = child.stdout.take() {
            let (pred, seq, last_out) = (Arc::clone(&pred), Arc::clone(&seq), Arc::clone(&last_out));
            thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    last_out.store(now_ms(), Ordering::Relaxed);
                    if let Ok(mut p) = serde_json::from_str::<MlPrediction>(&line) {
                        p.seq = seq.fetch_add(1, Ordering::Relaxed);
                        if p.label != "Normal" && p.confidence > 0.7 {
                            println!("[ML] {} (conf: {:.0}%, score: {}, frames: {})", p.label, p.confidence * 100.0, p.threat_score, p.frame_count);
                        }
                        *pred.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
                    }
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    eprintln!("[ml] {}", line);
                    crate::log_warn!("ml_bridge", &line);
                }
            });
        }

        let mut stdin = child.stdin.take();
        let child = Arc::new(Mutex::new(child));
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        {
            // Watchdog: input keeps arriving but the process has produced nothing for STALL_LIMIT -> kill it.
            let (child, alive, last_in, last_out) = (Arc::clone(&child), Arc::clone(&alive), Arc::clone(&last_in), Arc::clone(&last_out));
            thread::spawn(move || {
                while alive.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_secs(1));
                    let (i, o) = (last_in.load(Ordering::Relaxed), last_out.load(Ordering::Relaxed));
                    if started.elapsed() > STARTUP_GRACE && i > o && i - o > STALL_LIMIT.as_millis() as u64 {
                        eprintln!("[ml_bridge] ML process stalled for {:?}; killing it", STALL_LIMIT);
                        crate::log_warn!("ml_bridge", "ML process stalled; restarting", "stall_secs" => STALL_LIMIT.as_secs());
                        let _ = child.lock().unwrap_or_else(|e| e.into_inner()).kill();
                        return;
                    }
                }
            });
        }

        let exit = loop {
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(line) => {
                    last_in.store(now_ms(), Ordering::Relaxed);
                    let w = stdin.as_mut().map(|s| writeln!(s, "{}", line));
                    if !matches!(w, Some(Ok(()))) {
                        break Exit::Restart("stdin closed");
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break Exit::Shutdown,
            }
            if let Ok(Some(status)) = child.lock().unwrap_or_else(|e| e.into_inner()).try_wait() {
                eprintln!("[ml_bridge] ML process exited ({})", status);
                crate::log_warn!("ml_bridge", "ML process exited unexpectedly", "status" => status.to_string());
                break Exit::Restart("exited");
            }
        };
        alive.store(false, Ordering::Relaxed);
        drop(stdin.take());
        {
            let mut c = child.lock().unwrap_or_else(|e| e.into_inner());
            let _ = c.kill();
            let _ = c.wait();
        }
        runtime.set_ml_running(false);
        match exit {
            Exit::Shutdown => return,
            Exit::Restart(why) => {
                if started.elapsed() > STARTUP_GRACE {
                    backoff = Duration::from_secs(1);
                }
                eprintln!("[ml_bridge] restarting ML process ({}) in {:?}", why, backoff);
                if !drain_for(&rx, backoff) {
                    return;
                }
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        }
    }
}
/// Hands out each prediction at most once, however often it is polled.
pub struct PredictionGate {
    last_seq: u64,
}

impl PredictionGate {
    pub fn new() -> Self {
        Self { last_seq: 0 }
    }

    /// Returns the shared prediction only if it has not been returned before.
    pub fn take_new(&mut self, shared: &SharedPrediction) -> Option<MlPrediction> {
        let guard = shared.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(p) if p.seq > self.last_seq => {
                self.last_seq = p.seq;
                Some(p.clone())
            }
            _ => None,
        }
    }
}

/// Tracks which BSSID dominated the frames sent to the ML process since the last prediction, so a...
pub struct WindowAttribution {
    attack_frames: HashMap<String, u32>,
    all_frames: HashMap<String, u32>,
}

impl WindowAttribution {
    pub fn new() -> Self {
        Self { attack_frames: HashMap::new(), all_frames: HashMap::new() }
    }

    /// `is_attack_frame` marks frame types an attacker typically floods (deauth, disassoc, auth...
    pub fn record(&mut self, bssid: &str, is_attack_frame: bool) {
        *self.all_frames.entry(bssid.to_string()).or_insert(0) += 1;
        if is_attack_frame {
            *self.attack_frames.entry(bssid.to_string()).or_insert(0) += 1;
        }
    }

    /// Returns the BSSID with the most attack frames (falling back to the most frames overall) and starts...
    pub fn take_dominant(&mut self) -> Option<String> {
        let pick = |m: &HashMap<String, u32>| {
            m.iter()
                .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
                .map(|(k, _)| k.clone())
        };
        let result = pick(&self.attack_frames).or_else(|| pick(&self.all_frames));
        self.attack_frames.clear();
        self.all_frames.clear();
        result
    }
}

/// Seconds between consecutive frame timestamps (0.0 for the first frame).
pub struct InterFrameTimer {
    last_ts: Option<f64>,
}

impl InterFrameTimer {
    pub fn new() -> Self {
        Self { last_ts: None }
    }

    pub fn next(&mut self, ts: f64) -> f64 {
        let delta = match self.last_ts {
            Some(prev) if ts >= prev => ts - prev,
            _ => 0.0,
        };
        self.last_ts = Some(ts);
        delta
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pred(seq: u64, label: &str) -> MlPrediction {
        MlPrediction {
            label: label.to_string(),
            confidence: 0.9,
            threat_score: 80,
            inference_ms: 1.0,
            frame_count: 100,
            bssid: None,
            probabilities: None,
            shap_explanation: None,
            isolation_forest: None,
            zero_day: None,
            seq,
            features: None,
        }
    }

    #[test]
    fn gate_returns_each_prediction_once() {
        let shared: SharedPrediction = Arc::new(Mutex::new(None));
        let mut gate = PredictionGate::new();
        assert!(gate.take_new(&shared).is_none());

        *shared.lock().unwrap() = Some(pred(1, "Deauth_Flood"));
        assert_eq!(gate.take_new(&shared).unwrap().seq, 1);
        // Polled for the next 1,000 frames: must not be handed out again.
        for _ in 0..1000 {
            assert!(gate.take_new(&shared).is_none());
        }

        *shared.lock().unwrap() = Some(pred(2, "Evil_Twin"));
        let second = gate.take_new(&shared).unwrap();
        assert_eq!((second.seq, second.label.as_str()), (2, "Evil_Twin"));
        assert!(gate.take_new(&shared).is_none());
    }

    #[test]
    fn gate_ignores_stale_or_equal_seq() {
        let shared: SharedPrediction = Arc::new(Mutex::new(Some(pred(5, "Auth_Flood"))));
        let mut gate = PredictionGate::new();
        assert!(gate.take_new(&shared).is_some());
        *shared.lock().unwrap() = Some(pred(5, "Auth_Flood"));
        assert!(gate.take_new(&shared).is_none());
        *shared.lock().unwrap() = Some(pred(3, "Auth_Flood"));
        assert!(gate.take_new(&shared).is_none());
    }

    #[test]
    fn prediction_json_without_seq_defaults_to_zero() {
        let json = r#"{"label":"Normal","confidence":0.99,"threat_score":0,"inference_ms":1.2,"frame_count":10}"#;
        let p: MlPrediction = serde_json::from_str(json).unwrap();
        assert_eq!(p.seq, 0);
    }

    #[test]
    fn attribution_prefers_attack_frames_over_beacons() {
        let mut a = WindowAttribution::new();
        for _ in 0..500 {
            a.record("AA:AA:AA:AA:AA:AA", false); // busy legitimate AP beaconing
        }
        for _ in 0..40 {
            a.record("66:66:66:66:66:66", true); // deauth source
        }
        assert_eq!(a.take_dominant().as_deref(), Some("66:66:66:66:66:66"));
    }

    #[test]
    fn attribution_falls_back_to_busiest_bssid() {
        let mut a = WindowAttribution::new();
        for _ in 0..3 {
            a.record("11:11:11:11:11:11", false);
        }
        a.record("22:22:22:22:22:22", false);
        assert_eq!(a.take_dominant().as_deref(), Some("11:11:11:11:11:11"));
    }

    #[test]
    fn attribution_resets_after_take_and_handles_empty() {
        let mut a = WindowAttribution::new();
        assert_eq!(a.take_dominant(), None);
        a.record("11:11:11:11:11:11", true);
        assert!(a.take_dominant().is_some());
        assert_eq!(a.take_dominant(), None);
    }

    #[test]
    fn attribution_tie_break_is_deterministic() {
        for _ in 0..20 {
            let mut a = WindowAttribution::new();
            a.record("BB:BB:BB:BB:BB:BB", true);
            a.record("AA:AA:AA:AA:AA:AA", true);
            assert_eq!(a.take_dominant().as_deref(), Some("AA:AA:AA:AA:AA:AA"));
        }
    }

    #[test]
    fn inter_frame_timer_reports_deltas() {
        let mut t = InterFrameTimer::new();
        assert_eq!(t.next(100.0), 0.0);
        assert!((t.next(100.25) - 0.25).abs() < 1e-9);
        assert!((t.next(100.30) - 0.05).abs() < 1e-9);
        // Clock going backwards never yields a negative delta.
        assert_eq!(t.next(99.0), 0.0);
        assert!((t.next(99.5) - 0.5).abs() < 1e-9);
    }

    fn frame() -> FrameForMl {
        FrameForMl {
            fc_type: 0, fc_subtype: 12, bssid: "aa:bb:cc:dd:ee:ff".into(), channel: 6,
            dst: "ff:ff:ff:ff:ff:ff".into(), src: "aa:bb:cc:dd:ee:ff".into(), rssi: -50,
            frame_length: 26, duration: 0, protected: 0, retry: 0, reason_code: 7, seq_num: 1, inter_frame_time: 0.01, timestamp: 1.0,
        }
    }

    fn sh(script: &'static str) -> impl Fn() -> Command + Send + 'static {
        move || {
            let mut c = Command::new("sh");
            c.args(["-c", script]);
            c
        }
    }

    #[test]
    fn supervisor_restarts_a_process_that_exits() {
        let rt = Arc::new(RuntimeState::new("wlan1mon"));
        // Answers one frame with a prediction, then exits.
        let bridge = MlBridge::start(sh(r#"read l; echo '{"label":"Deauth_Flood","confidence":0.9,"threat_score":80,"inference_ms":1.0,"frame_count":5}'"#), Arc::clone(&rt));
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut max_seq = 0;
        while Instant::now() < deadline && max_seq < 2 {
            bridge.send_frame(&frame());
            thread::sleep(Duration::from_millis(100));
            max_seq = bridge.latest_prediction.lock().unwrap().as_ref().map(|p| p.seq).unwrap_or(0);
        }
        assert!(max_seq >= 2, "a second prediction must arrive from a restarted process (seq {})", max_seq);
        assert!(rt.pipeline_stats().ml_restarts >= 1);
    }

    #[test]
    fn slow_ml_process_never_blocks_the_sender() {
        let rt = Arc::new(RuntimeState::new("wlan1mon"));
        let bridge = MlBridge::start(sh("sleep 3"), Arc::clone(&rt));
        thread::sleep(Duration::from_millis(200));
        let start = Instant::now();
        for _ in 0..20_000 {
            bridge.send_frame(&frame());
        }
        assert!(start.elapsed() < Duration::from_secs(2), "send_frame blocked: {:?}", start.elapsed());
        assert!(rt.pipeline_stats().ml_dropped > 0);
    }

    #[test]
    fn missing_interpreter_reports_not_running() {
        let rt = Arc::new(RuntimeState::new("wlan1mon"));
        let bridge = MlBridge::start(|| Command::new("/nonexistent/widps-python"), Arc::clone(&rt));
        thread::sleep(Duration::from_millis(300));
        assert!(!rt.ml_running());
        let start = Instant::now();
        for _ in 0..5_000 {
            bridge.send_frame(&frame());
        }
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn prediction_with_shap_and_isolation_forest_round_trips() {
        let line = r#"{"label":"Deauth_Flood","confidence":0.98,"threat_score":83,"inference_ms":9.1,"frame_count":61,
            "probabilities":{"Deauth_Flood":0.98,"Normal":0.02},
            "shap_explanation":{"top_features":[{"feature":"deauth_disassoc_ratio","readable":"deauth disassoc ratio","shap_value":0.0557,
              "feature_value":0.9,"contribution_pct":11.2,"direction":"supports"}],"base_value":0.17,"explain_ms":32.0,"model_dir":"ml/output_mgmt"},
            "isolation_forest":{"is_anomaly":false,"confidence":0.43,"anomaly_score":0.07}}"#;
        let p: MlPrediction = serde_json::from_str(line).unwrap();
        assert_eq!(p.shap_explanation.as_ref().unwrap()["top_features"][0]["feature"], "deauth_disassoc_ratio");
        assert_eq!(p.isolation_forest.as_ref().unwrap()["is_anomaly"], false);
        let again = serde_json::to_value(&p).unwrap();
        assert_eq!(again["shap_explanation"]["base_value"], 0.17);
        let plain: MlPrediction = serde_json::from_str(r#"{"label":"Normal","confidence":0.9,"threat_score":0,"inference_ms":1.0,"frame_count":3}"#).unwrap();
        assert!(serde_json::to_value(&plain).unwrap().get("shap_explanation").is_none(), "absent fields are not serialized");
    }

    #[test]
    fn persist_stores_prediction_and_linked_explanation() {
        crate::store::audit::init_for_tests();
        let dir = std::env::temp_dir().join(format!("widps-xai-{}-{}", std::process::id(), line!()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = crate::store::db::Database::open(&dir.join("x.db").display().to_string());
        let mut p = pred(1, "Deauth_Flood");
        p.shap_explanation = Some(serde_json::json!({"top_features":[{"feature":"f","shap_value":0.1}],"base_value":0.2,"explain_ms":30.0,"model_dir":"ml/output_mgmt"}));
        let (pid, sid) = persist_prediction(&db, &p, Some("AA:BB:CC:DD:EE:FF"));
        assert!(pid.is_some() && sid.is_some());
        let rows = db.list_explanations(None, 10);
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].prediction_id, rows[0].bssid.as_deref()), (pid, Some("AA:BB:CC:DD:EE:FF")));
        assert_eq!(rows[0].top_features[0]["feature"], "f");
        assert_eq!(rows[0].model_dir.as_deref(), Some("ml/output_mgmt"));
        let (_, none) = persist_prediction(&db, &pred(2, "Evil_Twin"), None);
        assert!(none.is_none(), "no explanation stored when the prediction has none");
        assert_eq!(db.get_ml_predictions(10).len(), 2);
    }

    #[test]
    fn evaluation_report_is_reshaped_and_missing_report_is_explained() {
        let dir = std::env::temp_dir().join(format!("widps-eval-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load_evaluation(&dir).unwrap_err().contains("train_mgmt_eval.py"));
        std::fs::write(dir.join("eval_report.json"), r#"{"holdout_unseen_files":{"accuracy":0.9356,"f1_macro":0.8626,
            "labels":["A","B"],"confusion_matrix":[[1,0],[0,1]],"per_class":{"A":{"precision":1.0}}},
            "grouped_cv":{"scheme":"GroupKFold(5) by capture file"},"rules_baseline":{"recall_deauth_flood":0.97},
            "train_windows":3160,"test_windows":1521,"train_files":220,"test_files":95}"#).unwrap();
        let v = load_evaluation(&dir).unwrap();
        assert_eq!((v["accuracy"].as_f64(), v["total_samples"].as_u64()), (Some(0.9356), Some(1521)));
        assert_eq!(v["matrix"][1][1], 1);
        assert!(v["method"].as_str().unwrap().contains("never seen"));
    }

    #[test]
    fn persist_stores_120_features_when_present() {
        crate::store::audit::init_for_tests();
        let dir = std::env::temp_dir().join(format!("widps-feats-{}-{}", std::process::id(), line!()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = crate::store::db::Database::open(&dir.join("f.db").display().to_string());
        let mut p = pred(1, "Evil_Twin");
        p.features = Some(vec![0.25; 120]);
        let (pid, _) = persist_prediction(&db, &p, Some("AA:BB:CC:DD:EE:FF"));
        let pid = pid.expect("prediction id");
        let rows = db.get_ml_predictions(5);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].has_features);
        let (label, bssid, fjson) = db.get_prediction_features(pid).expect("stored features");
        assert_eq!(label, "Evil_Twin");
        assert_eq!(bssid.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        let parsed: Vec<f64> = serde_json::from_str(&fjson.unwrap()).unwrap();
        assert_eq!(parsed.len(), 120);
    }

    #[test]
    fn request_reload_enqueues_control_command() {
        let rt = Arc::new(RuntimeState::new("wlan1mon"));
        let bridge = MlBridge::start(
            sh(r#"read l; echo '{"label":"Normal","confidence":0.99,"threat_score":0,"inference_ms":1.0,"frame_count":1}'"#),
            Arc::clone(&rt),
        );
        assert!(bridge.request_reload());
    }
}

