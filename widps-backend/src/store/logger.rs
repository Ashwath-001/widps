//! WIDPS Structured Logging System (Enterprise/Microservice Style)

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::Mutex;
use std::time::Instant;

const LOG_DIR: &str = "data/logs";
const MAX_LOG_SIZE_BYTES: u64 = 50 * 1024 * 1024; // 50 MB per file

// Log Levels
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Fatal = 5,
}

impl Level {
    pub fn as_str(&self) -> &'static str {
        match self {
            Level::Trace => "TRACE",
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
            Level::Fatal => "FATAL",
        }
    }
}

// Log Entry
#[derive(Debug, serde::Serialize)]
struct LogEntry<'a> {
    #[serde(rename = "@timestamp")]
    timestamp: String,
    level: &'a str,
    service: &'a str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    span_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<f64>,
    #[serde(skip_serializing_if = "std::collections::HashMap::is_empty")]
    fields: std::collections::HashMap<&'a str, serde_json::Value>,
    host: &'a str,
    pid: u32,
}

// Global Logger
static LOGGER: Mutex<Option<Logger>> = Mutex::new(None);

pub struct Logger {
    min_level: Level,
    hostname: String,
    pid: u32,
    #[allow(dead_code)]
    current_file: Option<String>,
    stdout_enabled: bool,
    file_enabled: bool,
}

impl Logger {
    fn new(min_level: Level) -> Self {
        let _ = fs::create_dir_all(LOG_DIR);

        let hostname = hostname::get()
            .map(|h| h.to_string_lossy().to_string())
            .unwrap_or_else(|_| "widps-sensor".to_string());

        Self {
            min_level,
            hostname,
            pid: std::process::id(),
            current_file: None,
            stdout_enabled: true,
            file_enabled: true,
        }
    }

    fn log_file_path() -> String {
        let date = chrono::Local::now().format("%Y-%m-%d").to_string();
        format!("{}/widps-{}.jsonl", LOG_DIR, date)
    }

    fn write_entry(&mut self, entry: &str) {
        if self.stdout_enabled {
            println!("{}", entry);
        }

        if self.file_enabled {
            let path = Self::log_file_path();

            // Rotate if file too large (keep timestamped archive instead of overwriting .1)
            if let Ok(meta) = fs::metadata(&path) {
                if meta.len() > MAX_LOG_SIZE_BYTES {
                    let stamp = chrono::Local::now().format("%H%M%S").to_string();
                    let rotated = format!("{}.{}", path, stamp);
                    let _ = fs::rename(&path, &rotated);
                }
            }

            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
                let _ = writeln!(f, "{}", entry);
            }
        }
    }
}

// Public API

/// Initialize the global logger.
pub fn init(min_level: Level) {
    let logger = Logger::new(min_level);
    *LOGGER.lock().unwrap() = Some(logger);
}

/// Core log function.
pub fn log(level: Level, service: &str, message: &str, fields: &[(&str, serde_json::Value)]) {
    let mut guard = LOGGER.lock().unwrap();
    let logger = match guard.as_mut() {
        Some(l) => l,
        None => return, // Logger not initialized
    };

    if level < logger.min_level {
        return;
    }

    let timestamp = chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string();

    let fields_map: std::collections::HashMap<&str, serde_json::Value> =
        fields.iter().cloned().collect();

    let entry = LogEntry {
        timestamp,
        level: level.as_str(),
        service,
        message,
        trace_id: None,
        span_id: None,
        duration_ms: None,
        fields: fields_map,
        host: &logger.hostname,
        pid: logger.pid,
    };

    if let Ok(json) = serde_json::to_string(&entry) {
        logger.write_entry(&json);
    }
}

/// Deletes structured log files older than `max_age_days` (keeps today's log intact).
pub fn prune_logs_older_than(max_age_days: u32) -> u32 {
    if max_age_days == 0 {
        return 0;
    }
    let cutoff = chrono::Local::now() - chrono::Duration::days(max_age_days as i64);
    let cutoff_epoch = cutoff.timestamp();
    let Ok(entries) = fs::read_dir(LOG_DIR) else { return 0 };
    let mut removed = 0u32;
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("widps-") {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if let Ok(modified) = meta.modified() {
                if let Ok(dur) = modified.duration_since(std::time::UNIX_EPOCH) {
                    if (dur.as_secs() as i64) < cutoff_epoch && fs::remove_file(&p).is_ok() {
                        removed += 1;
                    }
                }
            }
        }
    }
    removed
}

/// Log with a duration measurement (for timing operations)
#[allow(dead_code)]
pub fn log_timed(level: Level, service: &str, message: &str, started: Instant, fields: &[(&str, serde_json::Value)]) {
    let duration_ms = started.elapsed().as_secs_f64() * 1000.0;

    let mut guard = LOGGER.lock().unwrap();
    let logger = match guard.as_mut() {
        Some(l) => l,
        None => return,
    };

    if level < logger.min_level {
        return;
    }

    let timestamp = chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string();

    let fields_map: std::collections::HashMap<&str, serde_json::Value> =
        fields.iter().cloned().collect();

    let entry = LogEntry {
        timestamp,
        level: level.as_str(),
        service,
        message,
        trace_id: None,
        span_id: None,
        duration_ms: Some(duration_ms),
        fields: fields_map,
        host: &logger.hostname,
        pid: logger.pid,
    };

    if let Ok(json) = serde_json::to_string(&entry) {
        logger.write_entry(&json);
    }
}

/// Deletes structured log files older than `max_age_days` (keeps today's log intact).
pub fn prune_logs_older_than(max_age_days: u32) -> u32 {
    if max_age_days == 0 {
        return 0;
    }
    let cutoff = chrono::Local::now() - chrono::Duration::days(max_age_days as i64);
    let cutoff_epoch = cutoff.timestamp();
    let Ok(entries) = fs::read_dir(LOG_DIR) else { return 0 };
    let mut removed = 0u32;
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("widps-") {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if let Ok(modified) = meta.modified() {
                if let Ok(dur) = modified.duration_since(std::time::UNIX_EPOCH) {
                    if (dur.as_secs() as i64) < cutoff_epoch && fs::remove_file(&p).is_ok() {
                        removed += 1;
                    }
                }
            }
        }
    }
    removed
}

// Convenience macros

#[macro_export]
macro_rules! log_info {
    ($service:expr, $msg:expr) => {
        $crate::store::logger::log($crate::store::logger::Level::Info, $service, $msg, &[])
    };
    ($service:expr, $msg:expr, $($key:expr => $val:expr),+ $(,)?) => {
        $crate::store::logger::log($crate::store::logger::Level::Info, $service, $msg, &[$(($key, serde_json::json!($val))),+])
    };
}

#[macro_export]
macro_rules! log_warn {
    ($service:expr, $msg:expr) => {
        $crate::store::logger::log($crate::store::logger::Level::Warn, $service, $msg, &[])
    };
    ($service:expr, $msg:expr, $($key:expr => $val:expr),+ $(,)?) => {
        $crate::store::logger::log($crate::store::logger::Level::Warn, $service, $msg, &[$(($key, serde_json::json!($val))),+])
    };
}

#[macro_export]
macro_rules! log_error {
    ($service:expr, $msg:expr) => {
        $crate::store::logger::log($crate::store::logger::Level::Error, $service, $msg, &[])
    };
    ($service:expr, $msg:expr, $($key:expr => $val:expr),+ $(,)?) => {
        $crate::store::logger::log($crate::store::logger::Level::Error, $service, $msg, &[$(($key, serde_json::json!($val))),+])
    };
}

#[macro_export]
macro_rules! log_debug {
    ($service:expr, $msg:expr) => {
        $crate::store::logger::log($crate::store::logger::Level::Debug, $service, $msg, &[])
    };
    ($service:expr, $msg:expr, $($key:expr => $val:expr),+ $(,)?) => {
        $crate::store::logger::log($crate::store::logger::Level::Debug, $service, $msg, &[$(($key, serde_json::json!($val))),+])
    };
}

#[macro_export]
macro_rules! log_trace {
    ($service:expr, $msg:expr) => {
        $crate::store::logger::log($crate::store::logger::Level::Trace, $service, $msg, &[])
    };
    ($service:expr, $msg:expr, $($key:expr => $val:expr),+ $(,)?) => {
        $crate::store::logger::log($crate::store::logger::Level::Trace, $service, $msg, &[$(($key, serde_json::json!($val))),+])
    };
}
