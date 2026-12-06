use crate::store::audit;
use rusqlite::{params, Connection, OptionalExtension};
use std::io::Write;
use std::sync::{Arc, Mutex};

pub type SharedDb = Arc<Mutex<Database>>;

pub struct Database {
    conn: Connection,
}

impl Database {
    pub fn open(path: &str) -> Self {
        // Ensure parent directory exists
        if let Some(parent) = std::path::Path::new(path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        let conn = Connection::open(path).expect("Failed to open SQLite database");

        conn.execute_batch("
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA cache_size = -8000;
            PRAGMA busy_timeout = 5000;
        ").expect("Failed to set PRAGMA");

        conn.execute_batch("
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT,
                bssid TEXT,
                source TEXT DEFAULT 'rule',
                acknowledged INTEGER DEFAULT 0,
                hmac_signature TEXT
            );

            CREATE TABLE IF NOT EXISTS networks (
                bssid TEXT PRIMARY KEY,
                ssid TEXT,
                channel INTEGER,
                rssi INTEGER,
                vendor TEXT,
                encryption TEXT,
                status TEXT DEFAULT 'Normal',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ml_predictions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                label TEXT NOT NULL,
                confidence REAL,
                threat_score INTEGER,
                frame_count INTEGER
            );

            CREATE TABLE IF NOT EXISTS shap_explanations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                prediction_label TEXT NOT NULL,
                confidence REAL,
                top_features TEXT NOT NULL,
                shap_values TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
            CREATE INDEX IF NOT EXISTS idx_ml_time ON ml_predictions(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_shap_time ON shap_explanations(timestamp DESC);

            CREATE TABLE IF NOT EXISTS confirmed_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                label TEXT NOT NULL,
                confirmed_by TEXT DEFAULT 'admin',
                features TEXT NOT NULL,
                used_in_retrain INTEGER DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_confirmed_label ON confirmed_samples(label);
        ").expect("Failed to create tables");

        // Migration: add hmac_signature column if missing (existing DBs)
        let _ = conn.execute("ALTER TABLE alerts ADD COLUMN hmac_signature TEXT", []);
        // Hash-chain columns; rows written before this migration stay unchained ("legacy").
        let _ = conn.execute("ALTER TABLE alerts ADD COLUMN prev_hash TEXT", []);
        let _ = conn.execute("ALTER TABLE alerts ADD COLUMN record_hash TEXT", []);
        let _ = conn.execute("ALTER TABLE alerts ADD COLUMN archived INTEGER NOT NULL DEFAULT 0", []);
        // Analyst state; not part of the record hash (changes are written to audit_log instead).
        for col in ["ack_by TEXT", "ack_at TEXT", "verdict TEXT", "verdict_label TEXT", "verdict_by TEXT", "verdict_at TEXT"] {
            let _ = conn.execute(&format!("ALTER TABLE alerts ADD COLUMN {}", col), []);
        }
        conn.execute_batch("
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL DEFAULT '',
                detail TEXT NOT NULL DEFAULT '',
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS chain_anchor (
                chain TEXT PRIMARY KEY,
                last_hash TEXT NOT NULL,
                last_id INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sensor_settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS quarantines (
                mac TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                source TEXT NOT NULL,
                score INTEGER NOT NULL DEFAULT 0,
                ttl_secs INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                actor TEXT NOT NULL,
                mode TEXT NOT NULL,
                released INTEGER NOT NULL DEFAULT 0,
                released_by TEXT,
                released_at INTEGER
            );
        ").expect("Failed to create audit and settings tables");
        // Migration: add shap_explanations table if not already created above (handled by CREATE TABLE IF NOT...
        // Link predictions and explanations to the device and to each other.
        let _ = conn.execute("ALTER TABLE ml_predictions ADD COLUMN bssid TEXT", []);
        let _ = conn.execute("ALTER TABLE ml_predictions ADD COLUMN features_json TEXT", []);
        for col in ["prediction_id INTEGER", "bssid TEXT", "base_value REAL", "explain_ms REAL", "model_dir TEXT"] {
            let _ = conn.execute(&format!("ALTER TABLE shap_explanations ADD COLUMN {}", col), []);
        }

        crate::api::auth::migrate(&conn);

        Self { conn }
    }

    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Runs `f` inside BEGIN IMMEDIATE, so reading the chain tip and appending are atomic across connections.
    fn immediate<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        match f(&self.conn) {
            Ok(v) => match self.conn.execute_batch("COMMIT") {
                Ok(()) => Ok(v),
                Err(e) => {
                    let _ = self.conn.execute_batch("ROLLBACK");
                    Err(e)
                }
            },
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Appends a hash-chained alert using the caller's timestamp; returns its id and record hash.
    pub fn insert_alert(&self, ts: &str, severity: &str, title: &str, detail: &str, bssid: Option<&str>, source: &str) -> Option<ChainedRecord> {
        let bssid = bssid.unwrap_or("");
        let res = self.immediate(|c| {
            let prev = chain_tip(c, "alerts")?;
            let hash = audit::alert_record_hash(&prev, ts, severity, title, detail, bssid, source);
            c.execute(
                "INSERT INTO alerts (timestamp, severity, title, detail, bssid, source, hmac_signature, prev_hash, record_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?7)",
                params![ts, severity, title, detail, bssid, source, hash, prev],
            )?;
            Ok(ChainedRecord { id: c.last_insert_rowid(), record_hash: hash })
        });
        match res {
            Ok(r) => Some(r),
            Err(e) => {
                eprintln!("[db] alert insert failed: {}", e);
                None
            }
        }
    }

    /// Appends a hash-chained entry to audit_log.
    pub fn record_audit(&self, actor: &str, action: &str, target: &str, detail: &str) -> bool {
        match self.immediate(|c| append_audit(c, actor, action, target, detail)) {
            Ok(_) => true,
            Err(e) => {
                eprintln!("[db] audit insert failed: {}", e);
                false
            }
        }
    }

    /// Exports every visible alert to `archive_file` (JSONL, fsynced), then hides them; nothing is deleted.
    pub fn archive_all_alerts(&self, archive_file: &std::path::Path, actor: &str) -> Result<u32, String> {
        if let Some(parent) = archive_file.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        self.immediate(|c| {
            let mut stmt = c.prepare(
                "SELECT id, timestamp, severity, title, COALESCE(detail,''), COALESCE(bssid,''), COALESCE(source,''),
                        acknowledged, COALESCE(prev_hash,''), COALESCE(record_hash,'')
                 FROM alerts WHERE archived = 0 ORDER BY id",
            )?;
            let rows: Vec<serde_json::Value> = stmt
                .query_map([], |r| {
                    Ok(serde_json::json!({
                        "id": r.get::<_, i64>(0)?, "timestamp": r.get::<_, String>(1)?,
                        "severity": r.get::<_, String>(2)?, "title": r.get::<_, String>(3)?,
                        "detail": r.get::<_, String>(4)?, "bssid": r.get::<_, String>(5)?,
                        "source": r.get::<_, String>(6)?, "acknowledged": r.get::<_, i64>(7)? != 0,
                        "prev_hash": r.get::<_, String>(8)?, "record_hash": r.get::<_, String>(9)?,
                    }))
                })?
                .collect::<Result<_, _>>()?;
            let io = |e: std::io::Error| rusqlite::Error::ToSqlConversionFailure(Box::new(e));
            let mut f = std::fs::OpenOptions::new().create_new(true).write(true).open(archive_file).map_err(io)?;
            for row in &rows {
                writeln!(f, "{}", row).map_err(io)?;
            }
            f.sync_all().map_err(io)?;
            let n = c.execute("UPDATE alerts SET archived = 1 WHERE archived = 0", [])?;
            append_audit(c, actor, "alerts_archive", &archive_file.display().to_string(), &format!("{} alerts archived", n))?;
            Ok(n as u32)
        })
        .map_err(|e| e.to_string())
    }

    /// Verifies the alert chain from its anchor (or genesis) to the newest record.
    pub fn verify_alert_chain(&self) -> ChainReport {
        let legacy: u32 = self.conn
            .query_row("SELECT COUNT(*) FROM alerts WHERE record_hash IS NULL OR record_hash = ''", [], |r| r.get(0))
            .unwrap_or(0);
        let rows = self.conn.prepare(
            "SELECT id, timestamp, severity, title, COALESCE(detail,''), COALESCE(bssid,''), COALESCE(source,''), COALESCE(prev_hash,''), record_hash
             FROM alerts WHERE record_hash IS NOT NULL AND record_hash != '' ORDER BY id",
        ).and_then(|mut st| {
            st.query_map([], |r| {
                let f: Vec<String> = (1..=6).map(|i| r.get::<_, String>(i)).collect::<Result<_, _>>()?;
                let expected = audit::alert_record_hash(&r.get::<_, String>(7)?, &f[0], &f[1], &f[2], &f[3], &f[4], &f[5]);
                Ok(ChainRow { id: r.get(0)?, prev: r.get(7)?, stored: r.get(8)?, recomputed: expected })
            })?.collect::<Result<Vec<_>, _>>()
        });
        let mut report = walk_chain(rows, anchor(&self.conn, "alerts"));
        report.legacy_unchained = legacy;
        report
    }

    pub fn verify_audit_chain(&self) -> ChainReport {
        let rows = self.conn.prepare(
            "SELECT id, timestamp, actor, action, target, detail, prev_hash, record_hash FROM audit_log ORDER BY id",
        ).and_then(|mut st| {
            st.query_map([], |r| {
                let f: Vec<String> = (1..=5).map(|i| r.get::<_, String>(i)).collect::<Result<_, _>>()?;
                let expected = audit::audit_record_hash(&r.get::<_, String>(6)?, &f[0], &f[1], &f[2], &f[3], &f[4]);
                Ok(ChainRow { id: r.get(0)?, prev: r.get(6)?, stored: r.get(7)?, recomputed: expected })
            })?.collect::<Result<Vec<_>, _>>()
        });
        walk_chain(rows, anchor(&self.conn, "audit_log"))
    }

    pub fn recent_audit(&self, limit: u32) -> Vec<AuditRow> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT id, timestamp, actor, action, target, detail, record_hash FROM audit_log ORDER BY id DESC LIMIT ?1",
        ) else {
            return Vec::new();
        };
        stmt.query_map(params![limit], |r| {
            Ok(AuditRow {
                id: r.get(0)?, timestamp: r.get(1)?, actor: r.get(2)?, action: r.get(3)?,
                target: r.get(4)?, detail: r.get(5)?, record_hash: r.get(6)?,
            })
        })
        .map(|it| it.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
    }

    pub fn insert_network(&self, bssid: &str, ssid: &str, channel: u8, rssi: i8, vendor: &str, encryption: &str, status: &str) {
        let ts = chrono::Local::now().format("%H:%M:%S").to_string();
        let _ = self.conn.execute(
            "INSERT OR REPLACE INTO networks (bssid, ssid, channel, rssi, vendor, encryption, status, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7,
                     COALESCE((SELECT first_seen FROM networks WHERE bssid = ?1), ?8), ?8)",
            params![bssid, ssid, channel, rssi as i32, vendor, encryption, status, ts],
        );
    }

    pub fn insert_ml_prediction(&self, label: &str, confidence: f64, threat_score: u32, frame_count: u32, bssid: Option<&str>) -> Option<i64> {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        self.conn.execute(
            "INSERT INTO ml_predictions (timestamp, label, confidence, threat_score, frame_count, bssid) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![ts, label, confidence, threat_score as i32, frame_count as i32, bssid],
        ).ok().map(|_| self.conn.last_insert_rowid())
    }

    /// Persist the 120-element feature vector captured for a non-Normal ML prediction
    /// so an analyst can later mark it benign and feed it into online retraining.
    pub fn save_prediction_features(&self, prediction_id: i64, features_json: &str) {
        let _ = self.conn.execute(
            "UPDATE ml_predictions SET features_json = ?1 WHERE id = ?2",
            params![features_json, prediction_id],
        );
    }

    /// Look up a prediction's `(label, bssid, features_json)` for benign feedback / re-labeling.
    pub fn get_prediction_features(&self, prediction_id: i64) -> Option<(String, Option<String>, Option<String>)> {
        self.conn
            .query_row(
                "SELECT label, bssid, features_json FROM ml_predictions WHERE id = ?1",
                params![prediction_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .ok()
    }

    pub fn insert_shap_explanation(&self, e: &NewExplanation) -> Option<i64> {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        self.conn.execute(
            "INSERT INTO shap_explanations (timestamp, prediction_label, confidence, top_features, shap_values, prediction_id, bssid, base_value, explain_ms, model_dir)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![ts, e.label, e.confidence, e.top_features_json, e.full_json, e.prediction_id, e.bssid, e.base_value, e.explain_ms, e.model_dir],
        ).ok().map(|_| self.conn.last_insert_rowid())
    }

    /// Newest first; `before_id` pages backwards. top_features is returned as parsed JSON.
    pub fn list_explanations(&self, before_id: Option<i64>, limit: u32) -> Vec<ExplanationV1> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT id, timestamp, prediction_label, confidence, top_features, prediction_id, bssid, base_value, explain_ms, model_dir
             FROM shap_explanations WHERE ?1 IS NULL OR id < ?1 ORDER BY id DESC LIMIT ?2",
        ) else {
            return Vec::new();
        };
        stmt.query_map(params![before_id, limit], |r| {
            let top: String = r.get(4)?;
            Ok(ExplanationV1 {
                id: r.get(0)?,
                time: r.get(1)?,
                label: r.get(2)?,
                confidence: r.get(3)?,
                top_features: serde_json::from_str(&top).unwrap_or_default(),
                prediction_id: r.get(5)?,
                bssid: r.get::<_, Option<String>>(6)?.filter(|s| !s.is_empty()),
                base_value: r.get(7)?,
                explain_ms: r.get(8)?,
                model_dir: r.get(9)?,
            })
        })
        .map(|it| it.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
    }

    pub fn insert_confirmed_sample(&self, label: &str, features_json: &str) {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let _ = self.conn.execute(
            "INSERT INTO confirmed_samples (timestamp, label, features) VALUES (?1, ?2, ?3)",
            params![ts, label, features_json],
        );
    }

    /// Atomically queue a verified training sample and record an audit trail entry.
    pub fn queue_confirmed_sample(&self, label: &str, actor: &str, detail: &str, features_json: &str) -> Result<i64, String> {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        self.immediate(|c| {
            c.execute(
                "INSERT INTO confirmed_samples (timestamp, label, features) VALUES (?1, ?2, ?3)",
                params![ts, label, features_json],
            )?;
            let id = c.last_insert_rowid();
            append_audit(c, actor, "confirmed_sample_queued", label, detail)?;
            Ok(id)
        })
        .map_err(|e| e.to_string())
    }

    #[allow(dead_code)]
    pub fn get_unretrained_samples(&self) -> Vec<ConfirmedSampleRow> {
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, label, features FROM confirmed_samples WHERE used_in_retrain = 0"
        ).unwrap();

        stmt.query_map([], |row| {
            Ok(ConfirmedSampleRow {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                label: row.get(2)?,
                features: row.get(3)?,
            })
        }).unwrap().filter_map(|r| r.ok()).collect()
    }

    #[allow(dead_code)]
    pub fn mark_samples_retrained(&self, ids: &[i64]) {
        for id in ids {
            let _ = self.conn.execute(
                "UPDATE confirmed_samples SET used_in_retrain = 1 WHERE id = ?1",
                params![id],
            );
        }
    }

    pub fn get_confirmed_sample_count(&self) -> (u32, u32) {
        let total: u32 = self.conn.query_row(
            "SELECT COUNT(*) FROM confirmed_samples", [], |row| row.get(0)
        ).unwrap_or(0);
        let pending: u32 = self.conn.query_row(
            "SELECT COUNT(*) FROM confirmed_samples WHERE used_in_retrain = 0", [], |row| row.get(0)
        ).unwrap_or(0);
        (total, pending)
    }

    pub fn get_recent_alerts(&self, limit: u32) -> Vec<AlertRow> {
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, severity, title, COALESCE(detail,''), acknowledged, COALESCE(hmac_signature,'') FROM alerts WHERE archived = 0 ORDER BY id DESC LIMIT ?1"
        ).unwrap();

        stmt.query_map(params![limit], |row| {
            Ok(AlertRow {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                severity: row.get(2)?,
                title: row.get(3)?,
                detail: row.get(4)?,
                acknowledged: row.get::<_, i32>(5)? != 0,
                hmac_signature: row.get::<_, String>(6).unwrap_or_default(),
            })
        }).unwrap().filter_map(|r| r.ok()).collect()
    }

    #[allow(dead_code)]
    pub fn acknowledge_alert(&self, alert_id: i64) -> bool {
        let affected = self.conn.execute(
            "UPDATE alerts SET acknowledged = 1 WHERE id = ?1",
            params![alert_id],
        ).unwrap_or(0);
        affected > 0
    }

    /// Acknowledges once; a second call reports AlreadyDone and keeps the first ack_by/ack_at.
    pub fn ack_alert(&self, id: i64, actor: &str) -> AckResult {
        match self.conn.execute(
            "UPDATE alerts SET acknowledged = 1, ack_by = ?2, ack_at = ?3 WHERE id = ?1 AND acknowledged = 0",
            params![id, actor, now_ts()],
        ) {
            Ok(1) => AckResult::Done,
            Ok(_) => match self.conn.query_row("SELECT 1 FROM alerts WHERE id = ?1", params![id], |_| Ok(())).optional() {
                Ok(Some(())) => AckResult::AlreadyDone,
                _ => AckResult::NotFound,
            },
            Err(_) => AckResult::NotFound,
        }
    }

    pub fn set_verdict(&self, id: i64, verdict: &str, label: Option<&str>, actor: &str) -> bool {
        self.conn.execute(
            "UPDATE alerts SET verdict = ?2, verdict_label = ?3, verdict_by = ?4, verdict_at = ?5 WHERE id = ?1",
            params![id, verdict, label, actor, now_ts()],
        ).map(|n| n == 1).unwrap_or(false)
    }

    /// Acknowledges open duplicate alerts sharing the same `(bssid, title)` when marked false positive / benign.
    pub fn ack_matching_false_positives(
        &self,
        bssid: &str,
        title: &str,
        verdict: &str,
        label: Option<&str>,
        actor: &str,
    ) -> usize {
        let ts = now_ts();
        self.conn
            .execute(
                "UPDATE alerts \
                 SET acknowledged = 1, \
                     ack_by = COALESCE(ack_by, ?3), \
                     ack_at = COALESCE(ack_at, ?4), \
                     verdict = COALESCE(verdict, ?5), \
                     verdict_label = COALESCE(verdict_label, ?6), \
                     verdict_by = COALESCE(verdict_by, ?3), \
                     verdict_at = COALESCE(verdict_at, ?4) \
                 WHERE archived = 0 \
                   AND UPPER(COALESCE(bssid, '')) = UPPER(?1) \
                   AND title = ?2 \
                   AND (acknowledged = 0 OR verdict IS NULL)",
                params![bssid, title, actor, ts, verdict, label],
            )
            .unwrap_or(0)
    }

    /// Acknowledges all open alerts for a given BSSID (used when isolating into Observation Bay or clearing).
    pub fn ack_all_for_bssid(&self, bssid: &str, verdict: Option<&str>, actor: &str) -> usize {
        let ts = now_ts();
        self.conn
            .execute(
                "UPDATE alerts \
                 SET acknowledged = 1, \
                     ack_by = COALESCE(ack_by, ?2), \
                     ack_at = COALESCE(ack_at, ?3), \
                     verdict = COALESCE(verdict, ?4), \
                     verdict_by = CASE WHEN ?4 IS NOT NULL THEN COALESCE(verdict_by, ?2) ELSE verdict_by END, \
                     verdict_at = CASE WHEN ?4 IS NOT NULL THEN COALESCE(verdict_at, ?3) ELSE verdict_at END \
                 WHERE archived = 0 \
                   AND UPPER(COALESCE(bssid, '')) = UPPER(?1) \
                   AND acknowledged = 0",
                params![bssid, actor, ts, verdict],
            )
            .unwrap_or(0)
    }

    /// Newest first; `before_id` pages backwards.
    pub fn list_alerts(&self, q: &AlertQuery) -> Vec<AlertV1> {
        let mut sql = format!("SELECT {} FROM alerts WHERE 1 = 1", ALERT_V1_COLS);
        let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        if !q.include_archived {
            sql.push_str(" AND archived = 0");
        }
        if let Some(b) = q.before_id {
            args.push(Box::new(b));
            sql.push_str(&format!(" AND id < ?{}", args.len()));
        }
        if let Some(sev) = &q.severity {
            args.push(Box::new(sev.clone()));
            sql.push_str(&format!(" AND severity = ?{}", args.len()));
        }
        if let Some(det) = &q.detector {
            args.push(Box::new(det.clone()));
            sql.push_str(&format!(" AND source = ?{}", args.len()));
        }
        if let Some(ack) = q.acknowledged {
            args.push(Box::new(ack as i64));
            sql.push_str(&format!(" AND acknowledged = ?{}", args.len()));
        }
        args.push(Box::new(q.limit as i64));
        sql.push_str(&format!(" ORDER BY id DESC LIMIT ?{}", args.len()));
        let Ok(mut stmt) = self.conn.prepare(&sql) else { return Vec::new() };
        stmt.query_map(rusqlite::params_from_iter(args.iter().map(|a| a.as_ref())), alert_v1_from_row)
            .map(|it| it.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    pub fn get_alert(&self, id: i64) -> Option<AlertV1> {
        self.conn
            .query_row(&format!("SELECT {} FROM alerts WHERE id = ?1", ALERT_V1_COLS), params![id], alert_v1_from_row)
            .optional()
            .unwrap_or(None)
    }

    pub fn audit_page(&self, before_id: Option<i64>, limit: u32) -> Vec<AuditRow> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT id, timestamp, actor, action, target, detail, record_hash FROM audit_log
             WHERE ?1 IS NULL OR id < ?1 ORDER BY id DESC LIMIT ?2",
        ) else {
            return Vec::new();
        };
        stmt.query_map(params![before_id, limit], |r| {
            Ok(AuditRow {
                id: r.get(0)?, timestamp: r.get(1)?, actor: r.get(2)?, action: r.get(3)?,
                target: r.get(4)?, detail: r.get(5)?, record_hash: r.get(6)?,
            })
        })
        .map(|it| it.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
    }

    #[allow(dead_code)]
    pub fn get_alert_count(&self) -> u32 {
        self.conn.query_row("SELECT COUNT(*) FROM alerts", [], |row| row.get(0)).unwrap_or(0)
    }

    pub fn get_ml_predictions(&self, limit: u32) -> Vec<MlPredRow> {
        let mut stmt = self.conn.prepare(
            "SELECT timestamp, label, confidence, threat_score, frame_count, id, bssid,
                    (features_json IS NOT NULL AND features_json != '') AS has_features
             FROM ml_predictions ORDER BY id DESC LIMIT ?1"
        ).unwrap();

        stmt.query_map(params![limit], |row| {
            Ok(MlPredRow {
                timestamp: row.get(0)?,
                label: row.get(1)?,
                confidence: row.get(2)?,
                threat_score: row.get(3)?,
                frame_count: row.get(4)?,
                id: row.get(5)?,
                bssid: row.get(6)?,
                has_features: row.get::<_, i64>(7).unwrap_or(0) != 0,
            })
        }).unwrap().filter_map(|r| r.ok()).collect()
    }

    pub fn get_recent_shap(&self, limit: u32) -> Vec<ShapRow> {
        let mut stmt = self.conn.prepare(
            "SELECT timestamp, prediction_label, confidence, top_features, shap_values FROM shap_explanations ORDER BY id DESC LIMIT ?1"
        ).unwrap();

        stmt.query_map(params![limit], |row| {
            Ok(ShapRow {
                timestamp: row.get(0)?,
                prediction_label: row.get(1)?,
                confidence: row.get(2)?,
                top_features: row.get(3)?,
                shap_values: row.get(4)?,
            })
        }).unwrap().filter_map(|r| r.ok()).collect()
    }

    /// Prune alerts older than N days
    /// Deletes a prefix of the chain (ids up to the newest expired alert) and moves the anchor forward.
    pub fn prune_alerts_older_than(&self, days: u32) -> u32 {
        let cutoff = chrono::Local::now() - chrono::Duration::days(days as i64);
        let cutoff_str = cutoff.format("%Y-%m-%d %H:%M:%S").to_string();
        self.prune_alerts_before(&cutoff_str)
    }

    fn prune_alerts_before(&self, cutoff_str: &str) -> u32 {
        self.immediate(|c| {
            let max_id: Option<i64> = c.query_row("SELECT MAX(id) FROM alerts WHERE timestamp < ?1", params![cutoff_str], |r| r.get(0))?;
            let Some(max_id) = max_id else { return Ok(0) };
            let last: Option<(i64, String)> = c.query_row(
                "SELECT id, record_hash FROM alerts WHERE id <= ?1 AND record_hash IS NOT NULL AND record_hash != '' ORDER BY id DESC LIMIT 1",
                params![max_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ).optional()?;
            let n = c.execute("DELETE FROM alerts WHERE id <= ?1", params![max_id])?;
            if let Some((id, hash)) = &last {
                set_anchor(c, "alerts", hash, *id)?;
            }
            append_audit(c, "system", "retention_prune", "alerts",
                &format!("deleted {} alerts with id <= {} (timestamp < {})", n, max_id, cutoff_str))?;
            Ok(n as u32)
        })
        .unwrap_or(0)
    }

    /// Prune ML predictions older than N days
    pub fn prune_predictions_older_than(&self, days: u32) -> u32 {
        let cutoff = chrono::Local::now() - chrono::Duration::days(days as i64);
        let cutoff_str = cutoff.format("%Y-%m-%d %H:%M:%S").to_string();
        self.conn.execute(
            "DELETE FROM ml_predictions WHERE timestamp < ?1",
            params![cutoff_str],
        ).unwrap_or(0) as u32
    }

    /// Auto-archive: mark alerts older than N hours as acknowledged
    pub fn auto_archive_older_than(&self, hours: u32) -> u32 {
        let cutoff = chrono::Local::now() - chrono::Duration::hours(hours as i64);
        let cutoff_str = cutoff.format("%Y-%m-%d %H:%M:%S").to_string();
        self.conn.execute(
            "UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0 AND timestamp < ?1",
            params![cutoff_str],
        ).unwrap_or(0) as u32
    }


    pub fn save_setting(&self, key: &str, value_json: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO sensor_settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
                params![key, value_json, now_ts()],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn load_setting(&self, key: &str) -> Option<String> {
        self.conn
            .query_row("SELECT value_json FROM sensor_settings WHERE key = ?1", params![key], |r| r.get(0))
            .optional()
            .unwrap_or(None)
    }

    /// Counts stored rows across operational tables for Settings / diagnostics.
    pub fn data_summary(&self) -> serde_json::Value {
        let count = |table: &str, where_clause: &str| -> u32 {
            let sql = if where_clause.is_empty() {
                format!("SELECT COUNT(*) FROM {}", table)
            } else {
                format!("SELECT COUNT(*) FROM {} WHERE {}", table, where_clause)
            };
            self.conn.query_row(&sql, [], |r| r.get(0)).unwrap_or(0)
        };
        let now_epoch = chrono::Utc::now().timestamp();
        serde_json::json!({
            "active_alerts": count("alerts", "archived = 0"),
            "total_alerts": count("alerts", ""),
            "networks": count("networks", ""),
            "ml_predictions": count("ml_predictions", ""),
            "shap_explanations": count("shap_explanations", ""),
            "confirmed_samples": count("confirmed_samples", ""),
            "audit_log": count("audit_log", ""),
            "active_quarantines": self.active_quarantine_count(now_epoch),
        })
    }

    /// Wipes captured telemetry tables for a fresh capture session while preserving users, sessions, and audit chain.
    pub fn reset_capture_data(&self, actor: &str) -> Result<serde_json::Value, String> {
        self.immediate(|c| {
            let alerts = c.execute("DELETE FROM alerts", [])?;
            let networks = c.execute("DELETE FROM networks", [])?;
            let ml = c.execute("DELETE FROM ml_predictions", [])?;
            let shap = c.execute("DELETE FROM shap_explanations", [])?;
            let samples = c.execute("DELETE FROM confirmed_samples", [])?;
            let _ = c.execute("DELETE FROM chain_anchor WHERE chain = 'alerts'", []);
            let _ = c.execute(
                "DELETE FROM sqlite_sequence WHERE name IN ('alerts','ml_predictions','shap_explanations','confirmed_samples')",
                [],
            );
            append_audit(
                c,
                actor,
                "data_reset",
                "capture_tables",
                &format!("cleared alerts={}, networks={}, ml={}, shap={}, samples={}", alerts, networks, ml, shap, samples),
            )?;
            Ok(serde_json::json!({
                "alerts": alerts,
                "networks": networks,
                "ml_predictions": ml,
                "shap_explanations": shap,
                "confirmed_samples": samples,
            }))
        })
        .map_err(|e| e.to_string())
    }

    pub fn upsert_quarantine(
        &self,
        mac: &str,
        reason: &str,
        source: &str,
        score: u32,
        ttl_secs: u64,
        actor: &str,
        mode: &str,
        now_epoch: i64,
    ) -> Result<(), String> {
        let expires_at = if ttl_secs == 0 {
            0
        } else {
            now_epoch.saturating_add(ttl_secs as i64)
        };
        self.immediate(|c| {
            c.execute(
                "INSERT INTO quarantines (mac, reason, source, score, ttl_secs, created_at, expires_at, actor, mode, released, released_by, released_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, NULL, NULL)
                 ON CONFLICT(mac) DO UPDATE SET
                    reason = excluded.reason,
                    source = excluded.source,
                    score = excluded.score,
                    ttl_secs = excluded.ttl_secs,
                    created_at = excluded.created_at,
                    expires_at = excluded.expires_at,
                    actor = excluded.actor,
                    mode = excluded.mode,
                    released = 0,
                    released_by = NULL,
                    released_at = NULL",
                params![mac, reason, source, score as i64, ttl_secs as i64, now_epoch, expires_at, actor, mode],
            )?;
            append_audit(
                c,
                actor,
                "quarantine_block",
                mac,
                &format!("mode={}, source={}, score={}, ttl_secs={}, reason={}", mode, source, score, ttl_secs, reason),
            )?;
            Ok(())
        })
        .map_err(|e| e.to_string())
    }

    pub fn release_quarantine(&self, mac: &str, actor: &str, now_epoch: i64) -> Result<bool, String> {
        self.immediate(|c| {
            let changed = c.execute(
                "UPDATE quarantines SET released = 1, released_by = ?1, released_at = ?2 WHERE mac = ?3 AND released = 0",
                params![actor, now_epoch, mac],
            )?;
            if changed > 0 {
                append_audit(c, actor, "quarantine_release", mac, "quarantine lifted")?;
                Ok(true)
            } else {
                Ok(false)
            }
        })
        .map_err(|e| e.to_string())
    }

    pub fn expire_quarantines(&self, now_epoch: i64) -> u32 {
        self.conn
            .execute(
                "UPDATE quarantines SET released = 1, released_by = 'ttl_expired', released_at = ?1
                 WHERE released = 0 AND expires_at > 0 AND expires_at <= ?1",
                params![now_epoch],
            )
            .unwrap_or(0) as u32
    }

    pub fn list_quarantines(&self, now_epoch: i64) -> Vec<QuarantineRow> {
        let mut stmt = match self.conn.prepare(
            "SELECT mac, reason, source, score, ttl_secs, created_at, expires_at, actor, mode, released, released_by, released_at
             FROM quarantines
             ORDER BY released ASC, created_at DESC
             LIMIT 200",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = match stmt.query_map([], |r| {
            let released: i64 = r.get(9)?;
            let expires_at: i64 = r.get(6)?;
            let is_released = released != 0;
            let active = !is_released && (expires_at == 0 || expires_at > now_epoch);
            let remaining_secs = if !active {
                0
            } else if expires_at == 0 {
                -1
            } else {
                (expires_at - now_epoch).max(0)
            };
            Ok(QuarantineRow {
                mac: r.get(0)?,
                reason: r.get(1)?,
                source: r.get(2)?,
                score: r.get::<_, i64>(3)?.max(0) as u32,
                ttl_secs: r.get::<_, i64>(4)?.max(0) as u64,
                created_at: r.get(5)?,
                expires_at,
                remaining_secs,
                actor: r.get(7)?,
                mode: r.get(8)?,
                released: is_released,
                released_by: r.get(10)?,
                released_at: r.get(11)?,
                active,
            })
        }) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };
        rows.filter_map(|r| r.ok()).collect()
    }

    pub fn active_quarantine_count(&self, now_epoch: i64) -> u32 {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM quarantines WHERE released = 0 AND (expires_at = 0 OR expires_at > ?1)",
                params![now_epoch],
                |r| r.get(0),
            )
            .unwrap_or(0)
    }

    pub fn is_quarantined(&self, mac: &str, now_epoch: i64) -> bool {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM quarantines WHERE mac = ?1 AND released = 0 AND (expires_at = 0 OR expires_at > ?2)",
                params![mac, now_epoch],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            > 0
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct QuarantineRow {
    pub mac: String,
    pub reason: String,
    pub source: String,
    pub score: u32,
    pub ttl_secs: u64,
    pub created_at: i64,
    pub expires_at: i64,
    pub remaining_secs: i64,
    pub actor: String,
    pub mode: String,
    pub released: bool,
    pub released_by: Option<String>,
    pub released_at: Option<i64>,
    pub active: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AlertRow {
    pub id: i64,
    pub timestamp: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub acknowledged: bool,
    pub hmac_signature: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MlPredRow {
    pub timestamp: String,
    pub label: String,
    pub confidence: f64,
    pub threat_score: i32,
    pub frame_count: i32,
    pub id: i64,
    pub bssid: Option<String>,
    pub has_features: bool,
}

pub struct NewExplanation<'a> {
    pub prediction_id: i64,
    pub bssid: Option<&'a str>,
    pub label: &'a str,
    pub confidence: f64,
    pub top_features_json: &'a str,
    pub full_json: &'a str,
    pub base_value: Option<f64>,
    pub explain_ms: Option<f64>,
    pub model_dir: Option<&'a str>,
}

/// SHAP explanation as returned by /api/v1/ai/explanations.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ExplanationV1 {
    pub id: i64,
    pub time: String,
    pub label: String,
    pub confidence: f64,
    pub prediction_id: Option<i64>,
    pub bssid: Option<String>,
    pub base_value: Option<f64>,
    pub explain_ms: Option<f64>,
    pub model_dir: Option<String>,
    pub top_features: serde_json::Value,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ShapRow {
    pub timestamp: String,
    pub prediction_label: String,
    pub confidence: f64,
    pub top_features: String,
    pub shap_values: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone, serde::Serialize)]
pub struct ConfirmedSampleRow {
    pub id: i64,
    pub timestamp: String,
    pub label: String,
    pub features: String,
}

#[derive(Debug, PartialEq)]
pub enum AckResult {
    Done,
    AlreadyDone,
    NotFound,
}

#[derive(Debug, Clone)]
pub struct AlertQuery {
    pub before_id: Option<i64>,
    pub limit: u32,
    pub severity: Option<String>,
    pub detector: Option<String>,
    pub acknowledged: Option<bool>,
    pub include_archived: bool,
}

impl Default for AlertQuery {
    fn default() -> Self {
        Self { before_id: None, limit: 100, severity: None, detector: None, acknowledged: None, include_archived: false }
    }
}

/// Alert as returned by /api/v1; `ts` is RFC 3339 with the sensor's UTC offset.
#[derive(Debug, Clone, serde::Serialize, PartialEq)]
pub struct AlertV1 {
    pub id: i64,
    pub ts: String,
    pub time: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub detector: String,
    pub bssid: Option<String>,
    pub acknowledged: bool,
    pub ack_by: Option<String>,
    pub ack_at: Option<String>,
    pub verdict: Option<String>,
    pub verdict_label: Option<String>,
    pub verdict_by: Option<String>,
    pub verdict_at: Option<String>,
    pub archived: bool,
    pub record_hash: Option<String>,
}

const ALERT_V1_COLS: &str = "id, timestamp, severity, title, COALESCE(detail,''), COALESCE(source,'rule'), bssid, acknowledged, \
    ack_by, ack_at, verdict, verdict_label, verdict_by, verdict_at, archived, record_hash";

fn local_to_rfc3339(ts: &str) -> String {
    use chrono::TimeZone;
    chrono::NaiveDateTime::parse_from_str(ts, "%Y-%m-%d %H:%M:%S")
        .ok()
        .and_then(|n| chrono::Local.from_local_datetime(&n).earliest())
        .map(|d| d.to_rfc3339())
        .unwrap_or_else(|| ts.to_string())
}

fn alert_v1_from_row(r: &rusqlite::Row) -> rusqlite::Result<AlertV1> {
    let time: String = r.get(1)?;
    let empty_none = |v: Option<String>| v.filter(|s| !s.is_empty());
    Ok(AlertV1 {
        id: r.get(0)?,
        ts: local_to_rfc3339(&time),
        time,
        severity: r.get(2)?,
        title: r.get(3)?,
        detail: r.get(4)?,
        detector: r.get(5)?,
        bssid: empty_none(r.get(6)?),
        acknowledged: r.get::<_, i64>(7)? != 0,
        ack_by: r.get(8)?,
        ack_at: r.get(9)?,
        verdict: r.get(10)?,
        verdict_label: r.get(11)?,
        verdict_by: r.get(12)?,
        verdict_at: r.get(13)?,
        archived: r.get::<_, i64>(14)? != 0,
        record_hash: empty_none(r.get(15)?),
    })
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ChainedRecord {
    pub id: i64,
    pub record_hash: String,
}

#[derive(Debug, Clone, Default, serde::Serialize, PartialEq)]
pub struct ChainReport {
    pub chained: u32,
    pub valid: u32,
    pub broken: u32,
    pub first_broken_id: Option<i64>,
    pub legacy_unchained: u32,
    pub anchor: String,
    pub head_hash: Option<String>,
    pub error: Option<String>,
}

impl ChainReport {
    pub fn is_clean(&self) -> bool {
        self.broken == 0 && self.error.is_none()
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditRow {
    pub id: i64,
    pub timestamp: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
    pub record_hash: String,
}

struct ChainRow {
    id: i64,
    prev: String,
    stored: String,
    recomputed: String,
}

fn now_ts() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn anchor(c: &Connection, chain: &str) -> rusqlite::Result<Option<String>> {
    c.query_row("SELECT last_hash FROM chain_anchor WHERE chain = ?1", params![chain], |r| r.get(0)).optional()
}

fn set_anchor(c: &Connection, chain: &str, hash: &str, id: i64) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO chain_anchor (chain, last_hash, last_id, updated_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(chain) DO UPDATE SET last_hash = excluded.last_hash, last_id = excluded.last_id, updated_at = excluded.updated_at",
        params![chain, hash, id, now_ts()],
    )?;
    Ok(())
}

/// Hash of the newest chained record, else the anchor left by pruning, else genesis.
fn chain_tip(c: &Connection, table: &str) -> rusqlite::Result<String> {
    let sql = match table {
        "alerts" => "SELECT record_hash FROM alerts WHERE record_hash IS NOT NULL AND record_hash != '' ORDER BY id DESC LIMIT 1",
        "audit_log" => "SELECT record_hash FROM audit_log ORDER BY id DESC LIMIT 1",
        _ => unreachable!("unknown chain table"),
    };
    if let Some(h) = c.query_row(sql, [], |r| r.get::<_, String>(0)).optional()? {
        return Ok(h);
    }
    Ok(anchor(c, table)?.unwrap_or_else(|| audit::GENESIS.to_string()))
}

fn append_audit(c: &Connection, actor: &str, action: &str, target: &str, detail: &str) -> rusqlite::Result<i64> {
    let ts = now_ts();
    let prev = chain_tip(c, "audit_log")?;
    let hash = audit::audit_record_hash(&prev, &ts, actor, action, target, detail);
    c.execute(
        "INSERT INTO audit_log (timestamp, actor, action, target, detail, prev_hash, record_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![ts, actor, action, target, detail, prev, hash],
    )?;
    Ok(c.last_insert_rowid())
}

/// Each record must hash correctly and point at the previous record (or the anchor/genesis for the first).
fn walk_chain(rows: rusqlite::Result<Vec<ChainRow>>, anchor: rusqlite::Result<Option<String>>) -> ChainReport {
    let mut report = ChainReport::default();
    let (rows, anchor) = match (rows, anchor) {
        (Ok(r), Ok(a)) => (r, a),
        (Err(e), _) | (_, Err(e)) => {
            report.error = Some(e.to_string());
            return report;
        }
    };
    report.anchor = anchor.clone().unwrap_or_else(|| audit::GENESIS.to_string());
    let mut expected_prev = report.anchor.clone();
    for row in rows {
        report.chained += 1;
        let ok = audit::digest_eq(&row.stored, &row.recomputed) && audit::digest_eq(&row.prev, &expected_prev);
        if ok {
            report.valid += 1;
        } else {
            report.broken += 1;
            report.first_broken_id.get_or_insert(row.id);
        }
        expected_prev = row.stored.clone();
        report.head_hash = Some(row.stored);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    static N: AtomicUsize = AtomicUsize::new(0);

    fn temp_db_path() -> String {
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("widps-db-test-{}-{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("t.db").display().to_string()
    }

    fn db() -> Database {
        audit::init_for_tests();
        Database::open(&temp_db_path())
    }

    fn add(db: &Database, n: usize) -> Vec<ChainedRecord> {
        (0..n)
            .map(|i| db.insert_alert("2026-01-01 10:00:00", "High", &format!("t{}", i), "d", Some("AA:BB"), "rule").unwrap())
            .collect()
    }

    #[test]
    fn empty_chain_is_clean() {
        let d = db();
        let r = d.verify_alert_chain();
        assert!(r.is_clean());
        assert_eq!((r.chained, r.anchor.as_str()), (0, audit::GENESIS));
    }

    #[test]
    fn appended_records_link_and_verify() {
        let d = db();
        let recs = add(&d, 5);
        let r = d.verify_alert_chain();
        assert_eq!((r.chained, r.valid, r.broken), (5, 5, 0));
        assert_eq!(r.head_hash.as_deref(), Some(recs[4].record_hash.as_str()));
        let prev: String = d.conn.query_row("SELECT prev_hash FROM alerts WHERE id = ?1", params![recs[1].id], |r| r.get(0)).unwrap();
        assert_eq!(prev, recs[0].record_hash);
    }

    #[test]
    fn same_timestamp_is_stored_and_hashed() {
        let d = db();
        let rec = d.insert_alert("2026-05-05 05:05:05", "Critical", "x", "y", None, "rule").unwrap();
        let ts: String = d.conn.query_row("SELECT timestamp FROM alerts WHERE id = ?1", params![rec.id], |r| r.get(0)).unwrap();
        assert_eq!(ts, "2026-05-05 05:05:05");
        assert!(d.verify_alert_chain().is_clean());
    }

    #[test]
    fn edited_field_is_detected() {
        let d = db();
        let recs = add(&d, 4);
        d.conn.execute("UPDATE alerts SET severity = 'Medium' WHERE id = ?1", params![recs[2].id]).unwrap();
        let r = d.verify_alert_chain();
        assert_eq!((r.broken, r.first_broken_id), (1, Some(recs[2].id)));
    }

    #[test]
    fn deleted_middle_record_is_detected() {
        let d = db();
        let recs = add(&d, 4);
        d.conn.execute("DELETE FROM alerts WHERE id = ?1", params![recs[1].id]).unwrap();
        let r = d.verify_alert_chain();
        assert_eq!(r.first_broken_id, Some(recs[2].id));
        assert!(!r.is_clean());
    }

    #[test]
    fn swapped_records_are_detected() {
        let d = db();
        let recs = add(&d, 3);
        let (a, b) = (recs[0].id, recs[1].id);
        d.conn.execute_batch(&format!(
            "UPDATE alerts SET id = -1 WHERE id = {a}; UPDATE alerts SET id = {a} WHERE id = {b}; UPDATE alerts SET id = {b} WHERE id = -1;"
        )).unwrap();
        assert!(!d.verify_alert_chain().is_clean());
    }

    #[test]
    fn forged_hash_without_key_is_detected() {
        let d = db();
        let recs = add(&d, 2);
        d.conn.execute("UPDATE alerts SET title = 'fake', record_hash = ?1 WHERE id = ?2",
            params!["00".repeat(32), recs[1].id]).unwrap();
        assert_eq!(d.verify_alert_chain().first_broken_id, Some(recs[1].id));
    }

    #[test]
    fn acknowledging_does_not_break_the_chain() {
        let d = db();
        let recs = add(&d, 3);
        assert!(d.acknowledge_alert(recs[1].id));
        assert!(d.verify_alert_chain().is_clean());
    }

    #[test]
    fn legacy_rows_are_counted_not_verified() {
        let d = db();
        d.conn.execute("INSERT INTO alerts (timestamp, severity, title) VALUES ('2025-01-01 00:00:00','High','old')", []).unwrap();
        add(&d, 2);
        let r = d.verify_alert_chain();
        assert_eq!((r.legacy_unchained, r.chained, r.broken), (1, 2, 0));
    }

    #[test]
    fn prune_moves_anchor_and_chain_stays_valid() {
        let d = db();
        for i in 0..3 {
            d.insert_alert("2020-01-01 00:00:00", "High", &format!("old{}", i), "", None, "rule").unwrap();
        }
        let keep = add(&d, 2);
        assert_eq!(d.prune_alerts_before("2021-01-01 00:00:00"), 3);
        let r = d.verify_alert_chain();
        assert!(r.is_clean(), "{:?}", r);
        assert_eq!(r.chained, 2);
        assert_ne!(r.anchor, audit::GENESIS);
        let next = d.insert_alert("2026-01-02 00:00:00", "High", "new", "", None, "rule").unwrap();
        assert!(d.verify_alert_chain().is_clean());
        assert!(next.id > keep[1].id);
        assert!(d.recent_audit(10).iter().any(|a| a.action == "retention_prune"));
        assert!(d.verify_audit_chain().is_clean());
    }

    #[test]
    fn prune_of_everything_then_append_links_to_anchor() {
        let d = db();
        for _ in 0..2 {
            d.insert_alert("2020-01-01 00:00:00", "High", "old", "", None, "rule").unwrap();
        }
        assert_eq!(d.prune_alerts_before("2021-01-01 00:00:00"), 2);
        add(&d, 1);
        assert!(d.verify_alert_chain().is_clean());
    }

    #[test]
    fn tampered_anchor_is_detected() {
        let d = db();
        d.insert_alert("2020-01-01 00:00:00", "High", "old", "", None, "rule").unwrap();
        add(&d, 2);
        d.prune_alerts_before("2021-01-01 00:00:00");
        d.conn.execute("UPDATE chain_anchor SET last_hash = 'x' WHERE chain = 'alerts'", []).unwrap();
        assert!(!d.verify_alert_chain().is_clean());
    }

    #[test]
    fn archive_exports_hides_and_keeps_chain() {
        let d = db();
        add(&d, 3);
        let path = std::path::PathBuf::from(temp_db_path()).with_file_name("archive/a.jsonl");
        assert_eq!(d.archive_all_alerts(&path, "tester").unwrap(), 3);
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 3);
        assert!(d.get_recent_alerts(10).is_empty());
        assert_eq!(d.get_alert_count(), 3);
        assert!(d.verify_alert_chain().is_clean());
        let audit = d.recent_audit(5);
        assert_eq!((audit[0].action.as_str(), audit[0].actor.as_str()), ("alerts_archive", "tester"));
        assert!(d.archive_all_alerts(&path, "tester").is_err(), "existing archive file must not be overwritten");
    }

    #[test]
    fn v1_listing_paging_filters_and_analyst_state() {
        let d = db();
        let ids: Vec<i64> = (0..5)
            .map(|i| {
                let sev = if i % 2 == 0 { "High" } else { "Critical" };
                d.insert_alert("2026-03-01 10:00:00", sev, &format!("t{}", i), "d", Some("AA:BB:CC:DD:EE:FF"), "deauth_flood").unwrap().id
            })
            .collect();
        let page1 = d.list_alerts(&AlertQuery { limit: 2, ..Default::default() });
        assert_eq!(page1.iter().map(|a| a.id).collect::<Vec<_>>(), vec![ids[4], ids[3]]);
        let page2 = d.list_alerts(&AlertQuery { limit: 2, before_id: Some(page1[1].id), ..Default::default() });
        assert_eq!(page2.iter().map(|a| a.id).collect::<Vec<_>>(), vec![ids[2], ids[1]]);
        let crit = d.list_alerts(&AlertQuery { severity: Some("Critical".into()), ..Default::default() });
        assert_eq!(crit.len(), 2);
        let a = &page1[0];
        assert_eq!((a.detector.as_str(), a.bssid.as_deref()), ("deauth_flood", Some("AA:BB:CC:DD:EE:FF")));
        assert!(a.ts.starts_with("2026-03-01T10:00:00"), "{}", a.ts);
        assert_eq!(d.ack_alert(ids[1], "ops@1.2.3.4"), AckResult::Done);
        assert_eq!(d.ack_alert(ids[1], "other@1.2.3.4"), AckResult::AlreadyDone);
        assert_eq!(d.ack_alert(9999, "x"), AckResult::NotFound);
        let got = d.get_alert(ids[1]).unwrap();
        assert_eq!((got.acknowledged, got.ack_by.as_deref()), (true, Some("ops@1.2.3.4")));
        assert!(d.set_verdict(ids[1], "false_positive", None, "ops@1.2.3.4"));
        assert_eq!(d.get_alert(ids[1]).unwrap().verdict.as_deref(), Some("false_positive"));
        let unacked = d.list_alerts(&AlertQuery { acknowledged: Some(false), ..Default::default() });
        assert_eq!(unacked.len(), 4);
        assert!(d.verify_alert_chain().is_clean(), "ack and verdict do not touch hashed fields");
    }

    #[test]
    fn audit_chain_detects_edit() {
        let d = db();
        for i in 0..3 {
            assert!(d.record_audit("anon@127.0.0.1", "config_change", "cfg", &i.to_string()));
        }
        assert!(d.verify_audit_chain().is_clean());
        d.conn.execute("UPDATE audit_log SET actor = 'someone-else' WHERE id = 2", []).unwrap();
        assert_eq!(d.verify_audit_chain().first_broken_id, Some(2));
    }

    /// B8b: concurrent alert and audit writers on two separate connections to the same file.
    #[test]
    fn concurrent_writers_on_two_connections_keep_both_chains_valid() {
        audit::init_for_tests();
        let path = temp_db_path();
        let a = Arc::new(Mutex::new(Database::open(&path)));
        let b = Arc::new(Mutex::new(Database::open(&path)));
        let mut handles = Vec::new();
        for t in 0..8 {
            let (da, db_) = (Arc::clone(&a), Arc::clone(&b));
            handles.push(thread::spawn(move || {
                for i in 0..25 {
                    let target = if i % 2 == 0 { &da } else { &db_ };
                    assert!(target.lock().unwrap()
                        .insert_alert("2026-01-01 00:00:00", "High", &format!("w{}-{}", t, i), "", None, "rule").is_some());
                }
            }));
            let (da, db_) = (Arc::clone(&a), Arc::clone(&b));
            handles.push(thread::spawn(move || {
                for i in 0..25 {
                    let target = if i % 2 == 0 { &db_ } else { &da };
                    assert!(target.lock().unwrap().record_audit("api", "alert_ack", &format!("{}-{}", t, i), ""));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let d = a.lock().unwrap();
        let alerts = d.verify_alert_chain();
        let audit_log = d.verify_audit_chain();
        assert_eq!((alerts.chained, alerts.broken), (200, 0), "{:?}", alerts);
        assert_eq!((audit_log.chained, audit_log.broken), (200, 0), "{:?}", audit_log);
    }
}
