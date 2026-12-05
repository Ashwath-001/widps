use crate::api::legacy::ScannedAp;
use crate::detect::threat_scorer::ThreatProfile;
use crate::store::db::{AlertQuery, Database, QuarantineRow};

pub struct SystemInfo {
    pub hostname: String,
    pub requested_by: String,
    pub interface_name: String,
    pub capture_mode: String,
    pub current_channel: u8,
    pub packets_per_second: u32,
    pub captured_frames: u64,
    pub processed_frames: u64,
    pub dropped_frames: u64,
    pub ml_running: bool,
    pub station_count: u32,
    pub containment_mode: String,
    pub auto_quarantine_score: u32,
    pub trusted_ap_count: usize,
    pub model_accuracy_pct: Option<f64>,
    pub networks: Vec<ScannedAp>,
    pub threats: Vec<ThreatProfile>,
    pub quarantines: Vec<QuarantineRow>,
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut iter = s.chars();
    let head: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{}...", head.trim_end())
    } else {
        head
    }
}

fn severity_colors(sev: &str) -> (&'static str, &'static str) {
    match sev {
        "Critical" | "CRITICAL" => ("#b91c1c", "#fee2e2"),
        "High" | "HIGH" => ("#c2410c", "#ffedd5"),
        "Medium" | "MEDIUM" => ("#a16207", "#fef9c3"),
        _ => ("#1d4ed8", "#dbeafe"),
    }
}

fn format_verdict(verdict: Option<&str>, label: Option<&str>) -> String {
    match verdict {
        Some("true_positive") => match label {
            Some(l) if !l.is_empty() => format!("Confirmed ({})", l),
            _ => "Confirmed Attack".to_string(),
        },
        Some("false_positive") => "False Positive".to_string(),
        Some("benign") => "Benign".to_string(),
        _ => "Pending Review".to_string(),
    }
}

fn is_simulated_alert(detector: &str, title: &str) -> bool {
    detector.eq_ignore_ascii_case("simulator") || title.contains("(Simulated)")
}

fn format_category(cat: &str) -> &'static str {
    match cat {
        "AuthorizedInfra" => "Authorized Infra",
        "PersonalHotspot" => "Personal Hotspot",
        "RogueThreat" => "Rogue Threat",
        _ => "Observed AP",
    }
}

fn format_readable_reasons(top_features: &serde_json::Value) -> String {
    let Some(arr) = top_features.as_array() else {
        return "—".to_string();
    };
    let items: Vec<String> = arr
        .iter()
        .take(3)
        .filter_map(|f| {
            let name = f["readable"].as_str().or_else(|| f["feature"].as_str())?;
            let dir = f["direction"].as_str().unwrap_or("");
            let pct = f["contribution_pct"].as_f64();
            match pct {
                Some(p) if !dir.is_empty() => Some(format!("{} ({:.0}%, {})", name, p, dir)),
                Some(p) => Some(format!("{} ({:.0}%)", name, p)),
                None => Some(name.to_string()),
            }
        })
        .collect();
    if items.is_empty() {
        "—".to_string()
    } else {
        items.join("; ")
    }
}

pub fn generate_incident_report(db: &Database, info: &SystemInfo) -> String {
    let alerts = db.list_alerts(&AlertQuery { limit: 200, ..Default::default() });
    let ml_preds = db.get_ml_predictions(20);
    let explanations = db.list_explanations(None, 12);
    let (confirmed_total, confirmed_pending) = db.get_confirmed_sample_count();
    let alert_chain = db.verify_alert_chain();
    let audit_chain = db.verify_audit_chain();
    let recent_audit = db.recent_audit(12);

    let now = chrono::Local::now();
    let date_str = now.format("%Y-%m-%d").to_string();
    let time_str = now.format("%H:%M:%S %Z").to_string();
    let report_id = format!("WIDPS-IR-{}-{:04X}", now.format("%Y%m%d"), now.timestamp() as u32 & 0xFFFF);

    let simulated_count = alerts.iter().filter(|a| is_simulated_alert(&a.detector, &a.title)).count();
    let acked_count = alerts.iter().filter(|a| a.acknowledged).count();
    let active_alerts: Vec<_> = alerts
        .iter()
        .filter(|a| {
            !a.acknowledged
                && !is_simulated_alert(&a.detector, &a.title)
                && !matches!(a.verdict.as_deref(), Some("false_positive") | Some("benign"))
        })
        .collect();
    let open_unack = active_alerts.len();
    let critical_count = active_alerts.iter().filter(|a| a.severity == "Critical").count();
    let high_count = active_alerts.iter().filter(|a| a.severity == "High").count();
    let medium_count = active_alerts.iter().filter(|a| a.severity == "Medium").count();
    let low_count = active_alerts.iter().filter(|a| a.severity == "Low").count();
    let total_alerts = alerts.len();

    let active_quarantines: Vec<_> = info.quarantines.iter().filter(|q| q.active).collect();
    let suspicious_aps = info.networks.iter().filter(|ap| ap.status != "Normal" || ap.category == "RogueThreat").count();
    let infra_aps = info.networks.iter().filter(|ap| ap.category == "AuthorizedInfra").count();
    let hotspot_aps = info.networks.iter().filter(|ap| ap.category == "PersonalHotspot").count();
    let attack_ml_count = ml_preds.iter().filter(|p| p.label != "Normal").count();
    let is_live_capture = info.capture_mode == "Live Monitoring";

    let risk_level = if !is_live_capture && open_unack == 0 && active_quarantines.is_empty() && suspicious_aps == 0 {
        "STANDBY"
    } else if critical_count > 0 {
        "CRITICAL"
    } else if high_count > 0 || !active_quarantines.is_empty() || suspicious_aps > 0 {
        "HIGH"
    } else if medium_count > 0 || attack_ml_count > 0 {
        "ELEVATED"
    } else {
        "LOW"
    };

    let (risk_color, risk_bg) = match risk_level {
        "CRITICAL" => ("#dc2626", "#fef2f2"),
        "HIGH" => ("#ea580c", "#fff7ed"),
        "ELEVATED" => ("#ca8a04", "#fefce8"),
        "STANDBY" => ("#475569", "#f8fafc"),
        _ => ("#16a34a", "#f0fdf4"),
    };

    let risk_summary = match risk_level {
        "CRITICAL" => format!(
            "{} open critical wireless alert(s) and {} unacknowledged incident(s) require immediate analyst containment.",
            critical_count, open_unack
        ),
        "HIGH" => format!(
            "{} open high-severity alert(s), {} suspicious access point(s), and {} active quarantine(s) observed.",
            high_count, suspicious_aps, active_quarantines.len()
        ),
        "ELEVATED" => format!(
            "Moderate unacknowledged wireless anomalies recorded ({} medium alert(s), {} non-normal AI window(s)); review recommended.",
            medium_count, attack_ml_count
        ),
        "STANDBY" => format!(
            "Sensor is on standby ({}). No active live threats; {} stored historical record(s) below ({} simulated/demo, {} acknowledged).",
            info.capture_mode, total_alerts, simulated_count, acked_count
        ),
        _ => format!(
            "No open unacknowledged wireless intrusions detected; perimeter posture is healthy ({} resolved/historical records retained).",
            total_alerts
        ),
    };

    let live_alerts_only: Vec<_> = alerts.iter().filter(|a| !is_simulated_alert(&a.detector, &a.title)).collect();
    let mut recommendations: Vec<(String, String)> = Vec::new();
    if open_unack > 0 {
        recommendations.push((
            "Triage Open Incidents".into(),
            format!("{} live alert(s) remain unacknowledged. Review Active Threats to confirm attacks, ignore false positives, or quarantine offenders.", open_unack),
        ));
    }
    if live_alerts_only.iter().any(|a| a.title.to_ascii_lowercase().contains("deauth")) {
        recommendations.push((
            "Enable Management Frame Protection (802.11w / PMF)".into(),
            "Deauthentication/disassociation flood activity was detected. Enforce PMF Required (WPA3-SAE or WPA2-PMF) on enterprise WLAN SSIDs to neutralize spoofed disconnects.".into(),
        ));
    }
    if suspicious_aps > 0 || live_alerts_only.iter().any(|a| a.title.to_ascii_lowercase().contains("evil twin") || a.title.to_ascii_lowercase().contains("rogue")) {
        recommendations.push((
            "Isolate Rogue / Evil Twin Access Points".into(),
            "Verify unauthorized BSSIDs advertising known SSIDs, cross-check against switch port/CDP tables, and quarantine confirmed spoofed transmitters.".into(),
        ));
    }
    if live_alerts_only.iter().any(|a| a.title.to_ascii_lowercase().contains("krack") || a.title.to_ascii_lowercase().contains("kr00k")) {
        recommendations.push((
            "Patch Key-Reinstallation / Encryption Flaws".into(),
            "EAPOL replay or Kr00k-style zero-key anomalies were flagged. Audit client Wi-Fi drivers and AP firmware for WPA2/WPA3 security updates.".into(),
        ));
    }
    if simulated_count > 0 && open_unack == 0 {
        recommendations.push((
            "Archive Simulated Demo History".into(),
            format!("{} historical simulated demo alert(s) remain in the database. Use Reports -> Archive History or Settings -> Reset Session Data for a clean baseline.", simulated_count),
        ));
    }
    if !is_live_capture {
        recommendations.push((
            "Attach Live Monitor Adapter".into(),
            format!("Sensor capture mode is '{}' on '{}'. Connect a monitor-mode Wi-Fi interface for continuous live wireless protection.", info.capture_mode, info.interface_name),
        ));
    }
    if info.containment_mode != "Auto-Block Active" && is_live_capture {
        recommendations.push((
            "Evaluate Automated Containment Policy".into(),
            "Response policy is currently in Alert-Only mode. Consider enabling Auto-Block for high-confidence scores (>= 90) once trusted BSSIDs are whitelisted.".into(),
        ));
    }
    if !alert_chain.is_clean() || !audit_chain.is_clean() {
        recommendations.push((
            "Investigate Audit Chain Integrity Mismatch".into(),
            "Cryptographic HMAC verification reported broken records. Preserve the SQLite database offline for forensic root-cause inspection.".into(),
        ));
    }
    if recommendations.is_empty() {
        recommendations.push((
            "Maintain Baseline Monitoring".into(),
            "Keep the trusted AP whitelist current as campus infrastructure changes, and periodically verify audit hash chains.".into(),
        ));
    }

    let rec_html: String = recommendations
        .iter()
        .enumerate()
        .map(|(idx, (title, body))| {
            format!(
                r#"<div class="rec-card"><div class="rec-title">{}. {}</div><p class="rec-body">{}</p></div>"#,
                idx + 1,
                html_escape(title),
                html_escape(body)
            )
        })
        .collect();

    let alert_rows: String = if alerts.is_empty() {
        r#"<tr><td colspan="6" class="empty-cell">No security alerts recorded in the current view.</td></tr>"#.to_string()
    } else {
        alerts
            .iter()
            .take(50)
            .enumerate()
            .map(|(i, a)| {
                let row_bg = if i % 2 == 0 { "#ffffff" } else { "#f8fafc" };
                let (sev_color, sev_bg) = severity_colors(&a.severity);
                let bssid_str = a.bssid.as_deref().filter(|s| !s.is_empty()).unwrap_or("—");
                let verdict_str = format_verdict(a.verdict.as_deref(), a.verdict_label.as_deref());
                let state_str = if a.acknowledged {
                    match a.ack_by.as_deref() {
                        Some(who) if !who.is_empty() => format!("Ack ({})", who),
                        _ => "Acknowledged".to_string(),
                    }
                } else {
                    "Open".to_string()
                };
                let detail_short = truncate_chars(&a.detail, 140);
                format!(
                    r#"<tr style="background:{row_bg}">
                        <td class="mono nowrap">{ts}</td>
                        <td><span class="pill" style="color:{sev_color};background:{sev_bg}">{sev}</span></td>
                        <td class="mono nowrap">{bssid}</td>
                        <td><div style="font-weight:600;color:#0f172a">{title}</div><div class="subcell">{detail}</div></td>
                        <td class="nowrap">{verdict}</td>
                        <td class="nowrap" style="color:#475569">{state}</td>
                    </tr>"#,
                    row_bg = row_bg,
                    ts = html_escape(&a.time),
                    sev_color = sev_color,
                    sev_bg = sev_bg,
                    sev = html_escape(&a.severity),
                    bssid = html_escape(bssid_str),
                    title = html_escape(&a.title),
                    detail = html_escape(&detail_short),
                    verdict = html_escape(&verdict_str),
                    state = html_escape(&state_str),
                )
            })
            .collect()
    };

    let threat_rows: String = if info.threats.is_empty() {
        r#"<tr><td colspan="5" class="empty-cell">No devices currently exceed the composite threat threshold.</td></tr>"#.to_string()
    } else {
        info.threats
            .iter()
            .take(20)
            .enumerate()
            .map(|(i, t)| {
                let row_bg = if i % 2 == 0 { "#ffffff" } else { "#f8fafc" };
                let ev_summary = t
                    .evidence
                    .iter()
                    .rev()
                    .take(2)
                    .map(|e| format!("[{}] {}", e.source, e.description))
                    .collect::<Vec<_>>()
                    .join(" | ");
                format!(
                    r#"<tr style="background:{row_bg}">
                        <td class="mono nowrap">{bssid}<div class="subcell">{ssid}</div></td>
                        <td class="mono nowrap" style="font-weight:700">{score:.0}/100 ({cvss})</td>
                        <td>{tactic}</td>
                        <td>{sources}</td>
                        <td class="subcell">{evidence}</td>
                    </tr>"#,
                    row_bg = row_bg,
                    bssid = html_escape(&t.bssid),
                    ssid = html_escape(t.ssid.as_deref().unwrap_or("Unknown SSID")),
                    score = t.score,
                    cvss = format!("{:?}", t.cvss_severity),
                    tactic = html_escape(&t.attack_tactic),
                    sources = html_escape(&t.distinct_sources.join(", ")),
                    evidence = html_escape(&truncate_chars(&ev_summary, 130)),
                )
            })
            .collect()
    };

    let quarantine_rows: String = if info.quarantines.is_empty() {
        r#"<tr><td colspan="5" class="empty-cell">No MAC quarantines recorded.</td></tr>"#.to_string()
    } else {
        info.quarantines
            .iter()
            .take(20)
            .enumerate()
            .map(|(i, q)| {
                let row_bg = if i % 2 == 0 { "#ffffff" } else { "#f8fafc" };
                let state = if q.active {
                    if q.ttl_secs == 0 { "Active (Permanent)".to_string() } else { format!("Active ({}s left)", q.remaining_secs.max(0)) }
                } else {
                    "Released / Expired".to_string()
                };
                format!(
                    r#"<tr style="background:{row_bg}">
                        <td class="mono nowrap">{mac}</td>
                        <td>{reason}</td>
                        <td class="mono nowrap">{score} ({mode})</td>
                        <td class="nowrap">{actor}</td>
                        <td class="nowrap">{state}</td>
                    </tr>"#,
                    row_bg = row_bg,
                    mac = html_escape(&q.mac),
                    reason = html_escape(&truncate_chars(&q.reason, 100)),
                    score = q.score,
                    mode = html_escape(&q.mode),
                    actor = html_escape(&q.actor),
                    state = html_escape(&state),
                )
            })
            .collect()
    };

    let mut explanation_by_pred: std::collections::HashMap<i64, String> = std::collections::HashMap::new();
    for ex in &explanations {
        if let Some(pid) = ex.prediction_id {
            explanation_by_pred.insert(pid, format_readable_reasons(&ex.top_features));
        }
    }

    let ml_rows: String = if ml_preds.is_empty() {
        r#"<tr><td colspan="5" class="empty-cell">No AI window predictions recorded yet.</td></tr>"#.to_string()
    } else {
        ml_preds
            .iter()
            .filter(|p| p.label != "Normal")
            .chain(ml_preds.iter().filter(|p| p.label == "Normal"))
            .take(15)
            .enumerate()
            .map(|(i, p)| {
                let row_bg = if i % 2 == 0 { "#ffffff" } else { "#f8fafc" };
                let reason = explanation_by_pred.get(&p.id).cloned().unwrap_or_else(|| "—".to_string());
                let badge_color = if p.label == "Normal" { "#15803d" } else { "#b91c1c" };
                format!(
                    r#"<tr style="background:{row_bg}">
                        <td class="mono nowrap">{ts}</td>
                        <td style="font-weight:700;color:{color}">{label}</td>
                        <td class="mono nowrap">{conf:.0}% (score {score})</td>
                        <td class="mono nowrap">{bssid}</td>
                        <td class="subcell">{reason}</td>
                    </tr>"#,
                    row_bg = row_bg,
                    ts = html_escape(&p.timestamp),
                    color = badge_color,
                    label = html_escape(&p.label),
                    conf = p.confidence * 100.0,
                    score = p.threat_score,
                    bssid = html_escape(p.bssid.as_deref().unwrap_or("—")),
                    reason = html_escape(&truncate_chars(&reason, 130)),
                )
            })
            .collect()
    };

    let mut sorted_aps = info.networks.clone();
    sorted_aps.sort_by(|a, b| {
        let a_flagged = a.status != "Normal" || a.category == "RogueThreat";
        let b_flagged = b.status != "Normal" || b.category == "RogueThreat";
        b_flagged.cmp(&a_flagged).then_with(|| b.rssi.cmp(&a.rssi))
    });

    let network_rows: String = if sorted_aps.is_empty() {
        r#"<tr><td colspan="7" class="empty-cell">No wireless access points discovered yet.</td></tr>"#.to_string()
    } else {
        sorted_aps
            .iter()
            .take(35)
            .enumerate()
            .map(|(i, ap)| {
                let row_bg = if i % 2 == 0 { "#ffffff" } else { "#f8fafc" };
                let status_label = if ap.is_quarantined {
                    format!("{} [QUARANTINED]", ap.status)
                } else {
                    ap.status.clone()
                };
                let status_color = if ap.status == "Normal" && !ap.is_quarantined { "#15803d" } else { "#b91c1c" };
                format!(
                    r#"<tr style="background:{row_bg}">
                        <td style="font-weight:600">{ssid}</td>
                        <td class="mono nowrap">{bssid}</td>
                        <td class="mono nowrap">Ch {ch}</td>
                        <td class="mono nowrap">{rssi} dBm</td>
                        <td>{enc}</td>
                        <td>{cat}</td>
                        <td style="font-weight:600;color:{scolor}">{status}</td>
                    </tr>"#,
                    row_bg = row_bg,
                    ssid = html_escape(if ap.ssid.is_empty() { "<Hidden SSID>" } else { &ap.ssid }),
                    bssid = html_escape(&ap.bssid),
                    ch = ap.channel,
                    rssi = ap.rssi,
                    enc = html_escape(&ap.encryption),
                    cat = format_category(&ap.category),
                    scolor = status_color,
                    status = html_escape(&status_label),
                )
            })
            .collect()
    };

    let audit_rows: String = if recent_audit.is_empty() {
        r#"<tr><td colspan="4" class="empty-cell">No administrative audit entries recorded yet.</td></tr>"#.to_string()
    } else {
        recent_audit
            .iter()
            .take(12)
            .enumerate()
            .map(|(i, r)| {
                let row_bg = if i % 2 == 0 { "#ffffff" } else { "#f8fafc" };
                format!(
                    r#"<tr style="background:{row_bg}">
                        <td class="mono nowrap">{ts}</td>
                        <td class="nowrap">{actor}</td>
                        <td class="mono nowrap">{action}</td>
                        <td class="subcell">{target} — {detail}</td>
                    </tr>"#,
                    row_bg = row_bg,
                    ts = html_escape(&r.timestamp),
                    actor = html_escape(&r.actor),
                    action = html_escape(&r.action),
                    target = html_escape(&r.target),
                    detail = html_escape(&truncate_chars(&r.detail, 90)),
                )
            })
            .collect()
    };

    let alert_integrity_label = if alert_chain.is_clean() {
        format!("CLEAN ({}/{} verified)", alert_chain.valid, alert_chain.chained)
    } else {
        format!("TAMPERED ({} broken of {})", alert_chain.broken, alert_chain.chained)
    };
    let audit_integrity_label = if audit_chain.is_clean() {
        format!("CLEAN ({}/{} verified)", audit_chain.valid, audit_chain.chained)
    } else {
        format!("TAMPERED ({} broken of {})", audit_chain.broken, audit_chain.chained)
    };
    let alert_integrity_color = if alert_chain.is_clean() { "#16a34a" } else { "#dc2626" };
    let audit_integrity_color = if audit_chain.is_clean() { "#16a34a" } else { "#dc2626" };
    let accuracy_str = info
        .model_accuracy_pct
        .map(|a| format!("{:.2}% hold-out accuracy", a * 100.0))
        .unwrap_or_else(|| "Model loaded".to_string());

    let truncation_note = if total_alerts > 50 {
        format!(r#"<p class="note">Showing latest 50 of {} alerts. Export complete records as JSON or CSV from Reports.</p>"#, total_alerts)
    } else {
        String::new()
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>WIDPS Security Incident Report — {date_str}</title>
<style>
  @page {{ size: A4; margin: 14mm 12mm; }}
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 9.5pt; line-height: 1.5; color: #0f172a; background: #f1f5f9; }}
  .toolbar {{ max-width: 960px; margin: 16px auto 0; padding: 10px 16px; background: #e0f2fe; border: 1px solid #bae6fd; border-radius: 10px; color: #0369a1; font-size: 9pt; display: flex; justify-content: space-between; align-items: center; gap: 12px; }}
  .page {{ max-width: 960px; margin: 12px auto 32px; background: #fff; border-radius: 14px; overflow: hidden; box-shadow: 0 12px 34px rgba(15, 23, 42, 0.08); }}
  .hero {{ background: linear-gradient(135deg, #0b1120 0%, #0f172a 60%, #1e293b 100%); color: #f8fafc; padding: 26px 32px; display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; flex-wrap: wrap; }}
  .hero-badge {{ display: inline-block; padding: 3px 10px; border-radius: 999px; background: rgba(56,189,248,0.16); color: #38bdf8; border: 1px solid rgba(56,189,248,0.35); font-size: 7.5pt; font-weight: 700; letter-spacing: 0.07em; margin-bottom: 8px; }}
  .hero h1 {{ font-size: 18pt; font-weight: 700; letter-spacing: -0.02em; }}
  .hero-sub {{ color: #94a3b8; font-size: 9.5pt; margin-top: 4px; }}
  .hero-meta {{ text-align: right; font-size: 8.5pt; color: #cbd5e1; line-height: 1.6; }}
  .content {{ padding: 24px 32px 32px; }}
  .section {{ margin-top: 22px; }}
  h2 {{ font-size: 11pt; font-weight: 700; color: #0f172a; margin: 0 0 10px; padding-bottom: 5px; border-bottom: 1.5px solid #e2e8f0; break-after: avoid; }}
  .risk-banner {{ border: 1.5px solid {risk_color}; background: {risk_bg}; border-radius: 10px; padding: 13px 16px; margin-bottom: 14px; break-inside: avoid; }}
  .risk-title {{ font-size: 11pt; font-weight: 700; color: {risk_color}; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(6, 1fr); gap: 10px; margin: 12px 0 16px; break-inside: avoid; }}
  .kpi {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 10px; background: #f8fafc; text-align: center; }}
  .kpi-val {{ font-size: 15pt; font-weight: 700; line-height: 1.15; }}
  .kpi-lbl {{ font-size: 7pt; text-transform: uppercase; letter-spacing: 0.04em; color: #64748b; margin-top: 4px; }}
  .rec-grid {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }}
  .rec-card {{ border: 1px solid #e2e8f0; border-left: 3px solid #0284c7; border-radius: 8px; padding: 10px 12px; background: #f8fafc; break-inside: avoid; }}
  .rec-title {{ font-size: 9pt; font-weight: 700; color: #0f172a; margin-bottom: 3px; }}
  .rec-body {{ font-size: 8.5pt; color: #334155; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 8.5pt; border: 1px solid #e2e8f0; }}
  thead {{ display: table-header-group; }}
  tr {{ break-inside: avoid; }}
  th {{ background: #f8fafc; padding: 7px 9px; border-bottom: 1px solid #e2e8f0; text-align: left; font-size: 7.5pt; text-transform: uppercase; letter-spacing: 0.04em; color: #475569; }}
  td {{ padding: 7px 9px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }}
  .kv td:first-child {{ width: 205px; background: #f8fafc; font-weight: 600; color: #334155; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 8pt; }}
  .nowrap {{ white-space: nowrap; }}
  .subcell {{ font-size: 7.8pt; color: #64748b; margin-top: 2px; word-break: break-word; }}
  .empty-cell {{ padding: 14px; text-align: center; color: #64748b; font-style: italic; }}
  .pill {{ display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 7.5pt; font-weight: 700; }}
  .note {{ font-size: 8pt; color: #64748b; margin-top: 6px; font-style: italic; }}
  .two-col {{ display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-bottom: 12px; }}
  .signoff {{ margin-top: 22px; padding: 12px 14px; border: 1px dashed #cbd5e1; border-radius: 8px; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 12px; font-size: 8pt; color: #475569; break-inside: avoid; }}
  .footer {{ margin-top: 18px; padding-top: 12px; border-top: 1px solid #e2e8f0; display: flex; justify-content: space-between; font-size: 8pt; color: #64748b; }}
  @media print {{
    body {{ background: #fff; print-color-adjust: exact; -webkit-print-color-adjust: exact; }}
    .toolbar {{ display: none; }}
    .page {{ margin: 0; box-shadow: none; border-radius: 0; max-width: 100%; }}
  }}
  @media (max-width: 720px) {{
    .kpi-grid {{ grid-template-columns: repeat(3, 1fr); }}
    .rec-grid, .two-col {{ grid-template-columns: 1fr; }}
    .hero-meta {{ text-align: left; }}
  }}
</style>
</head>
<body>
<div class="toolbar">
  <span><strong>Print / PDF Tip:</strong> Press <strong>Ctrl+P</strong> (or <strong>Cmd+P</strong> on macOS) and select <strong>Save as PDF</strong>, or click <strong>Save PDF Report</strong> from the Reports page.</span>
  <span class="mono">{report_id}</span>
</div>
<div class="page">
  <div class="hero">
    <div>
      <span class="hero-badge">INTERNAL SECURITY REPORT · WIRELESS INTRUSION DEFENSE</span>
      <h1>WIDPS Executive Security Report</h1>
      <p class="hero-sub">Wireless Threat Posture, Incident Evidence, Containment &amp; Forensic Integrity</p>
    </div>
    <div class="hero-meta">
      <p><strong>Report ID:</strong> <span class="mono">{report_id}</span></p>
      <p><strong>Generated:</strong> {date_str} {time_str}</p>
      <p><strong>Sensor Host:</strong> <span class="mono">{hostname}</span></p>
      <p><strong>Generated By:</strong> <span class="mono">{requested_by}</span></p>
    </div>
  </div>

  <div class="content">
    <div class="section">
      <h2>1. Executive Summary &amp; Operational Posture</h2>
      <div class="risk-banner">
        <div class="risk-title">Overall Wireless Risk Level: {risk_level}</div>
        <p style="margin-top:4px;font-size:9pt;color:#334155">{risk_summary}</p>
      </div>

      <div class="kpi-grid">
        <div class="kpi"><div class="kpi-val" style="color:#0284c7">{total_alerts}</div><div class="kpi-lbl">Visible Alerts</div></div>
        <div class="kpi"><div class="kpi-val" style="color:#dc2626">{crit_high}</div><div class="kpi-lbl">Critical / High</div></div>
        <div class="kpi"><div class="kpi-val" style="color:#ea580c">{suspicious_aps}</div><div class="kpi-lbl">Flagged APs</div></div>
        <div class="kpi"><div class="kpi-val" style="color:#b91c1c">{active_q}</div><div class="kpi-lbl">Quarantined MACs</div></div>
        <div class="kpi"><div class="kpi-val" style="color:#0f172a">{network_count}</div><div class="kpi-lbl">Scanned APs</div></div>
        <div class="kpi"><div class="kpi-val" style="color:#7c3aed">{attack_ml_count}</div><div class="kpi-lbl">AI Attack Windows</div></div>
      </div>

      <div class="two-col">
        <table class="kv">
          <tr><td>Monitor Interface</td><td class="mono">{interface} ({capture_mode})</td></tr>
          <tr><td>Active Channel &amp; Rate</td><td>Channel {channel} · {pps} pkt/s</td></tr>
          <tr><td>Frame Pipeline</td><td class="mono">{captured} captured · {processed} processed · {dropped} dropped</td></tr>
          <tr><td>Tracked Stations</td><td>{stations} client devices · {trusted_count} trusted APs</td></tr>
        </table>
        <table class="kv">
          <tr><td>Containment Policy</td><td>{containment_mode} (Auto-threshold ≥ {auto_score})</td></tr>
          <tr><td>AI Detection Engine</td><td>{ml_status} · {accuracy_str}</td></tr>
          <tr><td>Online Learning Queue</td><td>{confirmed_pending} pending · {confirmed_total} total confirmed</td></tr>
          <tr><td>Severity Mix</td><td>{critical_count} Critical · {high_count} High · {medium_count} Medium · {low_count} Low</td></tr>
        </table>
      </div>
    </div>

    <div class="section">
      <h2>2. Priority Findings &amp; Recommended Actions</h2>
      <div class="rec-grid">{rec_html}</div>
    </div>

    <div class="section">
      <h2>3. Security Incident Register ({total_alerts} alerts)</h2>
      <table>
        <thead>
          <tr>
            <th style="width:135px">Timestamp</th>
            <th style="width:76px">Severity</th>
            <th style="width:118px">BSSID</th>
            <th>Incident &amp; Evidence</th>
            <th style="width:110px">Verdict</th>
            <th style="width:90px">Status</th>
          </tr>
        </thead>
        <tbody>{alert_rows}</tbody>
      </table>
      {truncation_note}
    </div>

    <div class="section">
      <h2>4. High-Risk Devices &amp; Active MAC Containment</h2>
      <div style="margin-bottom:12px">
        <table>
          <thead>
            <tr>
              <th style="width:140px">Device / SSID</th>
              <th style="width:105px">Risk Score</th>
              <th style="width:170px">MITRE / 802.11 Tactic</th>
              <th style="width:115px">Sources</th>
              <th>Latest Evidence</th>
            </tr>
          </thead>
          <tbody>{threat_rows}</tbody>
        </table>
      </div>
      <table>
        <thead>
          <tr>
            <th style="width:125px">Quarantined MAC</th>
            <th>Reason</th>
            <th style="width:110px">Score / Mode</th>
            <th style="width:110px">Issued By</th>
            <th style="width:120px">State</th>
          </tr>
        </thead>
        <tbody>{quarantine_rows}</tbody>
      </table>
    </div>

    <div class="section">
      <h2>5. AI Detections &amp; Plain-English Explanations</h2>
      <table>
        <thead>
          <tr>
            <th style="width:135px">Timestamp</th>
            <th style="width:110px">Prediction</th>
            <th style="width:115px">Confidence</th>
            <th style="width:120px">BSSID</th>
            <th>Top Contributing Signals</th>
          </tr>
        </thead>
        <tbody>{ml_rows}</tbody>
      </table>
    </div>

    <div class="section">
      <h2>6. Scanned Wireless Network Inventory ({network_count} total: {infra_aps} Authorized, {hotspot_aps} Hotspots, {suspicious_aps} Flagged)</h2>
      <table>
        <thead>
          <tr>
            <th>Network Name (SSID)</th>
            <th style="width:125px">BSSID</th>
            <th style="width:55px">Ch</th>
            <th style="width:65px">RSSI</th>
            <th style="width:90px">Encryption</th>
            <th style="width:110px">Category</th>
            <th style="width:115px">Status</th>
          </tr>
        </thead>
        <tbody>{network_rows}</tbody>
      </table>
    </div>

    <div class="section">
      <h2>7. Cryptographic Audit Integrity &amp; Recent Admin Actions</h2>
      <div style="margin-bottom:10px">
        <table class="kv">
          <tr><td>Alert Hash Chain (HMAC-SHA256)</td><td style="color:{alert_integrity_color};font-weight:700">{alert_integrity_label}</td></tr>
          <tr><td>Admin Audit Log Hash Chain</td><td style="color:{audit_integrity_color};font-weight:700">{audit_integrity_label}</td></tr>
        </table>
      </div>
      <table>
        <thead>
          <tr>
            <th style="width:135px">Timestamp</th>
            <th style="width:120px">Actor</th>
            <th style="width:130px">Action</th>
            <th>Target &amp; Details</th>
          </tr>
        </thead>
        <tbody>{audit_rows}</tbody>
      </table>
    </div>

    <div class="signoff">
      <span><strong>Reviewer Name / Role:</strong> ____________________________________</span>
      <span><strong>Disposition / Ticket Ref:</strong> ____________________________</span>
      <span><strong>Sign-Off Date:</strong> _______________</span>
    </div>

    <div class="footer">
      <span>WIDPS — Wireless Intrusion Detection &amp; Prevention System</span>
      <span>{report_id} · {date_str}</span>
    </div>
  </div>
</div>
</body>
</html>"#,
        date_str = date_str,
        time_str = time_str,
        report_id = report_id,
        hostname = html_escape(&info.hostname),
        requested_by = html_escape(&info.requested_by),
        risk_level = risk_level,
        risk_color = risk_color,
        risk_bg = risk_bg,
        risk_summary = html_escape(&risk_summary),
        total_alerts = total_alerts,
        crit_high = critical_count + high_count,
        suspicious_aps = suspicious_aps,
        active_q = active_quarantines.len(),
        network_count = info.networks.len(),
        attack_ml_count = attack_ml_count,
        interface = html_escape(&info.interface_name),
        capture_mode = html_escape(&info.capture_mode),
        channel = info.current_channel,
        pps = info.packets_per_second,
        captured = info.captured_frames,
        processed = info.processed_frames,
        dropped = info.dropped_frames,
        stations = info.station_count,
        trusted_count = info.trusted_ap_count,
        containment_mode = html_escape(&info.containment_mode),
        auto_score = info.auto_quarantine_score,
        ml_status = if info.ml_running { "Active" } else { "Standby" },
        accuracy_str = accuracy_str,
        confirmed_pending = confirmed_pending,
        confirmed_total = confirmed_total,
        critical_count = critical_count,
        high_count = high_count,
        medium_count = medium_count,
        low_count = low_count,
        rec_html = rec_html,
        alert_rows = alert_rows,
        truncation_note = truncation_note,
        threat_rows = threat_rows,
        quarantine_rows = quarantine_rows,
        ml_rows = ml_rows,
        infra_aps = infra_aps,
        hotspot_aps = hotspot_aps,
        network_rows = network_rows,
        alert_integrity_label = html_escape(&alert_integrity_label),
        audit_integrity_label = html_escape(&audit_integrity_label),
        alert_integrity_color = alert_integrity_color,
        audit_integrity_color = audit_integrity_color,
        audit_rows = audit_rows,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::audit;

    #[test]
    fn report_contains_all_sections_and_escapes_html() {
        audit::init_for_tests();
        let dir = std::env::temp_dir().join(format!("widps-rep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("r.db").display().to_string());
        db.insert_alert(
            "2026-12-05 18:30:00",
            "Critical",
            "Deauth Flood <script>alert(1)</script>",
            "40 frames observed",
            Some("66:66:66:66:66:66"),
            "deauth_flood",
        );
        let pid = db.insert_ml_prediction("Deauth_Flood", 0.96, 88, 50, Some("66:66:66:66:66:66")).unwrap();
        db.insert_shap_explanation(&crate::store::db::NewExplanation {
            prediction_id: pid,
            bssid: Some("66:66:66:66:66:66"),
            label: "Deauth_Flood",
            confidence: 0.96,
            top_features_json: r#"[{"feature":"deauth_disassoc_ratio","readable":"deauth frame ratio","contribution_pct":42.5,"direction":"supports"}]"#,
            full_json: "{}",
            base_value: Some(0.15),
            explain_ms: Some(12.0),
            model_dir: Some("ml/output_mgmt"),
        });

        let info = SystemInfo {
            hostname: "sensor-01".into(),
            requested_by: "admin@127.0.0.1".into(),
            interface_name: "wlan0mon".into(),
            capture_mode: "Live Monitoring".into(),
            current_channel: 6,
            packets_per_second: 42,
            captured_frames: 1000,
            processed_frames: 995,
            dropped_frames: 5,
            ml_running: true,
            station_count: 14,
            containment_mode: "Auto-Block Active".into(),
            auto_quarantine_score: 90,
            trusted_ap_count: 3,
            model_accuracy_pct: Some(0.952),
            networks: vec![ScannedAp {
                id: "ap-1".into(),
                ssid: "Evil<script>WiFi".into(),
                bssid: "66:66:66:66:66:66".into(),
                channel: 6,
                rssi: -42,
                vendor: "Unknown".into(),
                encryption: "OPEN".into(),
                beacon_interval_ms: 100,
                client_count: 2,
                status: "Rogue".into(),
                category: "RogueThreat".into(),
                randomized_mac: false,
                is_quarantined: true,
                first_seen: "12:00:00".into(),
                last_seen: "12:01:00".into(),
                rssi_history: vec![-45, -42],
            }],
            threats: vec![],
            quarantines: vec![],
        };

        let html = generate_incident_report(&db, &info);
        assert!(html.contains("WIDPS Executive Security Report"));
        assert!(html.contains("1. Executive Summary"));
        assert!(html.contains("2. Priority Findings"));
        assert!(html.contains("3. Security Incident Register"));
        assert!(html.contains("4. High-Risk Devices"));
        assert!(html.contains("5. AI Detections"));
        assert!(html.contains("6. Scanned Wireless Network Inventory"));
        assert!(html.contains("7. Cryptographic Audit Integrity"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("Evil&lt;script&gt;WiFi"));
        assert!(html.contains("95.20% hold-out accuracy"));
    }

    #[test]
    fn standby_with_acknowledged_simulator_alerts_is_not_critical() {
        audit::init_for_tests();
        let dir = std::env::temp_dir().join(format!("widps-standby-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("s.db").display().to_string());
        let aid = db.insert_alert(
            "2026-12-04 20:37:23",
            "Critical",
            "Deauthentication Flood Detected (Simulated)",
            "Simulated demo alert",
            None,
            "simulator",
        ).unwrap();
        assert!(matches!(db.ack_alert(aid.id, "admin"), crate::store::db::AckResult::Done));

        let info = SystemInfo {
            hostname: "sensor-01".into(),
            requested_by: "admin@127.0.0.1".into(),
            interface_name: "wlan1mon".into(),
            capture_mode: "Standby (Monitor Adapter Detached)".into(),
            current_channel: 1,
            packets_per_second: 0,
            captured_frames: 0,
            processed_frames: 0,
            dropped_frames: 0,
            ml_running: true,
            station_count: 0,
            containment_mode: "Alert-Only Mode".into(),
            auto_quarantine_score: 90,
            trusted_ap_count: 2,
            model_accuracy_pct: Some(0.95),
            networks: vec![],
            threats: vec![],
            quarantines: vec![],
        };
        let html = generate_incident_report(&db, &info);
        assert!(html.contains("Overall Wireless Risk Level: STANDBY"), "standby must not falsely claim CRITICAL: {}", html);
        assert!(!html.contains("Overall Wireless Risk Level: CRITICAL"));
    }
}
