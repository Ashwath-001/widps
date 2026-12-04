use crate::store::db::Database;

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

pub fn generate_incident_report(db: &Database, system_info: &SystemInfo) -> String {
    let alerts = db.get_recent_alerts(500);
    let now = chrono::Local::now();
    let date_str = now.format("%Y-%m-%d").to_string();
    let time_str = now.format("%H:%M:%S").to_string();
    let report_id = format!("WIDPS-IR-{}-{:04X}", now.format("%Y%m%d"), now.timestamp() as u32 & 0xFFFF);

    let critical_count = alerts.iter().filter(|a| a.severity == "Critical").count();
    let high_count = alerts.iter().filter(|a| a.severity == "High").count();
    let medium_count = alerts.iter().filter(|a| a.severity == "Medium").count();
    let low_count = alerts.iter().filter(|a| a.severity == "Low").count();
    let total_alerts = alerts.len();

    let risk_level = if critical_count > 0 {
        "CRITICAL"
    } else if high_count > 0 {
        "HIGH"
    } else if medium_count > 0 {
        "MEDIUM"
    } else {
        "LOW"
    };

    let (risk_color, risk_bg) = match risk_level {
        "CRITICAL" => ("#dc2626", "#fef2f2"),
        "HIGH" => ("#ea580c", "#fff7ed"),
        "MEDIUM" => ("#ca8a04", "#fefce8"),
        _ => ("#16a34a", "#f0fdf4"),
    };

    let alert_rows: String = if alerts.is_empty() {
        r#"<tr><td colspan="4" style="padding:18px;text-align:center;color:#64748b">No active alerts recorded in the current view.</td></tr>"#.to_string()
    } else {
        alerts
            .iter()
            .take(60)
            .enumerate()
            .map(|(i, a)| {
                let row_bg = if i % 2 == 0 { "#ffffff" } else { "#f8fafc" };
                let (sev_color, sev_bg) = match a.severity.as_str() {
                    "Critical" => ("#b91c1c", "#fee2e2"),
                    "High" => ("#c2410c", "#ffedd5"),
                    "Medium" => ("#a16207", "#fef9c3"),
                    _ => ("#1d4ed8", "#dbeafe"),
                };
                let ack_label = if a.acknowledged { "Acknowledged" } else { "Active" };
                format!(
                    r#"<tr style="background:{row_bg}">
                        <td class="mono">{ts}</td>
                        <td><span class="pill" style="color:{sev_color};background:{sev_bg}">{sev}</span></td>
                        <td style="font-weight:500">{title}</td>
                        <td style="color:#475569">{ack}</td>
                    </tr>"#,
                    row_bg = row_bg,
                    ts = html_escape(&a.timestamp),
                    sev_color = sev_color,
                    sev_bg = sev_bg,
                    sev = html_escape(&a.severity),
                    title = html_escape(&a.title),
                    ack = ack_label,
                )
            })
            .collect()
    };

    let truncation_note = if total_alerts > 60 {
        format!(
            r#"<p class="note">Showing latest 60 of {} visible alerts. Export full history via /api/v1/alerts.</p>"#,
            total_alerts
        )
    } else {
        String::new()
    };

    let (signed_total, valid, tampered) = db.audit_alert_integrity();
    let integrity_status = if tampered == 0 {
        "CLEAN — All HMAC-SHA256 Signatures Verified"
    } else {
        "TAMPERED — Hash Chain Mismatch Detected"
    };
    let integrity_color = if tampered == 0 { "#16a34a" } else { "#dc2626" };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>WIDPS Incident Report — {date_str}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 10pt; line-height: 1.55; color: #0f172a; background: #f1f5f9; }}
  .toolbar {{ max-width: 920px; margin: 18px auto 0; padding: 0 16px; display: flex; justify-content: flex-end; }}
  .print-btn {{ background: #0284c7; color: #fff; border: none; padding: 8px 16px; border-radius: 8px; font-size: 9.5pt; font-weight: 600; cursor: pointer; }}
  .page {{ max-width: 920px; margin: 14px auto 32px; background: #fff; border-radius: 14px; overflow: hidden; box-shadow: 0 12px 34px rgba(15, 23, 42, 0.08); }}
  .hero {{ background: linear-gradient(135deg, #0b1120 0%, #0f172a 60%, #1e293b 100%); color: #f8fafc; padding: 28px 34px; display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; flex-wrap: wrap; }}
  .hero-badge {{ display: inline-block; padding: 3px 10px; border-radius: 999px; background: rgba(56,189,248,0.16); color: #38bdf8; border: 1px solid rgba(56,189,248,0.35); font-size: 8pt; font-weight: 700; letter-spacing: 0.06em; margin-bottom: 10px; }}
  .hero h1 {{ font-size: 18pt; font-weight: 700; letter-spacing: -0.02em; }}
  .hero-sub {{ color: #94a3b8; font-size: 9.5pt; margin-top: 4px; }}
  .hero-meta {{ text-align: right; font-size: 8.5pt; color: #cbd5e1; }}
  .content {{ padding: 28px 34px 34px; }}
  h2 {{ font-size: 11.5pt; font-weight: 700; color: #0f172a; margin: 24px 0 12px; padding-bottom: 6px; border-bottom: 1.5px solid #e2e8f0; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 14px 0; }}
  .kpi {{ border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px 14px; background: #f8fafc; }}
  .kpi-val {{ font-size: 18pt; font-weight: 700; line-height: 1.1; }}
  .kpi-lbl {{ font-size: 8pt; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; margin-top: 4px; }}
  .risk-banner {{ border: 1.5px solid {risk_color}; background: {risk_bg}; border-radius: 10px; padding: 14px 16px; margin-bottom: 16px; }}
  .risk-title {{ font-size: 11.5pt; font-weight: 700; color: {risk_color}; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 9pt; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden; }}
  th {{ background: #f8fafc; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; text-align: left; font-size: 8pt; text-transform: uppercase; letter-spacing: 0.04em; color: #475569; }}
  td {{ padding: 8px 10px; border-bottom: 1px solid #f1f5f9; }}
  .kv td:first-child {{ width: 210px; background: #f8fafc; font-weight: 600; color: #334155; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 8.5pt; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 8pt; font-weight: 700; }}
  .note {{ font-size: 8.5pt; color: #64748b; margin-top: 8px; font-style: italic; }}
  .footer {{ margin-top: 28px; padding-top: 14px; border-top: 1px solid #e2e8f0; display: flex; justify-content: space-between; font-size: 8pt; color: #64748b; }}
  @media print {{
    body {{ background: #fff; print-color-adjust: exact; -webkit-print-color-adjust: exact; }}
    .toolbar {{ display: none; }}
    .page {{ margin: 0; box-shadow: none; border-radius: 0; max-width: 100%; }}
  }}
  @media (max-width: 640px) {{
    .kpi-grid {{ grid-template-columns: repeat(2, 1fr); }}
    .hero-meta {{ text-align: left; }}
  }}
</style>
</head>
<body>
<div class="toolbar"><button class="print-btn" onclick="window.print()">Print / Save as PDF</button></div>
<div class="page">
  <div class="hero">
    <div>
      <span class="hero-badge">802.11 WIRELESS SECURITY REPORT</span>
      <h1>WIDPS Incident &amp; Sensor Report</h1>
      <p class="hero-sub">Passive Layer-1/2 Wireless Intrusion Detection &amp; Inventory Audit</p>
    </div>
    <div class="hero-meta">
      <p><strong>Report ID:</strong> <span class="mono">{report_id}</span></p>
      <p><strong>Generated:</strong> {date_str} {time_str}</p>
      <p><strong>Sensor Host:</strong> <span class="mono">{hostname}</span></p>
    </div>
  </div>

  <div class="content">
    <h2>1. Executive Summary &amp; Risk Posture</h2>
    <div class="risk-banner">
      <div class="risk-title">Overall Risk Level: {risk_level}</div>
      <p style="margin-top:4px;font-size:9pt;color:#334155">{risk_description}</p>
    </div>

    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-val" style="color:#dc2626">{critical_count}</div><div class="kpi-lbl">Critical</div></div>
      <div class="kpi"><div class="kpi-val" style="color:#ea580c">{high_count}</div><div class="kpi-lbl">High</div></div>
      <div class="kpi"><div class="kpi-val" style="color:#ca8a04">{medium_count}</div><div class="kpi-lbl">Medium</div></div>
      <div class="kpi"><div class="kpi-val" style="color:#0284c7">{total_alerts}</div><div class="kpi-lbl">Total Visible Alerts ({low_count} Low)</div></div>
    </div>

    <table class="kv">
      <tr><td>Monitor Interface</td><td class="mono">{interface}</td></tr>
      <tr><td>Active Channel</td><td>Channel {channel}</td></tr>
      <tr><td>Capture Rate</td><td>{pps} packets/second</td></tr>
      <tr><td>Engine Status</td><td>{engine_status}</td></tr>
      <tr><td>Tracked Stations</td><td>{stations} client devices</td></tr>
    </table>

    <h2>2. Alert Log ({total_alerts} events)</h2>
    <table>
      <thead><tr><th style="width:155px">Timestamp</th><th style="width:95px">Severity</th><th>Description</th><th style="width:105px">State</th></tr></thead>
      <tbody>{alert_rows}</tbody>
    </table>
    {truncation_note}

    <h2>3. Cryptographic Audit &amp; Integrity</h2>
    <table class="kv">
      <tr><td>Signing Algorithm</td><td>HMAC-SHA256 (Length-Prefixed Hash Chain)</td></tr>
      <tr><td>Signed Records</td><td>{signed_total}</td></tr>
      <tr><td>Valid Signatures</td><td style="color:#16a34a;font-weight:700">{valid}</td></tr>
      <tr><td>Tampered Records</td><td style="color:{integrity_color};font-weight:700">{tampered}</td></tr>
      <tr><td>Chain Status</td><td style="color:{integrity_color};font-weight:700">{integrity_status}</td></tr>
    </table>

    <h2>4. Detection Architecture</h2>
    <table class="kv">
      <tr><td>Layer 1 — Rules</td><td>7 deterministic 802.11 detectors (Deauth Flood, Rogue AP/Evil Twin, Karma, Sequence Anomaly, Probe/Beacon/Auth Flood) with Personal Hotspot &amp; Campus Infrastructure classification</td></tr>
      <tr><td>Layer 2 — AI &amp; XAI</td><td>150-tree Random Forest on per-BSSID 1-second management windows (120 features: 20 timing/RSSI stats + 100 TF-IDF tokens) + SHAP TreeExplainer + Isolation Forest telemetry</td></tr>
      <tr><td>Layer 3 — Scoring</td><td>Composite per-BSSID threat scorer with source multipliers, 1.5x cross-engine correlation, and 0.5 pts/s decay</td></tr>
    </table>

    <div class="footer">
      <span>WIDPS — Wireless Intrusion Detection &amp; Prevention System</span>
      <span>{report_id} • {date_str}</span>
    </div>
  </div>
</div>
</body>
</html>"#,
        date_str = date_str,
        time_str = time_str,
        report_id = report_id,
        hostname = html_escape(&system_info.hostname),
        risk_level = risk_level,
        risk_color = risk_color,
        risk_bg = risk_bg,
        risk_description = match risk_level {
            "CRITICAL" => "Active critical wireless threats require investigation.",
            "HIGH" => "High-severity 802.11 anomalies detected; review recommended.",
            "MEDIUM" => "Moderate suspicious wireless activity recorded.",
            _ => "No active critical or high wireless threats recorded.",
        },
        critical_count = critical_count,
        high_count = high_count,
        medium_count = medium_count,
        low_count = low_count,
        total_alerts = total_alerts,
        interface = html_escape(&system_info.interface_name),
        channel = system_info.current_channel,
        pps = system_info.packets_per_second,
        engine_status = html_escape(&system_info.engine_status),
        stations = system_info.station_count,
        alert_rows = alert_rows,
        truncation_note = truncation_note,
        signed_total = signed_total,
        valid = valid,
        tampered = tampered,
        integrity_color = integrity_color,
        integrity_status = integrity_status,
    )
}

pub struct SystemInfo {
    pub hostname: String,
    pub interface_name: String,
    pub current_channel: u8,
    pub packets_per_second: u32,
    pub engine_status: String,
    pub station_count: u32,
}
