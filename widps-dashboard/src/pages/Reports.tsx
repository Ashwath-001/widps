import { useEffect, useState } from 'react';
import {
  FileText,
  FileJson,
  FileSpreadsheet,
  Printer,
  ShieldCheck,
  Wifi,
  AlertTriangle,
  ExternalLink,
  Lock,
} from 'lucide-react';
import Card from '../components/common/Card';
import { useLiveAlerts, useScannedNetworks, useSystemStatus } from '../hooks/useLiveData';
import { useToastContext } from '../hooks/useToastContext';
import { downloadCsv } from '../lib/csv';
import { archiveAllAlerts } from '../lib/alertsApi';
import { useSession } from '../components/auth/SessionContext';

interface ContainmentSummary {
  active_count?: number;
  policy?: { mode?: string };
  quarantines?: { mac: string; reason: string; active: boolean; mode: string }[];
}

interface IntegritySummary {
  integrity_status?: string;
  valid?: number;
  total_signed_alerts?: number;
}

interface ThreatSummary {
  bssid: string;
  score: number;
  attack_tactic?: string;
}

function download(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export default function Reports() {
  const alerts = useLiveAlerts();
  const networks = useScannedNetworks();
  const status = useSystemStatus();
  const toast = useToastContext();
  const { session } = useSession() ?? {};
  const isAdmin = session?.role === 'admin';
  const dateStr = new Date().toISOString().slice(0, 10);

  const [containment, setContainment] = useState<ContainmentSummary | null>(null);
  const [integrity, setIntegrity] = useState<IntegritySummary | null>(null);
  const [threats, setThreats] = useState<ThreatSummary[]>([]);
  const [pdfBusy, setPdfBusy] = useState(false);
  const [archiveBusy, setArchiveBusy] = useState(false);

  useEffect(() => {
    let cancelled = false;
    const loadExtras = async () => {
      try {
        const [cRes, iRes, tRes] = await Promise.all([
          fetch('/api/containment'),
          fetch('/api/audit/integrity'),
          fetch('/api/threats'),
        ]);
        if (cancelled) return;
        if (cRes.ok) setContainment((await cRes.json()) as ContainmentSummary);
        if (iRes.ok) setIntegrity((await iRes.json()) as IntegritySummary);
        if (tRes.ok) {
          const tData = await tRes.json();
          if (Array.isArray(tData)) setThreats(tData as ThreatSummary[]);
        }
      } catch {
        /* Transient fetch error handled cleanly by UI defaults */
      }
    };
    loadExtras();
    return () => { cancelled = true; };
  }, []);

  const isSimulated = (a: { detector?: string; title: string }) =>
    a.detector === 'simulator' || a.title.includes('(Simulated)');
  const simulatedCount = alerts.filter(isSimulated).length;
  const activeAlerts = alerts.filter(
    (a) => !a.acknowledged && !isSimulated(a) && a.verdict !== 'false_positive' && a.verdict !== 'benign',
  );
  const criticalCount = activeAlerts.filter((a) => a.severity === 'Critical').length;
  const suspiciousNets = networks.filter((n) => n.status !== 'Normal' || n.category === 'RogueThreat');
  const infraCount = networks.filter((n) => n.category === 'AuthorizedInfra').length;
  const hotspotCount = networks.filter((n) => n.category === 'PersonalHotspot').length;
  const activeQuarantines = containment?.active_count ?? 0;

  const archiveStoredAlerts = async () => {
    if (!isAdmin) return;
    setArchiveBusy(true);
    try {
      const res = await archiveAllAlerts();
      if (res.ok) {
        toast.show('Archived stored alerts to history archive', 'success');
      } else {
        toast.show(`Archive failed: ${res.error}`, 'error');
      }
    } finally {
      setArchiveBusy(false);
    }
  };

  const exportJson = () => {
    const payload = {
      report_metadata: {
        title: 'WIDPS Executive Security Report',
        generated_at: new Date().toISOString(),
        report_id: `WIDPS-IR-${dateStr.replace(/-/g, '')}-${Date.now().toString(36).toUpperCase()}`,
        classification: 'INTERNAL SECURITY REPORT',
      },
      executive_summary: {
        total_alerts: alerts.length,
        active_critical_alerts: criticalCount,
        networks_monitored: networks.length,
        authorized_infra: infraCount,
        personal_hotspots: hotspotCount,
        suspicious_networks: suspiciousNets.length,
        active_quarantines: activeQuarantines,
        integrity_status: integrity?.integrity_status || 'UNKNOWN',
        monitoring_interface: status.interfaceName,
      },
      system_status: status,
      containment,
      integrity,
      threat_profiles: threats,
      detected_networks: networks,
      security_alerts: alerts,
    };
    download(`WIDPS_Incident_Report_${dateStr}.json`, JSON.stringify(payload, null, 2), 'application/json');
    toast.show('Full report exported as JSON', 'success');
  };

  const exportAlertsCsv = () => {
    downloadCsv(
      `WIDPS_Alerts_${dateStr}.csv`,
      ['Timestamp', 'Severity', 'BSSID', 'Verdict', 'Acknowledged', 'Title', 'Detail'],
      alerts.map((a) => [
        a.time,
        a.severity,
        a.bssid || '',
        a.verdict || 'pending',
        a.acknowledged ? 'yes' : 'no',
        a.title,
        a.detail || '',
      ]),
    );
    toast.show(`Exported ${alerts.length} alerts`, 'success');
  };

  const exportNetworksCsv = () => {
    downloadCsv(
      `WIDPS_Networks_${dateStr}.csv`,
      ['SSID', 'BSSID', 'Category', 'Channel', 'RSSI', 'Vendor', 'Encryption', 'Status', 'Quarantined'],
      networks.map((n) => [
        n.ssid,
        n.bssid,
        n.category || 'ObservedAp',
        n.channel,
        n.rssi,
        n.vendor,
        n.encryption,
        n.status,
        n.isQuarantined ? 'yes' : 'no',
      ]),
    );
    toast.show(`Exported ${networks.length} networks`, 'success');
  };

  const saveAsPdf = async () => {
    if (!isAdmin) {
      toast.show('Administrator role required for backend security reports', 'warning');
      return;
    }
    setPdfBusy(true);
    try {
      const res = await fetch('/api/report', { signal: AbortSignal.timeout(8000) });
      if (!res.ok) {
        toast.show(`Failed to generate report (HTTP ${res.status})`, 'error');
        return;
      }
      const html = await res.text();
      const iframe = document.createElement('iframe');
      iframe.style.position = 'fixed';
      iframe.style.right = '0';
      iframe.style.bottom = '0';
      iframe.style.width = '0';
      iframe.style.height = '0';
      iframe.style.border = '0';
      iframe.setAttribute('aria-hidden', 'true');
      document.body.appendChild(iframe);

      iframe.onload = () => {
        try {
          iframe.contentWindow?.focus();
          iframe.contentWindow?.print();
          toast.show('Choose "Save as PDF" in the print dialog', 'info');
        } catch {
          toast.show('Open the full report view and press Ctrl+P / Cmd+P to save as PDF', 'warning');
        } finally {
          window.setTimeout(() => iframe.remove(), 30_000);
        }
      };
      iframe.srcdoc = html;
    } catch {
      toast.show('Unable to fetch report from sensor', 'error');
    } finally {
      setPdfBusy(false);
    }
  };

  const openReportTab = () => {
    if (!isAdmin) {
      toast.show('Administrator role required for backend security reports', 'warning');
      return;
    }
    window.open('/api/report', '_blank', 'noopener,noreferrer');
  };

  return (
    <div className="space-y-6 w-full">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Reports &amp; Exports</h1>
          <p className="text-sm text-[var(--color-text-secondary)] mt-1">
            Download printable PDF security reports and structured network evidence snapshots.
          </p>
        </div>
        {isAdmin && (
          <div className="flex items-center gap-2 flex-wrap self-start sm:self-auto">
            <button
              type="button"
              disabled={pdfBusy}
              onClick={saveAsPdf}
              className="h-9 px-4 rounded-lg bg-[var(--color-accent-blue)] text-white text-xs font-medium flex items-center gap-2 hover:opacity-90 disabled:opacity-50 transition-opacity cursor-pointer"
            >
              <Printer size={14} /> {pdfBusy ? 'Preparing PDF...' : 'Save PDF Report'}
            </button>
            <button
              type="button"
              onClick={openReportTab}
              className="h-9 px-3.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] text-xs font-medium text-[var(--color-text-secondary)] hover:text-[var(--color-text)] flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <ExternalLink size={13} /> Preview HTML
            </button>
          </div>
        )}
      </div>

      {alerts.length > 0 && (activeAlerts.length === 0 || simulatedCount > 0) && (
        <Card className="p-4 border border-sky-500/30 bg-sky-500/8 flex flex-col sm:flex-row sm:items-center justify-between gap-3" delay={0.01}>
          <div className="text-xs text-[var(--color-text-secondary)]">
            <span className="font-semibold text-[var(--color-text)]">
              {status.captureMode !== 'live' ? 'Standby Mode — Historical Records Only: ' : 'Stored History: '}
            </span>
            {activeAlerts.length} live open threat(s); {alerts.length} stored record(s) in database
            {simulatedCount > 0 ? ` (${simulatedCount} from previous demo simulation, all acknowledged)` : ''}.
          </div>
          {isAdmin && (
            <button
              type="button"
              disabled={archiveBusy}
              onClick={archiveStoredAlerts}
              className="h-8 px-3 rounded-lg text-xs font-medium bg-[var(--color-card)] border border-[var(--color-border)] text-[var(--color-text)] hover:border-sky-400/50 shrink-0 disabled:opacity-50 cursor-pointer"
            >
              {archiveBusy ? 'Archiving...' : 'Archive Stored Alerts'}
            </button>
          )}
        </Card>
      )}

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <Card className="p-4 text-center" delay={0.02}>
          <p className="text-2xl font-bold data-mono">{alerts.length}</p>
          <p className="text-[10px] text-[var(--color-text-muted)] uppercase mt-1">Stored Alerts</p>
        </Card>
        <Card className="p-4 text-center" delay={0.04}>
          <p className="text-2xl font-bold data-mono text-[var(--color-accent-danger)]">{criticalCount}</p>
          <p className="text-[10px] text-[var(--color-text-muted)] uppercase mt-1">Open Critical</p>
        </Card>
        <Card className="p-4 text-center" delay={0.06}>
          <p className="text-2xl font-bold data-mono text-sky-400">{networks.length}</p>
          <p className="text-[10px] text-[var(--color-text-muted)] uppercase mt-1">Wi-Fi Networks</p>
        </Card>
        <Card className="p-4 text-center" delay={0.08}>
          <p className="text-2xl font-bold data-mono text-[var(--color-accent-warning)]">{activeQuarantines}</p>
          <p className="text-[10px] text-[var(--color-text-muted)] uppercase mt-1">Quarantined</p>
        </Card>
        <Card className="p-4 text-center col-span-2 lg:col-span-1" delay={0.1}>
          <p className={`text-lg font-bold data-mono flex items-center justify-center gap-1.5 ${integrity?.integrity_status === 'CLEAN' ? 'text-[var(--color-accent-green)]' : 'text-[var(--color-accent-warning)]'}`}>
            <Lock size={14} /> {integrity?.integrity_status || 'CHECK'}
          </p>
          <p className="text-[10px] text-[var(--color-text-muted)] uppercase mt-1">Audit Integrity</p>
        </Card>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <ExportCard
          icon={Printer}
          label="Executive Report (PDF)"
          desc={isAdmin ? 'Multi-section PDF summary with remediation & audit proof' : 'Admin sign-in required'}
          onClick={saveAsPdf}
          disabled={!isAdmin || pdfBusy}
          delay={0.1}
        />
        <ExportCard icon={FileJson} label="Full Snapshot (JSON)" desc="Alerts, inventory, containment, threats & integrity" onClick={exportJson} delay={0.12} />
        <ExportCard icon={FileSpreadsheet} label="Incident Log (CSV)" desc={`${alerts.length} alerts with BSSID & verdict`} onClick={exportAlertsCsv} delay={0.14} />
        <ExportCard icon={FileSpreadsheet} label="Network Inventory (CSV)" desc={`${networks.length} access points & status`} onClick={exportNetworksCsv} delay={0.16} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card className="p-5 space-y-3" delay={0.18}>
          <h3 className="text-sm font-semibold flex items-center gap-2">
            <Wifi size={15} className="text-sky-400" /> Wireless Inventory Summary
          </h3>
          <div className="space-y-2 text-xs">
            <div className="flex justify-between py-2 border-b border-[var(--color-border-soft)]">
              <span className="text-[var(--color-text-secondary)]">Authorized Infrastructure</span>
              <span className="data-mono font-semibold text-emerald-400">{infraCount}</span>
            </div>
            <div className="flex justify-between py-2 border-b border-[var(--color-border-soft)]">
              <span className="text-[var(--color-text-secondary)]">Personal Hotspots</span>
              <span className="data-mono font-semibold text-sky-400">{hotspotCount}</span>
            </div>
            <div className="flex justify-between py-2 border-b border-[var(--color-border-soft)]">
              <span className="text-[var(--color-text-secondary)]">Observed Neighbor APs</span>
              <span className="data-mono font-semibold">{Math.max(0, networks.length - infraCount - hotspotCount - suspiciousNets.length)}</span>
            </div>
            <div className="flex justify-between py-2">
              <span className="text-[var(--color-text-secondary)]">Flagged Rogue / Suspicious</span>
              <span className="data-mono font-semibold text-red-400">{suspiciousNets.length}</span>
            </div>
          </div>
        </Card>

        <Card className="p-5 space-y-3" delay={0.2}>
          <h3 className="text-sm font-semibold flex items-center gap-2">
            {criticalCount > 0 ? (
              <AlertTriangle size={15} className="text-red-400" />
            ) : (
              <ShieldCheck size={15} className="text-emerald-400" />
            )}
            Recent Alert Snapshot
          </h3>
          {alerts.length === 0 ? (
            <p className="text-xs text-[var(--color-text-muted)] py-6 text-center">
              No active incidents recorded. Network posture is healthy.
            </p>
          ) : (
            <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
              {alerts.slice(0, 6).map((a) => (
                <div
                  key={a.id}
                  className="flex items-center justify-between gap-3 py-1.5 border-b border-[var(--color-border-soft)] last:border-0 text-xs"
                >
                  <span className="truncate font-medium">{a.title}</span>
                  <span className="data-mono text-[10px] text-[var(--color-text-muted)] shrink-0">
                    {a.severity} • {a.time}
                  </span>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}

function ExportCard({
  icon: Icon,
  label,
  desc,
  onClick,
  delay,
  disabled = false,
}: {
  icon: typeof FileText;
  label: string;
  desc: string;
  onClick: () => void;
  delay: number;
  disabled?: boolean;
}) {
  return (
    <Card delay={delay} className={`p-5 ${disabled ? 'opacity-50' : ''}`}>
      <button type="button" onClick={onClick} disabled={disabled} className="w-full text-left disabled:cursor-not-allowed cursor-pointer">
        <div className="w-9 h-9 rounded-lg bg-[var(--color-accent-blue)]/10 flex items-center justify-center mb-3">
          <Icon size={17} className="text-[var(--color-accent-blue)]" />
        </div>
        <p className="text-sm font-semibold">{label}</p>
        <p className="text-xs text-[var(--color-text-muted)] mt-1">{desc}</p>
      </button>
    </Card>
  );
}
