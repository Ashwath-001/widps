import { FileText, FileJson, FileSpreadsheet, Printer, ShieldCheck, Wifi, AlertTriangle } from 'lucide-react';
import Card from '../components/common/Card';
import { useLiveAlerts, useScannedNetworks, useSystemStatus } from '../hooks/useLiveData';
import { useToastContext } from '../hooks/useToastContext';
import { downloadCsv } from '../lib/csv';
import { useSession } from '../components/auth/SessionContext';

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

  const activeAlerts = alerts.filter((a) => !a.acknowledged && a.verdict !== 'false_positive' && a.verdict !== 'benign');
  const criticalCount = activeAlerts.filter((a) => a.severity === 'Critical').length;
  const suspiciousNets = networks.filter((n) => n.status !== 'Normal');
  const infraCount = networks.filter((n) => n.category === 'AuthorizedInfra').length;
  const hotspotCount = networks.filter((n) => n.category === 'PersonalHotspot').length;

  const exportJson = () => {
    const payload = {
      report_metadata: {
        title: 'WIDPS Incident Report',
        generated_at: new Date().toISOString(),
        report_id: `WIDPS-IR-${dateStr.replace(/-/g, '')}-${Date.now().toString(36).toUpperCase()}`,
        classification: 'INTERNAL USE ONLY',
      },
      executive_summary: {
        total_alerts: alerts.length,
        active_critical_alerts: criticalCount,
        networks_monitored: networks.length,
        authorized_infra: infraCount,
        personal_hotspots: hotspotCount,
        suspicious_networks: suspiciousNets.length,
        monitoring_interface: status.interfaceName,
      },
      system_status: status,
      detected_networks: networks,
      security_alerts: alerts,
    };
    download(`WIDPS_Incident_Report_${dateStr}.json`, JSON.stringify(payload, null, 2), 'application/json');
    toast.show('Incident report exported (JSON)', 'success');
  };

  const exportAlertsCsv = () => {
    downloadCsv(
      `WIDPS_Alerts_${dateStr}.csv`,
      ['Timestamp', 'Severity', 'Title', 'Detail'],
      alerts.map((a) => [a.time, a.severity, a.title, a.detail || ''])
    );
    toast.show(`Exported ${alerts.length} alerts`, 'success');
  };

  const exportNetworksCsv = () => {
    downloadCsv(
      `WIDPS_Networks_${dateStr}.csv`,
      ['SSID', 'BSSID', 'Category', 'Channel', 'RSSI', 'Vendor', 'Encryption', 'Status'],
      networks.map((n) => [n.ssid, n.bssid, n.category || 'ObservedAp', n.channel, n.rssi, n.vendor, n.encryption, n.status])
    );
    toast.show(`Exported ${networks.length} networks`, 'success');
  };

  const openReport = () => {
    if (!isAdmin) {
      toast.show('Administrator role required for backend incident reports', 'warning');
      return;
    }
    window.open('/api/report', '_blank', 'noopener,noreferrer');
  };

  return (
    <div className="space-y-6 w-full">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Reports &amp; Evidence Export</h1>
          <p className="text-sm text-[var(--color-text-secondary)] mt-1">
            Generate print-ready executive incident reports and export wireless inventory evidence.
          </p>
        </div>
        {isAdmin && (
          <button
            type="button"
            onClick={openReport}
            className="h-9 px-4 rounded-lg bg-[var(--color-accent-blue)] text-white text-xs font-medium flex items-center gap-2 hover:opacity-90 transition-opacity self-start sm:self-auto cursor-pointer"
          >
            <Printer size={14} /> Open Printable HTML Report
          </button>
        )}
      </div>

      {/* KPI Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <Card className="p-4 text-center" delay={0.02}>
          <p className="text-2xl font-bold data-mono">{alerts.length}</p>
          <p className="text-[10px] text-[var(--color-text-muted)] uppercase mt-1">Total Alerts</p>
        </Card>
        <Card className="p-4 text-center" delay={0.04}>
          <p className="text-2xl font-bold data-mono text-[var(--color-accent-danger)]">{criticalCount}</p>
          <p className="text-[10px] text-[var(--color-text-muted)] uppercase mt-1">Active Critical</p>
        </Card>
        <Card className="p-4 text-center" delay={0.06}>
          <p className="text-2xl font-bold data-mono text-sky-400">{networks.length}</p>
          <p className="text-[10px] text-[var(--color-text-muted)] uppercase mt-1">Scanned APs</p>
        </Card>
        <Card className="p-4 text-center" delay={0.08}>
          <p className="text-2xl font-bold data-mono text-[var(--color-accent-warning)]">{suspiciousNets.length}</p>
          <p className="text-[10px] text-[var(--color-text-muted)] uppercase mt-1">Flagged Threats</p>
        </Card>
      </div>

      {/* Export Action Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <ExportCard
          icon={Printer}
          label="Incident Report (HTML)"
          desc={isAdmin ? 'Modern printable server report' : 'Admin role required'}
          onClick={openReport}
          disabled={!isAdmin}
          delay={0.1}
        />
        <ExportCard icon={FileJson} label="Full Export (JSON)" desc="Telemetry, inventory & alerts" onClick={exportJson} delay={0.12} />
        <ExportCard icon={FileSpreadsheet} label="Alerts (CSV)" desc={`${alerts.length} formula-safe records`} onClick={exportAlertsCsv} delay={0.14} />
        <ExportCard icon={FileSpreadsheet} label="Networks (CSV)" desc={`${networks.length} APs with category`} onClick={exportNetworksCsv} delay={0.16} />
      </div>

      {/* Live Report Preview Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card className="p-5 space-y-3" delay={0.18}>
          <h3 className="text-sm font-semibold flex items-center gap-2">
            <Wifi size={15} className="text-sky-400" /> Wireless Inventory Summary
          </h3>
          <div className="space-y-2 text-xs">
            <div className="flex justify-between py-2 border-b border-[var(--color-border-soft)]">
              <span className="text-[var(--color-text-secondary)]">Authorized Campus Infrastructure</span>
              <span className="data-mono font-semibold text-emerald-400">{infraCount}</span>
            </div>
            <div className="flex justify-between py-2 border-b border-[var(--color-border-soft)]">
              <span className="text-[var(--color-text-secondary)]">Personal / Student Hotspots</span>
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
              No alerts present. Sensor posture is clean.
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
      <button onClick={onClick} disabled={disabled} className="w-full text-left disabled:cursor-not-allowed cursor-pointer">
        <div className="w-9 h-9 rounded-lg bg-[var(--color-accent-blue)]/10 flex items-center justify-center mb-3">
          <Icon size={17} className="text-[var(--color-accent-blue)]" />
        </div>
        <p className="text-sm font-semibold">{label}</p>
        <p className="text-xs text-[var(--color-text-muted)] mt-1">{desc}</p>
      </button>
    </Card>
  );
}
