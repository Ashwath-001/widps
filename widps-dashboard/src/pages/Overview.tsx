import { useState, useEffect, lazy, Suspense } from 'react';
import {
  Wifi,
  Activity,
  Cpu,
  ShieldCheck,
  Radio,
  Search,
  Thermometer,
  AlertTriangle,
  Zap,
  BrainCircuit,
  SlidersHorizontal,
  ArrowUpRight,
  X,
  Shield,
  Lock,
  Crosshair,
} from 'lucide-react';
import StatCard from '../components/common/StatCard';
import Card from '../components/common/Card';
import StatusBadge from '../components/common/StatusBadge';
import { ActionDialog } from '../components/common/ActionDialog';
import { useSystemStatus, useScannedNetworks, useLiveAlerts } from '../hooks/useLiveData';
import { useToastContext } from '../hooks/useToastContext';
import { downloadCsv } from '../lib/csv';
import { useSession } from '../components/auth/SessionContext';
import type { AccessPoint } from '../types';
import type { GuardianThreatLevel } from '../components/three/CyberSentinel3D';

const CyberSentinel3D = lazy(() => import('../components/three/CyberSentinel3D'));

function navigateTo(path: string) {
  window.history.pushState(null, '', path);
  window.dispatchEvent(new PopStateEvent('popstate'));
}

export default function Overview() {
  const status = useSystemStatus();
  const networks = useScannedNetworks();
  const alerts = useLiveAlerts();
  const toast = useToastContext();
  const { session } = useSession() ?? {};
  const isAdmin = session?.role === 'admin';
  const [search, setSearch] = useState('');
  const [catFilter, setCatFilter] = useState<'all' | 'AuthorizedInfra' | 'PersonalHotspot' | 'RogueThreat'>('all');
  const [archiveConfirmOpen, setArchiveConfirmOpen] = useState(false);
  const [archiveBusy, setArchiveBusy] = useState(false);
  const [selectedAp, setSelectedAp] = useState<AccessPoint | null>(null);
  const [uptime, setUptime] = useState('0m');
  const [posture, setPosture] = useState<{
    containmentMode: string;
    activeQuarantines: number;
    autoScore: number;
    topTactic: string;
    topBssid: string | null;
    topScore: number;
  }>({
    containmentMode: 'dry_run',
    activeQuarantines: 0,
    autoScore: 90,
    topTactic: 'T1200 • Passive Spectrum Watch',
    topBssid: null,
    topScore: 0,
  });

  useEffect(() => {
    let cancelled = false;
    const pollPosture = async () => {
      try {
        const [cRes, tRes] = await Promise.all([fetch('/api/containment'), fetch('/api/threats')]);
        if (cancelled) return;
        const cJson = cRes.ok ? await cRes.json() : null;
        const tJson = tRes.ok ? await tRes.json() : null;
        const profiles = Array.isArray(tJson) ? tJson : [];
        const highest = profiles.reduce(
          (best: { score?: number; attack_tactic?: string; bssid?: string } | null, item) =>
            !best || (item?.score ?? 0) > (best?.score ?? 0) ? item : best,
          null
        );
        setPosture({
          containmentMode: cJson?.policy?.mode || 'dry_run',
          activeQuarantines: cJson?.active_count ?? 0,
          autoScore: cJson?.policy?.auto_quarantine_score ?? 90,
          topTactic: highest?.attack_tactic || 'T1200 • Passive Spectrum Watch',
          topBssid: highest?.bssid || null,
          topScore: Math.round(highest?.score ?? 0),
        });
      } catch {
        // Offline / initializing
      }
    };
    pollPosture();
    const timer = setInterval(pollPosture, 5000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    const updateUptime = () => {
      let startTime = sessionStorage.getItem('widps_start_time');
      if (!startTime) {
        startTime = String(Date.now());
        sessionStorage.setItem('widps_start_time', startTime);
      }
      const elapsed = Math.floor((Date.now() - Number(startTime)) / 1000);
      if (elapsed < 60) setUptime(`${elapsed}s`);
      else if (elapsed < 3600) setUptime(`${Math.floor(elapsed / 60)}m`);
      else setUptime(`${Math.floor(elapsed / 3600)}h ${Math.floor((elapsed % 3600) / 60)}m`);
    };
    updateUptime();
    const interval = setInterval(updateUptime, 5000);
    return () => clearInterval(interval);
  }, []);

  const activeAlerts = alerts.filter(
    (a) => !a.acknowledged && a.verdict !== 'false_positive' && a.verdict !== 'benign'
  );
  const criticalAlerts = activeAlerts.filter((a) => a.severity === 'Critical');
  const highAlerts = activeAlerts.filter((a) => a.severity === 'High');
  const mediumAlerts = activeAlerts.filter((a) => a.severity === 'Medium');
  const lowAlerts = activeAlerts.filter((a) => a.severity === 'Low');
  const suspiciousNets = networks.filter((n) => n.status !== 'Normal' || n.category === 'RogueThreat');
  const guardianLevel: GuardianThreatLevel =
    criticalAlerts.length > 0
      ? 'CRITICAL'
      : highAlerts.length > 0
      ? 'HIGH'
      : mediumAlerts.length > 0 || suspiciousNets.length > 0
      ? 'MEDIUM'
      : 'LOW';

  const filteredNetworks = networks.filter((ap) => {
    if (catFilter !== 'all' && ap.category !== catFilter) return false;
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      ap.ssid.toLowerCase().includes(q) ||
      ap.bssid.toLowerCase().includes(q) ||
      (ap.vendor || '').toLowerCase().includes(q)
    );
  });

  const whitelistAp = async (ap: AccessPoint) => {
    try {
      const r = await fetch('/api/whitelist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ssid: ap.ssid || '<hidden>', bssid: ap.bssid }),
      });
      const body = await r.json().catch(() => ({}));
      if (!r.ok) {
        toast.show(`Whitelist failed: ${body?.error?.message || body?.error || `HTTP ${r.status}`}`, 'error');
        return;
      }
      toast.show(body.status === 'already_trusted' ? 'Already trusted' : `Trusted ${ap.ssid || ap.bssid}`, 'success');
      setSelectedAp(null);
    } catch {
      toast.show('Sensor unreachable', 'error');
    }
  };

  const blacklistAp = async (ap: AccessPoint) => {
    try {
      const r = await fetch(`/api/intel/${ap.bssid.replace(/:/g, '-')}/blacklist`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: 'Blacklisted from Overview inspector' }),
      });
      const body = await r.json().catch(() => ({}));
      if (!r.ok) {
        toast.show(`Blacklist failed: ${body?.error?.message || body?.error || `HTTP ${r.status}`}`, 'error');
        return;
      }
      toast.show(`Blacklisted ${ap.bssid}`, 'warning');
      setSelectedAp(null);
    } catch {
      toast.show('Sensor unreachable', 'error');
    }
  };

  return (
    <div className="space-y-5 w-full">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Security Overview</h1>
          <p className="text-sm text-[var(--color-text-secondary)] mt-1">
            Live Wi-Fi activity, nearby networks, and active threats at a glance.
          </p>
        </div>
        <div className="grid grid-cols-2 sm:flex sm:items-center gap-2 w-full sm:w-auto">
          <button
            type="button"
            onClick={() => navigateTo('/settings')}
            className="h-9 px-3.5 rounded-lg text-xs font-medium border border-[var(--color-border)] bg-[var(--color-card)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)] hover:border-[var(--color-accent-cyan)]/40 inline-flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
          >
            <SlidersHorizontal size={13} />
            Settings
          </button>
          <button
            type="button"
            onClick={() => navigateTo('/network')}
            className="h-9 px-3.5 rounded-lg text-xs font-semibold bg-[var(--color-accent-blue)] text-white hover:opacity-90 inline-flex items-center justify-center gap-1.5 transition-opacity cursor-pointer"
          >
            Wi-Fi Networks
            <ArrowUpRight size={13} />
          </button>
        </div>
      </div>

      {/* Alert Summary Banner */}
      {(criticalAlerts.length > 0 || highAlerts.length > 0) && (
        <Card
          className={`p-4 border-l-4 ${
            criticalAlerts.length > 0 ? 'border-l-red-500 bg-red-500/8' : 'border-l-orange-500 bg-orange-500/8'
          }`}
          delay={0.01}
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-center gap-3">
              <AlertTriangle size={18} className={criticalAlerts.length > 0 ? 'text-red-400' : 'text-orange-400'} />
              <div>
                <p className="text-sm font-semibold text-[var(--color-text)]">
                  {criticalAlerts.length > 0
                    ? `${criticalAlerts.length} Critical alert${criticalAlerts.length > 1 ? 's' : ''} active`
                    : `${highAlerts.length} High severity alert${highAlerts.length > 1 ? 's' : ''} active`}
                </p>
                <p className="text-xs text-[var(--color-text-secondary)] mt-0.5">
                  {criticalAlerts.length > 0 ? criticalAlerts[0].title : highAlerts[0]?.title}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => navigateTo('/threats')}
              className="h-8 px-3.5 rounded-lg text-xs font-medium border border-[var(--color-border)] bg-[var(--color-bg-elevated)] text-[var(--color-text)] hover:border-[var(--color-accent-cyan)]/40 transition-colors shrink-0 cursor-pointer"
            >
              Inspect Threats →
            </button>
          </div>
        </Card>
      )}

      {/* Monitoring Status & Pipeline Strip */}
      <Card className="p-4 flex flex-col lg:flex-row items-start lg:items-center justify-between gap-4" delay={0.02}>
        <div className="flex items-center gap-3.5">
          <span className="relative flex items-center justify-center w-3.5 h-3.5 shrink-0">
            <span
              className={`inline-flex w-2.5 h-2.5 rounded-full ${
                status.monitoringActive ? 'bg-[var(--color-accent-green)]' : 'bg-[var(--color-accent-warning)]'
              }`}
            />
            {status.monitoringActive && (
              <span className="absolute inline-flex w-full h-full rounded-full bg-[var(--color-accent-green)] animate-ping opacity-50" />
            )}
          </span>
          <div>
            <p className="text-sm font-semibold text-[var(--color-text)]">
              {status.monitoringActive ? 'Monitor Active' : 'Sensor Standby'} —{' '}
              <span className="data-mono text-[var(--color-accent-cyan)]">{status.interfaceName}</span>
            </p>
            <p className="text-xs text-[var(--color-text-secondary)] mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5">
              <span>Channel hopping 1–11</span>
              <span>•</span>
              <span className="data-mono">{status.packetsPerSecond} pkt/s</span>
              <span>•</span>
              <span className="inline-flex items-center gap-1">
                <BrainCircuit size={12} className="text-[var(--color-accent-blue)]" />
                ML: <strong className="text-[var(--color-text)]">{status.aiModelStatus || 'Checking'}</strong>
              </span>
              <span>•</span>
              <span>Session Uptime: {uptime}</span>
            </p>
          </div>
        </div>
        <div className="flex items-center flex-wrap gap-4 text-xs border-t lg:border-t-0 pt-2.5 lg:pt-0 w-full lg:w-auto border-[var(--color-border-soft)]">
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
            <Radio size={13} className="text-[var(--color-accent-blue)]" />
            <span className="text-[var(--color-text-secondary)]">Ch</span>
            <span className="data-mono font-bold text-sm text-[var(--color-text)]">{status.currentChannel}</span>
          </div>
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
            <Zap size={13} className="text-[var(--color-accent-warning)]" />
            <span className="text-[var(--color-text-secondary)]">PPS</span>
            <span className="data-mono font-bold text-sm text-[var(--color-text)]">{status.packetsPerSecond}</span>
          </div>
          {status.pipeline && (
            <div className="flex items-center gap-2 text-xs data-mono text-[var(--color-text-secondary)]">
              <span>Rx {status.pipeline.captured.toLocaleString()}</span>
              <span>/</span>
              <span>Drop {status.pipeline.dropped.toLocaleString()}</span>
            </div>
          )}
        </div>
      </Card>

      {/* Interactive Telemetry Grid */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        <StatCard
          icon={Wifi}
          label="Networks"
          value={networks.length}
          tone="blue"
          subtext="Open scan table"
          delay={0.03}
          onClick={() => navigateTo('/network')}
        />
        <StatCard
          icon={Activity}
          label="Stations"
          value={status.connectedStationCount}
          tone="green"
          subtext="View topology"
          delay={0.04}
          onClick={() => navigateTo('/topology')}
        />
        <StatCard
          icon={AlertTriangle}
          label="Active Alerts"
          value={activeAlerts.length}
          tone={criticalAlerts.length > 0 ? 'danger' : activeAlerts.length > 0 ? 'warning' : 'default'}
          subtext={`${criticalAlerts.length} critical · ${alerts.length} total`}
          delay={0.05}
          onClick={() => navigateTo('/threats')}
        />
        <StatCard
          icon={ShieldCheck}
          label="Suspicious"
          value={suspiciousNets.length}
          tone={suspiciousNets.length > 0 ? 'warning' : 'green'}
          subtext="Flagged APs"
          delay={0.06}
          onClick={() => navigateTo('/network')}
        />
        <StatCard icon={Cpu} label="CPU" value={status.cpuUsagePct} suffix="%" tone="default" subtext="System load" delay={0.07} />
        <StatCard
          icon={Thermometer}
          label="Temp"
          value={status.piTemperatureC}
          suffix="°C"
          tone={status.piTemperatureC > 70 ? 'danger' : 'default'}
          subtext="SoC thermal"
          delay={0.08}
        />
      </div>

      {/* 3D Digital Twin Cyber Guardian & Live Defense Posture */}
      <Card
        className="p-4 sm:p-5 border-sky-400/25 bg-gradient-to-br from-[var(--color-card)] via-[var(--color-card)] to-sky-950/20 shadow-[0_12px_40px_-14px_rgba(56,189,248,0.18)]"
        delay={0.09}
      >
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 sm:gap-5 items-stretch">
          <div className="xl:col-span-5">
            <Suspense
              fallback={
                <div className="w-full h-[290px] sm:h-[340px] rounded-xl bg-[var(--color-bg)] border border-[var(--color-border-soft)] flex items-center justify-center text-xs text-[var(--color-text-muted)]">
                  Loading 3D Cyber Guardian...
                </div>
              }
            >
              <CyberSentinel3D
                threatLevel={guardianLevel}
                packetsPerSecond={status.packetsPerSecond}
                activeAlerts={activeAlerts.length}
                activeQuarantines={posture.activeQuarantines}
                containmentMode={posture.containmentMode}
              />
            </Suspense>
          </div>

          <div className="xl:col-span-7 flex flex-col justify-between gap-3.5 sm:gap-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
              <div className="min-w-0">
                <h3 className="text-sm sm:text-base font-semibold flex items-center gap-2">
                  <Shield size={16} className="text-[var(--color-accent-cyan)] shrink-0" />
                  <span>Cyber Guardian &amp; Security Posture</span>
                </h3>
                <p className="text-xs text-[var(--color-text-secondary)] mt-0.5 leading-relaxed">
                  Synced with AI threat detection, risk scoring, and automated device blocking.
                </p>
              </div>
              <span
                className={`text-[11px] font-semibold px-2.5 py-1 rounded-full border self-start sm:self-auto whitespace-nowrap shrink-0 ${
                  posture.containmentMode === 'enforce'
                    ? 'bg-red-500/15 text-red-300 border-red-500/40'
                    : 'bg-sky-500/15 text-sky-300 border-sky-400/35'
                }`}
              >
                {posture.containmentMode === 'enforce' ? 'Auto-Block Active' : 'Alert-Only Mode'}
              </span>
            </div>

            <div className="grid grid-cols-1 min-[360px]:grid-cols-2 gap-2.5 sm:gap-3">
              <div className="p-3 sm:p-3.5 rounded-xl bg-[var(--color-bg)]/85 border border-[var(--color-border-soft)] min-w-0">
                <div className="flex items-center justify-between gap-1 text-[11px] text-[var(--color-text-muted)] mb-1">
                  <span className="truncate">Security Focus</span>
                  <Crosshair size={13} className="text-[var(--color-accent-warning)] shrink-0" />
                </div>
                <p className="text-xs sm:text-sm font-semibold text-[var(--color-text)] truncate" title={posture.topTactic}>
                  {posture.topBssid ? posture.topTactic : 'All Clear'}
                </p>
                <p className="text-[11px] text-[var(--color-text-muted)] mt-1 truncate">
                  {posture.topBssid ? `${posture.topBssid} (risk ${posture.topScore}/100)` : 'No suspicious devices'}
                </p>
              </div>

              <div className="p-3 sm:p-3.5 rounded-xl bg-[var(--color-bg)]/85 border border-[var(--color-border-soft)] min-w-0">
                <div className="flex items-center justify-between gap-1 text-[11px] text-[var(--color-text-muted)] mb-1">
                  <span className="truncate">Quarantines</span>
                  <Lock size={13} className="text-[var(--color-accent-cyan)] shrink-0" />
                </div>
                <p className="text-xs sm:text-sm font-semibold text-[var(--color-text)] truncate">
                  {posture.activeQuarantines} Isolated MAC{posture.activeQuarantines === 1 ? '' : 's'}
                </p>
                <p className="text-[11px] text-[var(--color-text-muted)] mt-1 truncate">
                  {posture.autoScore > 0 ? `Auto-block ≥ ${posture.autoScore}` : 'Manual block only'}
                </p>
              </div>

              <div className="p-3 sm:p-3.5 rounded-xl bg-[var(--color-bg)]/85 border border-[var(--color-border-soft)] min-w-0">
                <div className="flex items-center justify-between gap-1 text-[11px] text-[var(--color-text-muted)] mb-1">
                  <span className="truncate">Sensor Pipeline</span>
                  <Radio size={13} className="text-[var(--color-accent-green)] shrink-0" />
                </div>
                <p className="text-xs sm:text-sm font-semibold text-[var(--color-text)] truncate">
                  Ch {status.currentChannel} · {status.pipeline?.processed?.toLocaleString() ?? 0} frames
                </p>
                <p className="text-[11px] text-[var(--color-text-muted)] mt-1 truncate">
                  Drops: {status.pipeline?.dropped ?? 0} · Restarts: {status.pipeline?.mlRestarts ?? 0}
                </p>
              </div>

              <div className="p-3 sm:p-3.5 rounded-xl bg-[var(--color-bg)]/85 border border-[var(--color-border-soft)] min-w-0">
                <div className="flex items-center justify-between gap-1 text-[11px] text-[var(--color-text-muted)] mb-1">
                  <span className="truncate">AI Engine</span>
                  <BrainCircuit size={13} className="text-[var(--color-accent-blue)] shrink-0" />
                </div>
                <p className="text-xs sm:text-sm font-semibold text-[var(--color-text)] truncate">
                  {status.aiModelStatus || 'Standby'}
                </p>
                <p className="text-[11px] text-[var(--color-text-muted)] mt-1 truncate">
                  Live classification &amp; XAI
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 min-[420px]:grid-cols-3 sm:flex sm:flex-wrap items-center gap-2 pt-0.5">
              <button
                type="button"
                onClick={() => navigateTo('/intel')}
                className="h-9 px-3.5 rounded-lg text-xs font-semibold bg-[var(--color-accent-blue)] text-white hover:opacity-90 inline-flex items-center justify-center gap-1.5 shadow-[0_0_18px_rgba(56,189,248,0.22)] cursor-pointer"
              >
                <span>Quarantines</span>
                <ArrowUpRight size={13} />
              </button>
              <button
                type="button"
                onClick={() => navigateTo('/shap')}
                className="h-9 px-3.5 rounded-lg text-xs font-medium border border-[var(--color-border)] bg-[var(--color-bg)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)] inline-flex items-center justify-center gap-1.5 cursor-pointer"
              >
                Explanations
              </button>
              <button
                type="button"
                onClick={() => navigateTo('/threats')}
                className="h-9 px-3.5 rounded-lg text-xs font-medium border border-[var(--color-border)] bg-[var(--color-bg)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)] inline-flex items-center justify-center gap-1.5 cursor-pointer"
              >
                Active Threats
              </button>
            </div>
          </div>
        </div>
      </Card>

      {/* System Health + Alert Breakdown + Quick Actions row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* System Health */}
        <Card className="p-5" delay={0.10}>
          <h3 className="text-xs font-semibold text-[var(--color-text-secondary)] uppercase tracking-wider mb-3.5">
            System Health
          </h3>
          <div className="space-y-3.5">
            <HealthBar label="CPU Load" value={status.cpuUsagePct} />
            <HealthBar label="Memory" value={status.memoryUsagePct} />
            <HealthBar label="Thermal" value={Math.min(100, (status.piTemperatureC / 85) * 100)} suffix={`${status.piTemperatureC}°C`} />
          </div>
        </Card>

        {/* Alert Breakdown */}
        <Card className="p-5" delay={0.12}>
          <div className="flex items-center justify-between mb-3.5">
            <h3 className="text-xs font-semibold text-[var(--color-text-secondary)] uppercase tracking-wider">
              Active Alert Summary
            </h3>
            <button
              type="button"
              onClick={() => navigateTo('/threats')}
              className="text-xs text-[var(--color-accent-cyan)] hover:underline cursor-pointer"
            >
              View all →
            </button>
          </div>
          {activeAlerts.length === 0 ? (
            <div className="py-5 text-center">
              <p className="text-xs font-medium text-[var(--color-accent-green)]">No unacknowledged alerts — airspace clean</p>
              {alerts.length > 0 && (
                <p className="text-xs text-[var(--color-text-muted)] mt-1">{alerts.length} archived/resolved in history</p>
              )}
            </div>
          ) : (
            <div className="space-y-2">
              <AlertRow label="Critical" count={criticalAlerts.length} color="bg-red-500" onClick={() => navigateTo('/threats')} />
              <AlertRow label="High" count={highAlerts.length} color="bg-orange-500" onClick={() => navigateTo('/threats')} />
              <AlertRow label="Medium" count={mediumAlerts.length} color="bg-yellow-500" onClick={() => navigateTo('/threats')} />
              <AlertRow label="Low" count={lowAlerts.length} color="bg-blue-500" onClick={() => navigateTo('/threats')} />
            </div>
          )}
        </Card>

        {/* Quick Actions */}
        <Card className="p-5" delay={0.14}>
          <h3 className="text-xs font-semibold text-[var(--color-text-secondary)] uppercase tracking-wider mb-3.5">
            Quick Actions
          </h3>
          <div className="space-y-2">
            {isAdmin && (
              <QuickAction
                label="Generate Incident Report"
                onClick={() => {
                  window.open('/api/report', '_blank', 'noopener,noreferrer');
                  toast.show('Opening incident report', 'info');
                }}
              />
            )}
            <QuickAction
              label="Export Alerts as CSV"
              onClick={() => {
                if (alerts.length === 0) {
                  toast.show('No alerts to export', 'warning');
                  return;
                }
                downloadCsv(
                  `widps_alerts_${new Date().toISOString().slice(0, 10)}.csv`,
                  ['Time', 'Severity', 'Title'],
                  alerts.map((a) => [a.time, a.severity, a.title])
                );
                toast.show(`Exported ${alerts.length} alerts`, 'success');
              }}
            />
            <QuickAction
              label="Verify Alert Integrity (HMAC)"
              onClick={() => {
                fetch('/api/audit/integrity')
                  .then((r) => r.json())
                  .then((d) => {
                    if (d.integrity_status === 'CLEAN') {
                      toast.show(`Integrity OK — ${d.valid} chained alerts verified`, 'success');
                    } else {
                      const at = d.alert_chain?.first_broken_id ?? d.audit_chain?.first_broken_id;
                      toast.show(`WARNING: integrity check failed${at ? ` (record #${at})` : ''}`, 'error');
                    }
                  })
                  .catch(() => toast.show('Backend unreachable — cannot verify', 'error'));
              }}
            />
            {isAdmin && (
              <QuickAction
                label="Archive All Alerts"
                onClick={() => setArchiveConfirmOpen(true)}
              />
            )}
          </div>
        </Card>
      </div>

      {/* Interactive Network Table */}
      <Card className="p-5" delay={0.16}>
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-4">
          <div>
            <h2 className="text-sm font-semibold">Scanned Networks ({filteredNetworks.length})</h2>
            <p className="text-xs text-[var(--color-text-secondary)] mt-0.5">
              Click any row to inspect details, whitelist campus APs, or blacklist rogue transmitters.
            </p>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <div className="flex items-center gap-1 rounded-lg p-1 bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
              {(
                [
                  ['all', 'All'],
                  ['AuthorizedInfra', 'Authorized'],
                  ['PersonalHotspot', 'Hotspots'],
                  ['RogueThreat', 'Threats'],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setCatFilter(key)}
                  className={`px-2.5 py-1 rounded text-xs font-medium transition-colors cursor-pointer ${
                    catFilter === key
                      ? 'bg-[var(--color-accent-blue)] text-white'
                      : 'text-[var(--color-text-secondary)] hover:text-[var(--color-text)]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
            <div className="flex items-center gap-2 h-8 px-3 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border)] text-xs w-full sm:w-52">
              <Search size={13} className="text-[var(--color-text-muted)] shrink-0" />
              <input
                type="text"
                placeholder="Search SSID, BSSID..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="bg-transparent outline-none w-full placeholder:text-[var(--color-text-muted)] text-[var(--color-text)] text-xs"
              />
            </div>
          </div>
        </div>

        {filteredNetworks.length === 0 ? (
          <div className="py-10 text-center">
            <Wifi size={30} className="mx-auto text-[var(--color-text-muted)] mb-2 opacity-60" />
            <p className="text-sm font-medium text-[var(--color-text-secondary)]">
              {search || catFilter !== 'all' ? 'No networks match your filters' : 'Waiting for nearby Wi-Fi networks...'}
            </p>
            <p className="text-xs text-[var(--color-text-muted)] mt-1">
              {status.monitoringActive
                ? `Scanning wireless channels on ${status.interfaceName}.`
                : 'Connect a monitor-mode Wi-Fi adapter in Settings to begin live scanning.'}
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-[var(--color-border)] text-[11px] text-[var(--color-text-secondary)] uppercase">
                  <th className="py-2.5 px-2.5 text-left">SSID</th>
                  <th className="py-2.5 px-2.5 text-left hidden sm:table-cell">BSSID</th>
                  <th className="py-2.5 px-2.5 text-center">Ch</th>
                  <th className="py-2.5 px-2.5 text-center">RSSI</th>
                  <th className="py-2.5 px-2.5 text-left hidden md:table-cell">Vendor</th>
                  <th className="py-2.5 px-2.5 text-left hidden lg:table-cell">Security</th>
                  <th className="py-2.5 px-2.5 text-left">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--color-border-soft)]">
                {filteredNetworks.slice(0, 15).map((ap) => (
                  <tr
                    key={ap.bssid}
                    onClick={() => setSelectedAp(ap)}
                    className="hover:bg-white/[0.04] transition-colors cursor-pointer"
                  >
                    <td className="py-2.5 px-2.5 font-medium truncate max-w-[160px] text-[var(--color-text)]">{ap.ssid || '<hidden>'}</td>
                    <td className="py-2.5 px-2.5 data-mono text-[var(--color-accent-cyan)] hidden sm:table-cell">{ap.bssid}</td>
                    <td className="py-2.5 px-2.5 text-center data-mono">{ap.channel}</td>
                    <td className="py-2.5 px-2.5 text-center data-mono">
                      <span className={ap.rssi > -60 ? 'text-green-400' : ap.rssi > -75 ? 'text-yellow-400' : 'text-[var(--color-text-secondary)]'}>
                        {ap.rssi} dBm
                      </span>
                    </td>
                    <td className="py-2.5 px-2.5 text-[var(--color-text-secondary)] truncate max-w-[130px] hidden md:table-cell">{ap.vendor || '-'}</td>
                    <td className="py-2.5 px-2.5 hidden lg:table-cell">
                      <span className="px-2 py-0.5 rounded text-[11px] bg-[var(--color-card)] border border-[var(--color-border-soft)]">
                        {ap.encryption || 'OPEN'}
                      </span>
                    </td>
                    <td className="py-2.5 px-2.5">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <StatusBadge status={ap.status || 'Normal'} />
                        {ap.isQuarantined && (
                          <span className="px-1.5 py-0.5 rounded text-[9px] data-mono font-semibold bg-red-500/15 text-red-300 border border-red-500/35">
                            QUARANTINED
                          </span>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {filteredNetworks.length > 15 && (
              <div className="text-center mt-3">
                <button
                  type="button"
                  onClick={() => navigateTo('/network')}
                  className="text-xs text-[var(--color-accent-cyan)] hover:underline cursor-pointer"
                >
                  Showing 15 of {filteredNetworks.length} — View full table in Network →
                </button>
              </div>
            )}
          </div>
        )}
      </Card>

      {/* AP Quick Inspector Drawer */}
      {selectedAp && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-40 flex items-center justify-end" onClick={() => setSelectedAp(null)}>
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md h-full bg-[var(--color-bg-elevated)] border-l border-[var(--color-border)] p-6 overflow-y-auto space-y-5"
          >
            <div className="flex items-start justify-between">
              <div>
                <p className="text-xs text-[var(--color-text-muted)] uppercase tracking-wider">AP Quick Inspector</p>
                <h2 className="text-lg font-semibold mt-1">{selectedAp.ssid || '<Hidden SSID>'}</h2>
              </div>
              <button
                type="button"
                onClick={() => setSelectedAp(null)}
                className="w-8 h-8 rounded-lg flex items-center justify-center text-[var(--color-text-secondary)] hover:bg-white/10 cursor-pointer"
              >
                <X size={16} />
              </button>
            </div>

            <div className="flex items-center gap-2 flex-wrap">
              <StatusBadge status={selectedAp.status || 'Normal'} />
              {selectedAp.isQuarantined && (
                <span className="text-[11px] data-mono px-2.5 py-0.5 rounded-full bg-red-500/15 text-red-300 border border-red-500/35">
                  Quarantined
                </span>
              )}
              <span className="text-xs px-2.5 py-0.5 rounded-full border border-[var(--color-border-soft)] text-[var(--color-text-secondary)]">
                {selectedAp.category || 'ObservedAp'}
              </span>
            </div>

            <div className="space-y-2.5 text-sm border-y border-[var(--color-border-soft)] py-4">
              <div className="flex justify-between">
                <span className="text-[var(--color-text-secondary)]">BSSID</span>
                <span className="data-mono text-[var(--color-accent-cyan)]">{selectedAp.bssid}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[var(--color-text-secondary)]">Channel</span>
                <span className="data-mono">{selectedAp.channel}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[var(--color-text-secondary)]">RSSI</span>
                <span className="data-mono">{selectedAp.rssi} dBm</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[var(--color-text-secondary)]">Vendor</span>
                <span>{selectedAp.vendor || 'Unknown'}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[var(--color-text-secondary)]">Security</span>
                <span>{selectedAp.encryption || 'OPEN'}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[var(--color-text-secondary)]">Last Seen</span>
                <span className="data-mono">{selectedAp.lastSeen}</span>
              </div>
            </div>

            <div className="space-y-2">
              <button
                type="button"
                disabled={!isAdmin}
                onClick={() => whitelistAp(selectedAp)}
                className="w-full h-9 rounded-lg text-xs font-medium border border-emerald-500/35 text-emerald-400 hover:bg-emerald-500/10 flex items-center justify-center gap-2 disabled:opacity-40 cursor-pointer"
              >
                <Shield size={13} /> Trust AP (Add to Whitelist)
              </button>
              <button
                type="button"
                disabled={!isAdmin}
                onClick={() => blacklistAp(selectedAp)}
                className="w-full h-9 rounded-lg text-xs font-medium border border-red-500/35 text-red-400 hover:bg-red-500/10 flex items-center justify-center gap-2 disabled:opacity-40 cursor-pointer"
              >
                <AlertTriangle size={13} /> Block AP (Blacklist MAC)
              </button>
              <button
                type="button"
                onClick={() => {
                  setSelectedAp(null);
                  navigateTo('/network');
                }}
                className="w-full h-9 rounded-lg text-xs font-medium border border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)] cursor-pointer"
              >
                Open Full Network Table
              </button>
            </div>
          </div>
        </div>
      )}

      <ActionDialog
        open={archiveConfirmOpen}
        title="Archive All Alerts"
        description="Archive all visible alerts? They will be exported cleanly to data/archive and hidden from live views."
        confirmLabel="Archive Alerts"
        busy={archiveBusy}
        onCancel={() => setArchiveConfirmOpen(false)}
        onConfirm={() => {
          setArchiveBusy(true);
          fetch('/api/v1/alerts/archive', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ confirm: 'CLEAR' }),
          })
            .then(async (r) => ({ ok: r.ok, body: await r.json() }))
            .then(({ ok, body }) => {
              if (!ok) {
                toast.show(`Archive failed: ${body?.error?.message || 'unknown error'}`, 'error');
                return;
              }
              toast.show(`${body.archived} alerts archived cleanly`, 'success');
              setArchiveConfirmOpen(false);
              setTimeout(() => window.location.reload(), 600);
            })
            .catch(() => toast.show('Failed to archive alerts', 'error'))
            .finally(() => setArchiveBusy(false));
        }}
      />
    </div>
  );
}

function HealthBar({ label, value, suffix }: { label: string; value: number; suffix?: string }) {
  const pct = Math.min(100, Math.max(0, value));
  const color = pct > 80 ? 'bg-red-500' : pct > 60 ? 'bg-yellow-500' : 'bg-emerald-500';
  return (
    <div className="flex items-center gap-3">
      <span className="text-xs text-[var(--color-text-secondary)] w-20 shrink-0">{label}</span>
      <div className="flex-1 h-2.5 rounded-full bg-[var(--color-border)] overflow-hidden">
        <div className={`h-full rounded-full transition-all duration-300 ${color}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="text-xs data-mono font-medium text-[var(--color-text)] w-12 text-right">
        {suffix || `${Math.round(pct)}%`}
      </span>
    </div>
  );
}

function AlertRow({ label, count, color, onClick }: { label: string; count: number; color: string; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="w-full flex items-center justify-between px-2.5 py-1.5 rounded-lg hover:bg-white/[0.04] transition-colors cursor-pointer"
    >
      <div className="flex items-center gap-2.5">
        <span className={`w-2.5 h-2.5 rounded-full ${color}`} />
        <span className="text-xs font-medium text-[var(--color-text)]">{label}</span>
      </div>
      <span className="text-xs data-mono font-bold text-[var(--color-text)]">{count}</span>
    </button>
  );
}

function QuickAction({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="w-full h-9 px-3.5 rounded-lg text-xs text-left font-medium border border-[var(--color-border)] text-[var(--color-text)] hover:border-[var(--color-accent-cyan)]/45 hover:bg-white/[0.04] transition-colors cursor-pointer flex items-center justify-between"
    >
      <span>{label}</span>
      <ArrowUpRight size={13} className="text-[var(--color-text-muted)]" />
    </button>
  );
}
