import { useState, useEffect, useCallback } from 'react';
import { Shield, Eye, Ban, RotateCcw, Download, Search, Lock, Unlock } from 'lucide-react';
import Card from '../components/common/Card';
import Select from '../components/common/Select';
import { ActionDialog } from '../components/common/ActionDialog';
import { useToastContext } from '../hooks/useToastContext';
import { useSession } from '../components/auth/SessionContext';

interface DeviceEnrichment {
  vendor: string;
  is_attack_hardware: boolean;
  attack_hardware_type: string | null;
  is_locally_administered: boolean;
  ssid_suspicion_reasons: string[];
  similar_to_known_ssids: [string, number][];
  first_seen: string;
  days_on_network: number;
  total_observations: number;
  consistency_score: number;
}

interface ReputationEvent {
  timestamp: string;
  delta: number;
  reason: string;
  source: string;
}

interface DeviceIntel {
  mac: string;
  ssid: string | null;
  reputation_score: number;
  reputation_level: string;
  enrichment: DeviceEnrichment;
  ioc_matches: string[];
  admin_action: { action: string; timestamp: string; reason: string | null } | null;
  last_updated: string;
  history: ReputationEvent[];
}

interface IntelStats {
  total_devices: number;
  trusted: number;
  known: number;
  unknown: number;
  watchlist: number;
  threat: number;
  ioc_hits: number;
}

interface IntelData {
  stats: IntelStats;
  devices: DeviceIntel[];
}

interface QuarantineRecord {
  mac: string;
  reason: string;
  source: string;
  score: number;
  ttl_secs: number;
  remaining_secs: number;
  actor: string;
  mode: string;
  released: boolean;
  released_by: string | null;
  active: boolean;
}

interface ContainmentState {
  policy: {
    mode: string;
    auto_quarantine_score: number;
    default_ttl_secs: number;
  };
  quarantines: QuarantineRecord[];
  active_count: number;
}

function formatTtl(sec: number): string {
  if (sec < 0) return 'Permanent';
  if (sec < 60) return `${sec}s left`;
  if (sec < 3600) return `${Math.ceil(sec / 60)}m left`;
  return `${Math.ceil(sec / 3600)}h left`;
}

async function fetchIntel(): Promise<IntelData | null> {
  try {
    const res = await fetch('/api/intel');
    if (res.ok) return res.json();
  } catch {}
  return null;
}

function levelColor(level: string): string {
  switch (level) {
    case 'TRUSTED': return 'text-green-400 bg-green-500/10 border-green-500/30';
    case 'KNOWN': return 'text-blue-400 bg-blue-500/10 border-blue-500/30';
    case 'UNKNOWN': return 'text-gray-400 bg-gray-500/10 border-gray-500/30';
    case 'WATCHLIST': return 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30';
    case 'THREAT': return 'text-red-400 bg-red-500/10 border-red-500/30';
    default: return 'text-gray-400 bg-gray-500/10 border-gray-500/30';
  }
}

function repBar(score: number): { width: string; color: string } {
  const normalized = (score + 100) / 200; // -100..+100 → 0..1
  const width = `${Math.max(2, normalized * 100)}%`;
  const color = score > 50 ? '#22C55E' : score > 20 ? '#3B82F6' : score >= -20 ? '#6B7280' : score >= -50 ? '#EAB308' : '#EF4444';
  return { width, color };
}

export default function ThreatIntel() {
  const [data, setData] = useState<IntelData | null>(null);
  const [containment, setContainment] = useState<ContainmentState | null>(null);
  const [containMac, setContainMac] = useState('');
  const [containReason, setContainReason] = useState('');
  const [containTtl, setContainTtl] = useState<number>(3600);
  const [containBusy, setContainBusy] = useState(false);
  const [levelFilter, setLevelFilter] = useState('');
  const [expanded, setExpanded] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [pendingAction, setPendingAction] = useState<{
    mac: string;
    action: 'whitelist' | 'blacklist' | 'reset';
    ssid: string | null;
  } | null>(null);
  const [actionBusy, setActionBusy] = useState(false);
  const toast = useToastContext();
  const { session } = useSession() ?? {};
  const isAdmin = session?.role === 'admin';

  const refreshAll = useCallback(async () => {
    const [d, cRes] = await Promise.all([
      fetchIntel(),
      fetch('/api/containment').then((r) => (r.ok ? r.json() : null)).catch(() => null),
    ]);
    if (d) setData(d);
    if (cRes) setContainment(cRes as ContainmentState);
  }, []);

  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      if (!cancelled) await refreshAll();
      if (!cancelled) setTimeout(poll, 5000);
    };
    poll();
    return () => { cancelled = true; };
  }, [refreshAll]);

  const quarantineDevice = async (mac: string, reason: string, ttlSecs?: number) => {
    setContainBusy(true);
    try {
      const r = await fetch('/api/containment/block', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mac,
          reason: reason.trim() || 'Manual Threat Intel quarantine',
          source: 'threat_intel',
          score: 95,
          ...(ttlSecs !== undefined ? { ttl_secs: ttlSecs } : {}),
        }),
      });
      const resBody = await r.json().catch(() => ({}));
      if (!r.ok) {
        toast.show(resBody?.error?.message || resBody?.error || 'Quarantine failed', 'error');
        return false;
      }
      toast.show(`Quarantined ${resBody.mac} (${resBody.mode})`, 'warning');
      await refreshAll();
      return true;
    } catch {
      toast.show('Containment request failed', 'error');
      return false;
    } finally {
      setContainBusy(false);
    }
  };

  const releaseQuarantine = async (mac: string) => {
    setContainBusy(true);
    try {
      const r = await fetch('/api/containment/release', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mac }),
      });
      const resBody = await r.json().catch(() => ({}));
      if (!r.ok) {
        toast.show(resBody?.error?.message || resBody?.error || 'Release failed', 'error');
        return;
      }
      toast.show(`Released ${mac} from quarantine`, 'success');
      await refreshAll();
    } catch {
      toast.show('Release request failed', 'error');
    } finally {
      setContainBusy(false);
    }
  };

  const adminAction = (mac: string, action: 'whitelist' | 'blacklist' | 'reset', ssid: string | null = null) => {
    setPendingAction({ mac, action, ssid });
  };

  const submitAdminAction = async (reason: string) => {
    if (!pendingAction) return;
    const { mac, action } = pendingAction;
    setActionBusy(true);
    try {
      const r = await fetch(`/api/intel/${mac.replace(/:/g, '-')}/${action}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason }),
      });
      if (!r.ok) {
        const body = await r.json().catch(() => ({}));
        toast.show(body?.error?.message || body?.error || 'Action failed', 'error');
        return;
      }
      toast.show(
        action === 'whitelist'
          ? `${mac} marked Trusted`
          : action === 'blacklist'
          ? `${mac} added to Blacklist`
          : `${mac} reputation reset`,
        'success',
      );
      setPendingAction(null);
      await refreshAll();
    } catch {
      toast.show('Action failed', 'error');
    } finally {
      setActionBusy(false);
    }
  };

  const exportFeed = () => {
    window.open('/api/intel/feed', '_blank', 'noopener,noreferrer');
    toast.show('STIX feed exported', 'success');
  };

  const stats = data?.stats;
  let devices = data?.devices || [];

  // Apply filters
  if (levelFilter) {
    devices = devices.filter(d => d.reputation_level === levelFilter);
  }
  if (search) {
    const q = search.toLowerCase();
    devices = devices.filter(d =>
      d.mac.toLowerCase().includes(q) ||
      (d.ssid && d.ssid.toLowerCase().includes(q)) ||
      d.enrichment.vendor.toLowerCase().includes(q)
    );
  }

  // Sort by reputation (most dangerous first)
  devices.sort((a, b) => a.reputation_score - b.reputation_score);

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold flex items-center gap-2">
            <Shield size={20} className="text-[var(--color-accent-blue)]" />
            Device Reputation
          </h1>
          <p className="text-sm text-[var(--color-text-secondary)] mt-1">
            Track trusted routers, unknown devices, and blocked MAC addresses.
          </p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {containment && (
            <span
              className={`h-[30px] px-2.5 rounded-lg text-[11px] data-mono font-medium border inline-flex items-center gap-1.5 ${
                containment.policy.mode === 'enforce'
                  ? 'border-red-500/35 bg-red-500/12 text-red-300'
                  : 'border-sky-500/30 bg-sky-500/10 text-sky-300'
              }`}
            >
              <Lock size={11} />
              {containment.policy.mode === 'enforce' ? 'ENFORCE' : 'DRY-RUN'} ({containment.active_count} active)
            </span>
          )}
          <button onClick={exportFeed} className="h-[30px] px-3 rounded-lg text-xs font-medium border border-[var(--color-border)] text-[var(--color-text-muted)] hover:text-[var(--color-text)] flex items-center gap-1.5 shrink-0 transition-colors cursor-pointer">
            <Download size={12} /> STIX Export
          </button>
        </div>
      </div>

      {/* Stats */}
      {stats && (
        <div className="grid grid-cols-3 sm:grid-cols-7 gap-2">
          <Card className="p-2.5 text-center" delay={0.02}>
            <p className="text-lg font-bold data-mono">{stats.total_devices}</p>
            <p className="text-[9px] text-[var(--color-text-muted)] uppercase">Total</p>
          </Card>
          <Card className="p-2.5 text-center" delay={0.03}>
            <p className="text-lg font-bold data-mono text-green-400">{stats.trusted}</p>
            <p className="text-[9px] text-[var(--color-text-muted)] uppercase">Trusted</p>
          </Card>
          <Card className="p-2.5 text-center" delay={0.04}>
            <p className="text-lg font-bold data-mono text-blue-400">{stats.known}</p>
            <p className="text-[9px] text-[var(--color-text-muted)] uppercase">Known</p>
          </Card>
          <Card className="p-2.5 text-center" delay={0.05}>
            <p className="text-lg font-bold data-mono">{stats.unknown}</p>
            <p className="text-[9px] text-[var(--color-text-muted)] uppercase">Unknown</p>
          </Card>
          <Card className="p-2.5 text-center" delay={0.06}>
            <p className="text-lg font-bold data-mono text-yellow-400">{stats.watchlist}</p>
            <p className="text-[9px] text-[var(--color-text-muted)] uppercase">Watch</p>
          </Card>
          <Card className="p-2.5 text-center" delay={0.07}>
            <p className="text-lg font-bold data-mono text-red-400">{stats.threat}</p>
            <p className="text-[9px] text-[var(--color-text-muted)] uppercase">Threat</p>
          </Card>
          <Card className="p-2.5 text-center" delay={0.08}>
            <p className="text-lg font-bold data-mono text-[var(--color-accent-warning)]">{stats.ioc_hits}</p>
            <p className="text-[9px] text-[var(--color-text-muted)] uppercase">IoC Hits</p>
          </Card>
        </div>
      )}

      {/* Containment & Active Quarantines */}
      <Card className="p-4 space-y-3" delay={0.09}>
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold flex items-center gap-2">
              <Lock size={14} className="text-[var(--color-accent-cyan)]" />
              Automated Prevention &amp; Quarantine Table
            </h2>
            <p className="text-xs text-[var(--color-text-muted)] mt-0.5">
              Out-of-band containment queue. Whitelisted infrastructure APs are strictly protected from accidental lockout.
            </p>
          </div>
          {containment && (
            <span className="text-[11px] data-mono text-[var(--color-text-secondary)]">
              Auto-score:{' '}
              {containment.policy.auto_quarantine_score > 0
                ? `≥ ${containment.policy.auto_quarantine_score}`
                : 'Manual only'}
            </span>
          )}
        </div>

        {isAdmin && (
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              if (await quarantineDevice(containMac, containReason, containTtl)) {
                setContainMac('');
                setContainReason('');
              }
            }}
            className="grid grid-cols-1 sm:grid-cols-12 gap-2 pt-1"
          >
            <input
              type="text"
              required
              placeholder="MAC (AA:BB:CC:DD:EE:FF)"
              value={containMac}
              onChange={(e) => setContainMac(e.target.value)}
              className="sm:col-span-3 h-9 px-3 rounded-lg text-xs data-mono bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)]"
            />
            <input
              type="text"
              placeholder="Containment reason (e.g. Evil Twin spoof)"
              value={containReason}
              onChange={(e) => setContainReason(e.target.value)}
              className="sm:col-span-4 h-9 px-3 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)]"
            />
            <select
              aria-label="Quarantine TTL"
              value={containTtl}
              onChange={(e) => setContainTtl(Number(e.target.value))}
              className="sm:col-span-3 h-9 px-2.5 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)]"
            >
              <option value={900}>15 minutes</option>
              <option value={3600}>1 hour</option>
              <option value={86400}>24 hours</option>
              <option value={0}>Permanent</option>
            </select>
            <button
              type="submit"
              disabled={containBusy}
              className="sm:col-span-2 h-9 px-3 rounded-lg text-xs font-medium bg-red-600/85 hover:bg-red-600 text-white disabled:opacity-50 inline-flex items-center justify-center gap-1.5 cursor-pointer"
            >
              <Lock size={12} /> Quarantine
            </button>
          </form>
        )}

        {containment && containment.quarantines.length > 0 ? (
          <div className="divide-y divide-[var(--color-border-soft)] rounded-lg border border-[var(--color-border-soft)] bg-[var(--color-bg)] max-h-56 overflow-y-auto">
            {containment.quarantines.map((q) => (
              <div key={q.mac} className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-3 py-2 text-xs">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="data-mono font-semibold text-[var(--color-text)]">{q.mac}</span>
                    <span
                      className={`px-1.5 py-0.5 rounded text-[9px] font-bold uppercase ${
                        q.active
                          ? 'bg-red-500/20 text-red-300 border border-red-500/30'
                          : 'bg-slate-500/15 text-slate-400 border border-slate-500/25'
                      }`}
                    >
                      {q.active ? formatTtl(q.remaining_secs) : `Released (${q.released_by || 'manual'})`}
                    </span>
                    <span className="px-1.5 py-0.5 rounded text-[9px] data-mono bg-white/5 text-[var(--color-text-muted)]">
                      {q.mode}
                    </span>
                  </div>
                  <p className="text-[11px] text-[var(--color-text-secondary)] truncate mt-0.5">
                    {q.reason} · source: {q.source} (score {q.score})
                  </p>
                </div>
                {isAdmin && q.active && (
                  <button
                    type="button"
                    disabled={containBusy}
                    onClick={() => releaseQuarantine(q.mac)}
                    className="h-7 px-2.5 rounded text-[11px] font-medium border border-emerald-500/35 text-emerald-300 hover:bg-emerald-500/10 inline-flex items-center gap-1 shrink-0 cursor-pointer self-start sm:self-auto"
                  >
                    <Unlock size={11} /> Release
                  </button>
                )}
              </div>
            ))}
          </div>
        ) : (
          <p className="text-xs text-[var(--color-text-muted)]">
            No devices currently quarantined. Trigger manually above or set an auto-quarantine threshold in Settings.
          </p>
        )}
      </Card>

      {/* Filters */}
      <Card className="p-3" delay={0.10}>
        <div className="flex items-center gap-2 flex-wrap">
          <Search size={13} className="text-[var(--color-text-muted)] shrink-0" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search MAC, SSID, vendor..."
            className="flex-1 min-w-[140px] h-[30px] px-2.5 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] outline-none focus:border-[var(--color-accent-blue)]"
          />
          <Select
            value={levelFilter}
            onChange={setLevelFilter}
            options={[
              { value: '', label: 'All Levels' },
              { value: 'TRUSTED', label: 'Trusted' },
              { value: 'KNOWN', label: 'Known' },
              { value: 'UNKNOWN', label: 'Unknown' },
              { value: 'WATCHLIST', label: 'Watchlist' },
              { value: 'THREAT', label: 'Threat' },
            ]}
          />
          <span className="text-[10px] text-[var(--color-text-muted)] ml-auto hidden sm:inline">
            {devices.length} devices
          </span>
        </div>
      </Card>

      {/* Device list */}
      <div className="space-y-2">
        {devices.slice(0, 50).map((d) => {
          const bar = repBar(d.reputation_score);
          const isExpanded = expanded === d.mac;

          return (
            <Card key={d.mac} className="p-0 overflow-hidden" delay={0.12}>
              <div
                className="p-3 cursor-pointer hover:bg-[var(--color-bg)] transition-colors"
                onClick={() => setExpanded(isExpanded ? null : d.mac)}
              >
                <div className="flex flex-col sm:flex-row sm:items-center gap-2 sm:gap-4">
                  {/* Reputation bar + score */}
                  <div className="flex items-center gap-2 min-w-0 flex-1">
                    <div className="w-16 h-2 rounded-full bg-[var(--color-border)] overflow-hidden shrink-0">
                      <div className="h-full rounded-full" style={{ width: bar.width, backgroundColor: bar.color }} />
                    </div>
                    <span className="text-xs data-mono w-8 shrink-0" style={{ color: bar.color }}>
                      {d.reputation_score > 0 ? '+' : ''}{d.reputation_score}
                    </span>
                    <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold border shrink-0 ${levelColor(d.reputation_level)}`}>
                      {d.reputation_level}
                    </span>
                  </div>

                  {/* Device info */}
                  <div className="flex-1 min-w-0">
                    <p className="text-xs font-mono truncate">{d.mac}</p>
                    <p className="text-[10px] text-[var(--color-text-muted)] truncate">
                      {d.ssid || '-'} • {d.enrichment.vendor || 'Unknown vendor'} • {d.enrichment.total_observations} obs
                    </p>
                  </div>

                  {/* IoC indicators */}
                  <div className="flex items-center gap-1 shrink-0 flex-wrap">
                    {d.enrichment.is_attack_hardware && (
                      <span className="px-1.5 py-0.5 rounded text-[8px] font-bold bg-red-500/20 text-red-400 border border-red-500/30">HW</span>
                    )}
                    {d.enrichment.is_locally_administered && (
                      <span className="px-1.5 py-0.5 rounded text-[8px] font-bold bg-yellow-500/20 text-yellow-400 border border-yellow-500/30">RND</span>
                    )}
                    {d.ioc_matches.length > 0 && (
                      <span className="px-1.5 py-0.5 rounded text-[8px] font-bold bg-orange-500/20 text-orange-400 border border-orange-500/30">
                        {d.ioc_matches.length} IoC
                      </span>
                    )}
                  </div>
                </div>
              </div>

              {/* Expanded detail */}
              {isExpanded && (
                <div className="border-t border-[var(--color-border-soft)] p-3 bg-[var(--color-bg)] space-y-3">
                  {/* Enrichment */}
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[10px]">
                    <div>
                      <span className="text-[var(--color-text-muted)]">Vendor</span>
                      <p className="font-medium">{d.enrichment.vendor || 'Unknown'}</p>
                    </div>
                    <div>
                      <span className="text-[var(--color-text-muted)]">First Seen</span>
                      <p className="font-medium">{d.enrichment.first_seen}</p>
                    </div>
                    <div>
                      <span className="text-[var(--color-text-muted)]">Days Active</span>
                      <p className="font-medium">{d.enrichment.days_on_network.toFixed(1)}</p>
                    </div>
                    <div>
                      <span className="text-[var(--color-text-muted)]">Consistency</span>
                      <p className="font-medium">{(d.enrichment.consistency_score * 100).toFixed(0)}%</p>
                    </div>
                  </div>

                  {/* IoC matches */}
                  {d.ioc_matches.length > 0 && (
                    <div>
                      <p className="text-[10px] text-[var(--color-text-muted)] uppercase mb-1">IoC Matches</p>
                      <div className="space-y-0.5">
                        {d.ioc_matches.map((ioc, i) => (
                          <p key={i} className="text-[10px] text-[var(--color-accent-warning)] pl-2 border-l-2 border-yellow-500/30">{ioc}</p>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Reputation history */}
                  {d.history.length > 0 && (
                    <div>
                      <p className="text-[10px] text-[var(--color-text-muted)] uppercase mb-1">Reputation History</p>
                      <div className="space-y-0.5 max-h-32 overflow-y-auto">
                        {d.history.slice(-10).map((ev, i) => (
                          <div key={i} className="flex items-center gap-2 text-[10px]">
                            <span className="text-[var(--color-text-muted)] w-12 shrink-0">{ev.timestamp}</span>
                            <span className={`w-8 shrink-0 font-mono text-right ${ev.delta > 0 ? 'text-green-400' : 'text-red-400'}`}>
                              {ev.delta > 0 ? '+' : ''}{ev.delta}
                            </span>
                            <span className="px-1 py-0.5 rounded bg-[var(--color-card)] text-[8px] shrink-0">{ev.source}</span>
                            <span className="text-[var(--color-text-secondary)] truncate">{ev.reason}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Admin actions */}
                  <div className="flex items-center gap-2 pt-2 border-t border-[var(--color-border-soft)] flex-wrap">
                    {isAdmin ? (
                      <>
                        <button
                          onClick={(e) => { e.stopPropagation(); adminAction(d.mac, 'whitelist', d.ssid); }}
                          className="h-[26px] px-2.5 rounded text-[10px] font-medium border border-green-500/30 text-green-400 hover:bg-green-500/10 flex items-center gap-1 transition-colors"
                        >
                          <Eye size={10} /> Trust
                        </button>
                        <button
                          onClick={(e) => { e.stopPropagation(); adminAction(d.mac, 'blacklist', d.ssid); }}
                          className="h-[26px] px-2.5 rounded text-[10px] font-medium border border-red-500/30 text-red-400 hover:bg-red-500/10 flex items-center gap-1 transition-colors"
                        >
                          <Ban size={10} /> Blacklist
                        </button>
                        <button
                          onClick={(e) => { e.stopPropagation(); quarantineDevice(d.mac, `Quarantined from Threat Intel (${d.reputation_level})`); }}
                          className="h-[26px] px-2.5 rounded text-[10px] font-medium border border-amber-500/35 text-amber-300 hover:bg-amber-500/10 flex items-center gap-1 transition-colors cursor-pointer"
                        >
                          <Lock size={10} /> Quarantine
                        </button>
                        <button
                          onClick={(e) => { e.stopPropagation(); adminAction(d.mac, 'reset', d.ssid); }}
                          className="h-[26px] px-2.5 rounded text-[10px] font-medium border border-[var(--color-border)] text-[var(--color-text-muted)] hover:bg-[var(--color-card)] flex items-center gap-1 transition-colors"
                        >
                          <RotateCcw size={10} /> Reset
                        </button>
                      </>
                    ) : (
                      <span className="text-[10px] text-[var(--color-text-muted)]">Admin role required for trust/blacklist actions</span>
                    )}
                    {d.admin_action && (
                      <span className="text-[9px] text-[var(--color-text-muted)] ml-auto">
                        Last action: {d.admin_action.action} ({d.admin_action.timestamp})
                      </span>
                    )}
                  </div>
                </div>
              )}
            </Card>
          );
        })}

        {devices.length === 0 && (
          <Card className="p-8 text-center" delay={0.12}>
            <Shield size={36} className="mx-auto text-[var(--color-text-muted)] mb-2" />
            <p className="text-sm text-[var(--color-text-secondary)]">No devices in intelligence database</p>
            <p className="text-xs text-[var(--color-text-muted)] mt-1">
              Devices appear as the sensor captures wireless frames.
            </p>
          </Card>
        )}
      </div>

      <ActionDialog
        open={pendingAction !== null}
        title={
          pendingAction?.action === 'whitelist'
            ? `Trust Device ${pendingAction.mac}`
            : pendingAction?.action === 'blacklist'
            ? `Blacklist Device ${pendingAction.mac}`
            : `Reset Reputation (${pendingAction?.mac ?? ''})`
        }
        description={
          pendingAction?.action === 'whitelist'
            ? `Mark ${pendingAction.ssid ? `${pendingAction.ssid} (${pendingAction.mac})` : pendingAction.mac} as trusted infrastructure so false-positive alerts are suppressed.`
            : pendingAction?.action === 'blacklist'
            ? `Add ${pendingAction?.mac ?? ''} to the active threat blacklist for automated blocking and alert correlation.`
            : `Clear stored admin overrides and reset reputation history for ${pendingAction?.mac ?? ''}.`
        }
        confirmLabel={
          pendingAction?.action === 'whitelist'
            ? 'Mark Trusted'
            : pendingAction?.action === 'blacklist'
            ? 'Blacklist Device'
            : 'Reset Score'
        }
        tone={
          pendingAction?.action === 'whitelist'
            ? 'success'
            : pendingAction?.action === 'blacklist'
            ? 'danger'
            : 'default'
        }
        inputLabel="Audit Reason (optional)"
        inputPlaceholder={
          pendingAction?.action === 'whitelist'
            ? 'e.g., Home fiber router'
            : pendingAction?.action === 'blacklist'
            ? 'e.g., Confirmed spoofed AP'
            : 'e.g., False alert cleanup'
        }
        busy={actionBusy}
        onCancel={() => setPendingAction(null)}
        onConfirm={submitAdminAction}
      />
    </div>
  );
}
