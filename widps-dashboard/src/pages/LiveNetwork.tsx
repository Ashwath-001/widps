import { useEffect, useMemo, useState } from 'react';
import { Search, X, SignalHigh, Radio, Shield, Wifi, Radar } from 'lucide-react';
import Card from '../components/common/Card';
import StatusBadge from '../components/common/StatusBadge';
import ReconForensicsPanel from '../components/common/ReconForensicsPanel';
import { useScannedNetworks, useSystemStatus } from '../hooks/useLiveData';
import { useToastContext } from '../hooks/useToastContext';
import { useSession } from '../components/auth/SessionContext';
import type { AccessPoint } from '../types';
import { downloadCsv } from '../lib/csv';
import {
  fetchReconDossiers,
  isolateToObservationBay,
  pinChannelRecon,
  type ApReconSnapshot,
} from '../lib/reconApi';

function CategoryBadge({ category }: { category?: string }) {
  const map: Record<string, { label: string; cls: string }> = {
    AuthorizedInfra: { label: 'Authorized', cls: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30' },
    PersonalHotspot: { label: 'Hotspot', cls: 'bg-sky-500/10 text-sky-400 border-sky-500/30' },
    ObservedAp: { label: 'Observed', cls: 'bg-slate-500/10 text-[var(--color-text-secondary)] border-[var(--color-border)]' },
    RogueThreat: { label: 'Rogue Threat', cls: 'bg-red-500/15 text-red-400 border-red-500/40' },
  };
  const cfg = map[category || 'ObservedAp'] ?? map.ObservedAp;
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-medium border ${cfg.cls}`}>
      {cfg.label}
    </span>
  );
}

function rssiBars(rssi: number) {
  const strength = Math.max(0, Math.min(4, Math.round((rssi + 90) / 15)));
  return strength;
}

function RssiSparkline({ history }: { history?: number[] }) {
  if (!history || history.length < 2) return <span className="text-[var(--color-text-muted)] text-[10px]">—</span>;

  const min = Math.min(...history);
  const max = Math.max(...history);
  const range = max - min || 1;
  const w = 60;
  const h = 16;
  const padding = 1;

  const points = history.map((v, i) => {
    const x = padding + (i / (history.length - 1)) * (w - 2 * padding);
    const y = h - padding - ((v - min) / range) * (h - 2 * padding);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');

  // Color based on latest value
  const latest = history[history.length - 1];
  const color = latest >= -50 ? 'var(--color-accent-green)' : latest >= -70 ? 'var(--color-accent-blue)' : 'var(--color-accent-warning)';

  return (
    <svg width={w} height={h} className="inline-block align-middle">
      <polyline
        points={points}
        fill="none"
        stroke={color}
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

/** Summarizes verbose RSN/WPA IE signatures for compact table rendering while keeping the raw signature on hover/inspector. */
function formatShortSecurity(raw?: string): string {
  if (!raw || raw === 'OPEN') return 'OPEN';
  const hasSae = raw.includes('SAE');
  const hasPsk = raw.includes('PSK');
  const hasEap = raw.includes('EAP') || raw.includes('802.1X');
  const hasRsn = raw.includes('RSN');
  const hasWpa = raw.includes('WPA[');
  const hasTkip = raw.includes('TKIP');
  const hasPmfReq = raw.includes('pmf=Req');

  let base = raw;
  if (hasSae && hasPsk) base = 'WPA2/3-PSK';
  else if (hasSae) base = 'WPA3-SAE';
  else if (hasWpa && hasRsn) base = hasEap ? 'WPA/2-Ent' : 'WPA/WPA2';
  else if (hasRsn) base = hasEap ? 'WPA2-Ent' : 'WPA2-PSK';
  else if (hasWpa) base = 'WPA-TKIP';
  else if (raw.includes('WEP')) base = 'WEP';

  const flags: string[] = [];
  if (hasPmfReq && !hasSae) flags.push('PMF');
  if (hasTkip && hasRsn && !hasWpa) flags.push('TKIP');
  return flags.length > 0 ? `${base} (${flags.join('+')})` : base;
}

export default function LiveNetwork() {
  const accessPoints = useScannedNetworks();
  const status = useSystemStatus();
  const toast = useToastContext();
  const { session } = useSession() ?? {};
  const isAdmin = session?.role === 'admin';
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<AccessPoint | null>(null);
  const [reconByBssid, setReconByBssid] = useState<Record<string, ApReconSnapshot>>({});
  const [reconBusy, setReconBusy] = useState(false);

  useEffect(() => {
    let cancelled = false;
    const loadRecon = async () => {
      try {
        const res = await fetchReconDossiers();
        if (cancelled) return;
        const map: Record<string, ApReconSnapshot> = {};
        for (const item of res.items ?? []) {
          map[item.bssid.toUpperCase()] = item;
        }
        setReconByBssid(map);
      } catch {
        /* retry next tick */
      }
    };
    loadRecon();
    const id = setInterval(loadRecon, selected ? 2000 : 5000);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [selected]);

  const selectedDossier = selected ? reconByBssid[selected.bssid.toUpperCase()] : undefined;

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return accessPoints;
    return accessPoints.filter(
      (ap) =>
        ap.ssid.toLowerCase().includes(q) ||
        ap.bssid.toLowerCase().includes(q) ||
        ap.vendor.toLowerCase().includes(q)
    );
  }, [query, accessPoints]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Wi-Fi Networks</h1>
          <p className="text-sm text-[var(--color-text-secondary)] mt-1">
            {accessPoints.length === 0
              ? 'Waiting for nearby Wi-Fi networks'
              : `${accessPoints.length} nearby ${accessPoints.length === 1 ? 'network' : 'networks'} detected`}
          </p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <div className="flex items-center gap-2 h-[30px] px-2.5 rounded-lg bg-[var(--color-card)] border border-[var(--color-border)] w-full sm:w-56">
            <Search size={12} className="text-[var(--color-text-muted)] shrink-0" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search SSID, BSSID, vendor..."
              className="bg-transparent text-xs outline-none w-full placeholder:text-[var(--color-text-muted)]"
            />
          </div>
          <button
            onClick={() => {
              downloadCsv(`widps_networks_${new Date().toISOString().slice(0, 10)}.csv`,
                ['SSID', 'BSSID', 'Channel', 'RSSI', 'Vendor', 'Encryption', 'Status', 'Last Seen'],
                accessPoints.map((ap) => [ap.ssid, ap.bssid, ap.channel, ap.rssi, ap.vendor, ap.encryption, ap.status, ap.lastSeen]));
            }}
            disabled={accessPoints.length === 0}
            className="h-[30px] px-3 rounded-lg text-xs font-medium border border-[var(--color-border)] text-[var(--color-text-muted)] hover:text-[var(--color-text)] transition-colors disabled:opacity-40 shrink-0"
          >
            Export CSV
          </button>
        </div>
      </div>

      {accessPoints.length === 0 ? (
        <Card className="p-12 text-center" hover={false}>
          <Wifi size={36} className="mx-auto text-[var(--color-text-muted)] mb-3 opacity-50" />
          <h3 className="text-base font-semibold">No Wi-Fi Networks Found Yet</h3>
          <p className="text-xs text-[var(--color-text-muted)] max-w-md mx-auto mt-1 leading-relaxed">
            {status.monitoringActive
              ? <>Scanning wireless channels on <span className="data-mono text-[var(--color-accent-blue)]">{status.interfaceName}</span>. Nearby routers and access points will appear here automatically.</>
              : 'Monitoring is currently in standby. Connect a monitor-mode Wi-Fi adapter to discover nearby access points and inspect their security.'}
          </p>
        </Card>
      ) : (
        <Card className="overflow-x-auto" hover={false} delay={0.05}>
          <table className="w-full text-xs sm:text-sm">
            <thead>
              <tr className="border-b border-[var(--color-border)] text-left text-[11px] text-[var(--color-text-secondary)] uppercase tracking-wide">
                <th className="px-2.5 py-2.5 font-medium">Network (SSID)</th>
                <th className="px-2.5 py-2.5 font-medium">BSSID</th>
                <th className="px-2 py-2.5 font-medium text-center">Ch</th>
                <th className="px-2.5 py-2.5 font-medium">Signal</th>
                <th className="px-2.5 py-2.5 font-medium hidden 2xl:table-cell">History</th>
                <th className="px-2.5 py-2.5 font-medium hidden lg:table-cell">Vendor</th>
                <th className="px-2.5 py-2.5 font-medium">Category</th>
                <th className="px-2.5 py-2.5 font-medium">Security</th>
                <th className="px-2.5 py-2.5 font-medium">Status</th>
                <th className="px-2.5 py-2.5 font-medium text-right hidden md:table-cell">Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-border-soft)]">
              {filtered.map((ap) => (
                <tr
                  key={ap.bssid}
                  onClick={() => setSelected(ap)}
                  className="hover:bg-white/[0.03] transition-colors cursor-pointer"
                >
                  <td className="px-2.5 py-2.5 font-medium text-[var(--color-text)] max-w-[130px] truncate" title={ap.ssid || '<Hidden SSID>'}>
                    {ap.ssid || <span className="italic text-[var(--color-text-muted)]">&lt;Hidden SSID&gt;</span>}
                  </td>
                  <td className="px-2.5 py-2.5 data-mono text-xs text-[var(--color-accent-blue)] whitespace-nowrap">{ap.bssid}</td>
                  <td className="px-2 py-2.5 data-mono text-xs text-center whitespace-nowrap">{ap.channel}</td>
                  <td className="px-2.5 py-2.5 whitespace-nowrap">
                    <div className="flex items-center gap-1.5">
                      <span className="data-mono text-xs">{ap.rssi} dBm</span>
                      <div className="hidden sm:flex items-end gap-[2px] h-3">
                        {[0, 1, 2, 3].map((i) => (
                          <span
                            key={i}
                            className={`w-[3px] rounded-sm ${i < rssiBars(ap.rssi) ? 'bg-[var(--color-accent-blue)]' : 'bg-[var(--color-border)]'}`}
                            style={{ height: `${(i + 1) * 3}px` }}
                          />
                        ))}
                      </div>
                    </div>
                  </td>
                  <td className="px-2.5 py-2.5 hidden 2xl:table-cell">
                    <RssiSparkline history={ap.rssiHistory} />
                  </td>
                  <td className="px-2.5 py-2.5 text-[var(--color-text-secondary)] text-xs max-w-[125px] truncate hidden lg:table-cell" title={ap.vendor || 'Unknown'}>
                    {ap.vendor || 'Unknown'}
                  </td>
                  <td className="px-2.5 py-2.5 whitespace-nowrap">
                    <CategoryBadge category={ap.category} />
                  </td>
                  <td className="px-2.5 py-2.5 text-xs text-[var(--color-text-secondary)] whitespace-nowrap data-mono" title={ap.encryption || 'OPEN'}>
                    {formatShortSecurity(ap.encryption)}
                  </td>
                  <td className="px-2.5 py-2.5 whitespace-nowrap">
                    <div className="flex items-center gap-1.5">
                      <StatusBadge status={ap.status || 'Normal'} />
                      {ap.isQuarantined && (
                        <span className="px-1.5 py-0.5 rounded text-[9px] data-mono font-semibold bg-red-500/15 text-red-300 border border-red-500/35">
                          QUARANTINED
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="px-2.5 py-2.5 data-mono text-xs text-right text-[var(--color-text-muted)] whitespace-nowrap hidden md:table-cell">
                    {ap.lastSeen}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}

      {selected && (
        <div
          className="fixed inset-0 bg-black/60 backdrop-blur-sm z-30 flex items-center justify-end"
          onClick={() => setSelected(null)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md h-full bg-[var(--color-bg-elevated)] border-l border-[var(--color-border)] p-6 overflow-y-auto"
          >
            <div className="flex items-start justify-between mb-6">
              <div>
                <p className="text-xs text-[var(--color-text-muted)] uppercase tracking-wide">Access Point Details</p>
                <h2 className="text-lg font-semibold mt-1">{selected.ssid || '<Hidden SSID>'}</h2>
              </div>
              <button
                onClick={() => setSelected(null)}
                className="w-8 h-8 rounded-lg flex items-center justify-center text-[var(--color-text-secondary)] hover:bg-white/5"
              >
                <X size={16} />
              </button>
            </div>

            <div className="mb-5 flex items-center gap-2 flex-wrap">
              <StatusBadge status={selected.status || 'Normal'} />
              {selected.isQuarantined && (
                <span className="text-[11px] data-mono px-2.5 py-0.5 rounded-full bg-red-500/15 text-red-300 border border-red-500/35">
                  Quarantined
                </span>
              )}
            </div>

            <div className="space-y-4">
              <DetailRow icon={Radio} label="BSSID" value={selected.bssid} mono />
              <DetailRow icon={SignalHigh} label="RSSI Signal" value={`${selected.rssi} dBm`} mono />
              <DetailRow icon={Shield} label="Vendor" value={selected.vendor || 'Unknown'} />
              <DetailRow icon={Radio} label="Channel" value={String(selected.channel)} mono />
              <DetailRow icon={Shield} label="Encryption" value={selected.encryption || 'OPEN'} />
              <DetailRow icon={Radio} label="First Seen" value={selected.firstSeen} mono />
              <DetailRow icon={Radio} label="Last Seen" value={selected.lastSeen} mono />
            </div>

            {selectedDossier && (
              <div className="mt-5 pt-4 border-t border-[var(--color-border-soft)]">
                <p className="text-[11px] font-medium text-[var(--color-text-secondary)] uppercase mb-2.5">
                  L2 Behavioral Forensics ({selectedDossier.state.replace('_', ' ')})
                </p>
                <ReconForensicsPanel dossier={selectedDossier} compact />
              </div>
            )}

            {/* Actions */}
            <div className="mt-6 pt-4 border-t border-[var(--color-border-soft)] space-y-2">
              <p className="text-[11px] font-medium text-[var(--color-text-secondary)] uppercase mb-2">
                Actions {!isAdmin && '(Admin role required)'}
              </p>
              <button
                type="button"
                disabled={!isAdmin || reconBusy || selected.channel <= 0}
                onClick={async () => {
                  setReconBusy(true);
                  try {
                    const out = await pinChannelRecon(selected.bssid, selected.channel);
                    toast.show(`Pinned sensor radio to CH ${out.channel} for 4s recon`, 'info');
                  } catch (err) {
                    toast.show(err instanceof Error ? err.message : 'Channel pin failed', 'error');
                  } finally {
                    setReconBusy(false);
                  }
                }}
                className="w-full h-[34px] rounded-lg text-xs font-medium border border-sky-500/35 text-sky-300 hover:bg-sky-500/10 flex items-center justify-center gap-2 transition-colors disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
              >
                <Radio size={12} /> Pin CH {selected.channel} &amp; Recon (4s)
              </button>
              <button
                type="button"
                disabled={!isAdmin || reconBusy}
                onClick={async () => {
                  setReconBusy(true);
                  try {
                    const res = await isolateToObservationBay(
                      selected.bssid,
                      selected.ssid || undefined,
                      'Isolated from Wi-Fi Networks inspector for L2 observation',
                    );
                    setReconByBssid((prev) => ({
                      ...prev,
                      [selected.bssid.toUpperCase()]: res.dossier,
                    }));
                    toast.show(
                      `Isolated ${selected.bssid} to Observation Bay (${res.clearedAlerts} alert(s) cleared)`,
                      'info',
                    );
                  } catch (err) {
                    toast.show(err instanceof Error ? err.message : 'Isolation failed', 'error');
                  } finally {
                    setReconBusy(false);
                  }
                }}
                className="w-full h-[34px] rounded-lg text-xs font-medium border border-amber-500/35 text-amber-300 hover:bg-amber-500/10 flex items-center justify-center gap-2 transition-colors disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
              >
                <Radar size={12} /> Isolate to Observation Bay
              </button>
              <button
                type="button"
                disabled={!isAdmin}
                onClick={async () => {
                  try {
                    const r = await fetch('/api/whitelist', {
                      method: 'POST',
                      headers: { 'Content-Type': 'application/json' },
                      body: JSON.stringify({ ssid: selected.ssid || '<hidden>', bssid: selected.bssid }),
                    });
                    const body = await r.json().catch(() => ({}));
                    if (!r.ok) {
                      toast.show(`Whitelist failed: ${body?.error?.message || body?.error || `HTTP ${r.status}`}`, 'error');
                      return;
                    }
                    toast.show(body.status === 'already_trusted' ? 'AP is already whitelisted' : `Trusted AP added: ${selected.bssid}`, 'success');
                    setSelected(null);
                  } catch {
                    toast.show('Sensor unreachable', 'error');
                  }
                }}
                className="w-full h-[34px] rounded-lg text-xs font-medium border border-green-500/35 text-green-400 hover:bg-green-500/10 flex items-center justify-center gap-2 transition-colors disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
              >
                <Shield size={12} /> Mark as Trusted (Whitelist)
              </button>
              <button
                type="button"
                disabled={!isAdmin}
                onClick={async () => {
                  try {
                    const url = selected.isQuarantined ? '/api/containment/release' : '/api/containment/block';
                    const payload = selected.isQuarantined
                      ? { mac: selected.bssid }
                      : { mac: selected.bssid, reason: `Manual block from Networks (${selected.ssid || 'Hidden'})`, source: 'networks', score: 90 };
                    const r = await fetch(url, {
                      method: 'POST',
                      headers: { 'Content-Type': 'application/json' },
                      body: JSON.stringify(payload),
                    });
                    const body = await r.json().catch(() => ({}));
                    if (!r.ok) {
                      toast.show(body?.error?.message || body?.error || 'Action failed', 'error');
                      return;
                    }
                    toast.show(
                      selected.isQuarantined ? `Released ${selected.bssid}` : `Quarantined ${selected.bssid}`,
                      selected.isQuarantined ? 'info' : 'warning'
                    );
                    setSelected(null);
                  } catch {
                    toast.show('Sensor unreachable', 'error');
                  }
                }}
                className="w-full h-[34px] rounded-lg text-xs font-medium border border-amber-500/35 text-amber-300 hover:bg-amber-500/10 flex items-center justify-center gap-2 transition-colors disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
              >
                <Shield size={12} /> {selected.isQuarantined ? 'Release Quarantine' : 'Quarantine Device'}
              </button>
              <button
                type="button"
                disabled={!isAdmin}
                onClick={async () => {
                  try {
                    const r = await fetch(`/api/intel/${selected.bssid.replace(/:/g, '-')}/blacklist`, {
                      method: 'POST',
                      headers: { 'Content-Type': 'application/json' },
                      body: JSON.stringify({ reason: 'Blacklisted from Network panel' }),
                    });
                    const body = await r.json().catch(() => ({}));
                    if (!r.ok) {
                      toast.show(`Blacklist failed: ${body?.error?.message || body?.error || `HTTP ${r.status}`}`, 'error');
                      return;
                    }
                    toast.show(`Device blacklisted: ${selected.bssid}`, 'warning');
                    setSelected(null);
                  } catch {
                    toast.show('Sensor unreachable', 'error');
                  }
                }}
                className="w-full h-[34px] rounded-lg text-xs font-medium border border-red-500/35 text-red-400 hover:bg-red-500/10 flex items-center justify-center gap-2 transition-colors disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
              >
                <X size={12} /> Mark as Threat (Blacklist)
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function DetailRow({ icon: Icon, label, value, mono }: { icon: typeof Radio; label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex items-center justify-between py-2 border-b border-[var(--color-border-soft)]">
      <div className="flex items-center gap-2 text-[var(--color-text-secondary)] text-sm">
        <Icon size={14} />
        {label}
      </div>
      <span className={`text-sm ${mono ? 'data-mono' : ''}`}>{value}</span>
    </div>
  );
}
