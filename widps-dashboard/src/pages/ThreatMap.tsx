import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ShieldAlert,
  Crosshair,
  Wifi,
  Clock,
  Gauge,
  Eye,
  EyeOff,
  Ban,
  Unlock,
  ShieldCheck,
  X,
  ExternalLink,
  Radar,
  Radio,
  CheckCircle2,
} from 'lucide-react';
import Card from '../components/common/Card';
import StatusBadge from '../components/common/StatusBadge';
import ReconForensicsPanel from '../components/common/ReconForensicsPanel';
import { ActionDialog } from '../components/common/ActionDialog';
import { useLiveAlerts, useScannedNetworks } from '../hooks/useLiveData';
import { useToastContext } from '../hooks/useToastContext';
import { ackAlert, setVerdict } from '../lib/alertsApi';
import {
  fetchReconDossiers,
  isolateToObservationBay,
  pinChannelRecon,
  resolveReconVerdict,
  previewActiveTest,
  approveActiveTest,
  denyActiveTest,
  describePlan,
  ACTIVE_TEST_LABELS,
  PROBE_READY_STATES,
  BAY_STATES,
  type ActiveTestId,
  type ApReconSnapshot,
  type ProbePlan,
} from '../lib/reconApi';
import { useSession } from '../components/auth/SessionContext';
import { useHashRoute } from '../hooks/useHashRoute';
import type { AlertItem, ThreatEvent } from '../types';

const MAC_ANY_RE = /\b([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\b/;
const MAC_EXACT_RE = /^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$/;

interface EnrichedThreat extends ThreatEvent {
  detail: string;
  vendor?: string;
  evidenceSummary?: string;
  detector?: string;
  verdict?: AlertItem['verdict'];
  acknowledged?: boolean;
  hasValidMac: boolean;
}

interface ThreatProfileSummary {
  bssid: string;
  ssid: string | null;
  score: number;
  attack_tactic?: string;
  correlation_active?: boolean;
  distinct_sources?: string[];
  evidence: { source: string; weight: number; description: string; timestamp: string }[];
  verdict: string;
}

interface ContainmentSnapshot {
  policy?: { mode?: string };
  quarantines?: { mac: string; active: boolean; mode: string; reason: string; remaining_secs: number }[];
}

function isActionableMac(mac: string): boolean {
  const upper = mac.trim().toUpperCase();
  return MAC_EXACT_RE.test(upper) && upper !== 'FF:FF:FF:FF:FF:FF' && upper !== '00:00:00:00:00:00';
}

function extractAttackerMac(a: AlertItem): string {
  if (a.bssid && isActionableMac(a.bssid)) return a.bssid.toUpperCase();
  const detail = a.detail ?? '';
  const explicit = detail.match(/(?:BSSID|MAC|SRC):\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})/i);
  if (explicit && isActionableMac(explicit[1])) return explicit[1].toUpperCase();
  const anyMac = detail.match(MAC_ANY_RE);
  if (anyMac && isActionableMac(anyMac[1])) return anyMac[1].toUpperCase();
  return 'Unknown MAC';
}

function inferAttackLabel(attackName: string): string | undefined {
  const title = attackName.toLowerCase();
  if (title.includes('deauth') || title.includes('sequence') || title.includes('spoof')) return 'Deauth_Flood';
  if (title.includes('evil twin') || title.includes('rogue') || title.includes('karma')) return 'Evil_Twin';
  if (title.includes('auth') || title.includes('assoc')) return 'Auth_Flood';
  if (title.includes('krack')) return 'Krack';
  if (title.includes('kr00k')) return 'Kr00k';
  return undefined;
}

function serverStatus(a: AlertItem, quarantined: boolean): ThreatEvent['status'] {
  if (quarantined || a.verdict === 'true_positive') return 'Mitigated';
  if (a.verdict === 'false_positive' || a.verdict === 'benign') return 'Ignored';
  return a.acknowledged ? 'Investigating' : 'Active';
}

async function readError(res: Response, fallback: string): Promise<string> {
  const body = await res.json().catch(() => null);
  return body?.error?.message || body?.error || fallback;
}

export default function ThreatMap() {
  const [, navigate] = useHashRoute();
  const alerts = useLiveAlerts();
  const networks = useScannedNetworks();
  const toast = useToastContext();
  const { session } = useSession() ?? {};
  const isAdmin = session?.role === 'admin';

  const [overrideStatuses, setOverrideStatuses] = useState<Record<string, ThreatEvent['status']>>({});
  const [quarantinedMacs, setQuarantinedMacs] = useState<Record<string, { mode: string; reason: string }>>({});
  const [containmentMode, setContainmentMode] = useState<string>('dry_run');
  const [profiles, setProfiles] = useState<Record<string, ThreatProfileSummary>>({});
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [showHistory, setShowHistory] = useState(false);
  const [activeTab, setActiveTab] = useState<'threats' | 'recon'>('threats');
  const [showPassiveDossiers, setShowPassiveDossiers] = useState(false);
  const [reconItems, setReconItems] = useState<ApReconSnapshot[]>([]);
  const [reconByBssid, setReconByBssid] = useState<Record<string, ApReconSnapshot>>({});
  const [reconBusyBssid, setReconBusyBssid] = useState<string | null>(null);
  const [activeDialog, setActiveDialog] = useState<{ bssid: string; test: ActiveTestId; plan: ProbePlan } | null>(null);

  const refreshSecurityState = useCallback(async () => {
    try {
      const [cRes, tRes, rRes] = await Promise.all([
        fetch('/api/containment', { signal: AbortSignal.timeout(4000) }),
        fetch('/api/threats', { signal: AbortSignal.timeout(4000) }),
        fetchReconDossiers().catch(() => null),
      ]);
      if (cRes.ok) {
        const cData = (await cRes.json()) as ContainmentSnapshot;
        if (cData.policy?.mode) setContainmentMode(cData.policy.mode);
        const map: Record<string, { mode: string; reason: string }> = {};
        for (const q of cData.quarantines ?? []) {
          if (q.active) map[q.mac.toUpperCase()] = { mode: q.mode, reason: q.reason };
        }
        setQuarantinedMacs(map);
      }
      if (tRes.ok) {
        const tList = (await tRes.json()) as ThreatProfileSummary[];
        if (Array.isArray(tList)) {
          const map: Record<string, ThreatProfileSummary> = {};
          for (const p of tList) map[p.bssid.toUpperCase()] = p;
          setProfiles(map);
        }
      }
      if (rRes && Array.isArray(rRes.items)) {
        setReconItems(rRes.items);
        const rMap: Record<string, ApReconSnapshot> = {};
        for (const item of rRes.items) rMap[item.bssid.toUpperCase()] = item;
        setReconByBssid(rMap);
      }
    } catch {
      /* Next poll cycle recovers transient network glitches */
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      if (!cancelled) await refreshSecurityState();
      if (!cancelled) setTimeout(poll, 4000);
    };
    poll();
    return () => { cancelled = true; };
  }, [refreshSecurityState]);

  const apByBssid = useMemo(() => {
    const map = new Map<string, (typeof networks)[number]>();
    for (const ap of networks) {
      map.set(ap.bssid.toUpperCase(), ap);
    }
    return map;
  }, [networks]);

  const threats: EnrichedThreat[] = useMemo(() => {
    const isPlaceholderSsid = (val?: string | null) =>
      !val || val === '<unknown>' || val === '<hidden>' || val === '<Hidden>' || val === '(Observed Network)';

    return alerts.map((a, i) => {
      const attackerMac = extractAttackerMac(a);
      const hasValidMac = isActionableMac(attackerMac);
      const scannedAp = hasValidMac ? apByBssid.get(attackerMac) : undefined;
      const profileSsid = hasValidMac ? profiles[attackerMac]?.ssid : undefined;
      const ssidMatch = a.detail?.match(/\bSSID:\s*['"]?([^|'\n"]+)/i);
      const parsedSsid = ssidMatch ? ssidMatch[1].trim() : undefined;
      const resolvedSsid =
        (!isPlaceholderSsid(scannedAp?.ssid) ? scannedAp?.ssid : undefined) ||
        (!isPlaceholderSsid(profileSsid) ? profileSsid ?? undefined : undefined) ||
        (!isPlaceholderSsid(parsedSsid) ? parsedSsid : undefined) ||
        (parsedSsid === '<hidden>' || scannedAp?.ssid === '<hidden>' ? '<Hidden SSID>' : '(Observed Network)');
      const vendor = scannedAp?.vendor && scannedAp.vendor !== 'Unknown' ? scannedAp.vendor : undefined;
      const chMatch = a.detail?.match(/\b(?:CH|channel):\s*(\d+)/i);
      const dstMatch = a.detail?.match(/\b(?:DST|Target):\s*([0-9A-Fa-f:]{17})/i);
      const evMatch = a.detail?.match(/Evidence:\s*\n?([^\n]+)/i);
      const quarantined = hasValidMac && Boolean(quarantinedMacs[attackerMac]);

      return {
        id: a.id || `th-${i}`,
        attackName: a.title,
        severity: a.severity,
        targetMac: dstMatch ? dstMatch[1].toUpperCase() : 'Broadcast / Clients',
        attackerMac,
        ssid: resolvedSsid,
        vendor,
        evidenceSummary: evMatch ? evMatch[1].trim() : undefined,
        channel: chMatch ? parseInt(chMatch[1], 10) : (scannedAp?.channel ?? 0),
        detectedAt: a.time,
        aiConfidencePct: a.severity === 'Critical' ? 96 : a.severity === 'High' ? 88 : 74,
        status: overrideStatuses[a.id] || serverStatus(a, quarantined),
        detail: a.detail,
        detector: a.detector,
        verdict: a.verdict,
        acknowledged: a.acknowledged,
        hasValidMac,
      };
    });
  }, [alerts, apByBssid, profiles, overrideStatuses, quarantinedMacs]);

  const isHistoricalOrDemo = (t: EnrichedThreat) =>
    t.detector === 'simulator' ||
    t.attackName.includes('(Simulated)') ||
    Boolean(t.acknowledged) ||
    t.status === 'Ignored';

  const openThreatCount = useMemo(
    () => threats.filter((t) => !isHistoricalOrDemo(t)).length,
    [threats],
  );

  const filteredThreats = useMemo(() => {
    let result = showHistory ? threats : threats.filter((t) => !isHistoricalOrDemo(t));
    if (severityFilter !== 'all') {
      result = result.filter((t) => t.severity === severityFilter);
    }
    if (search.trim()) {
      const q = search.toLowerCase();
      result = result.filter(
        (t) =>
          t.attackName.toLowerCase().includes(q) ||
          t.attackerMac.toLowerCase().includes(q) ||
          t.ssid.toLowerCase().includes(q) ||
          (t.vendor && t.vendor.toLowerCase().includes(q)) ||
          t.detail.toLowerCase().includes(q),
      );
    }
    return result;
  }, [threats, showHistory, severityFilter, search]);

  const inspectedThreat = useMemo(
    () => threats.find((t) => t.id === selectedId) ?? null,
    [threats, selectedId],
  );

  const investigateThreat = async (threat: EnrichedThreat) => {
    setSelectedId(threat.id);
    if (threat.acknowledged) return;

    const alertId = Number(threat.id);
    if (!Number.isInteger(alertId) || alertId <= 0) return;

    setBusyId(threat.id);
    try {
      const res = await ackAlert(alertId);
      if (res.ok) {
        setOverrideStatuses((prev) => ({ ...prev, [threat.id]: 'Investigating' }));
      } else {
        toast.show(`Acknowledge failed: ${res.error}`, 'error');
      }
    } finally {
      setBusyId(null);
    }
  };

  const confirmAttack = async (threat: EnrichedThreat) => {
    const alertId = Number(threat.id);
    if (!Number.isInteger(alertId) || alertId <= 0) {
      toast.show('Alert has no persisted database id yet; retry after refresh', 'error');
      return;
    }

    const label = inferAttackLabel(threat.attackName);
    setBusyId(threat.id);
    try {
      const res = await setVerdict(alertId, 'true_positive', label);
      if (!res.ok) {
        toast.show(`Confirm failed: ${res.error}`, 'error');
        return;
      }
      await ackAlert(alertId);

      let intelMsg = '';
      if (threat.hasValidMac) {
        const intelRes = await fetch(`/api/intel/${encodeURIComponent(threat.attackerMac)}/blacklist`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ reason: `Confirmed ${threat.attackName}` }),
        });
        if (intelRes.ok) intelMsg = ` + blacklisted ${threat.attackerMac} in Threat Intel`;
      }

      setOverrideStatuses((prev) => ({ ...prev, [threat.id]: 'Mitigated' }));
      toast.show(`Confirmed true positive${label ? ` (${label})` : ''}${intelMsg}`, 'success');
      await refreshSecurityState();
    } finally {
      setBusyId(null);
    }
  };

  const ignoreThreat = async (threat: EnrichedThreat) => {
    const alertId = Number(threat.id);
    if (!Number.isInteger(alertId) || alertId <= 0) {
      toast.show('Alert has no persisted database id yet; retry after refresh', 'error');
      return;
    }

    setBusyId(threat.id);
    try {
      const res = await setVerdict(alertId, 'false_positive');
      if (!res.ok) {
        toast.show(`Update failed: ${res.error}`, 'error');
        return;
      }
      await ackAlert(alertId);
      setOverrideStatuses((prev) => {
        const next = { ...prev, [threat.id]: 'Ignored' as const };
        if (threat.hasValidMac) {
          for (const t of threats) {
            if (t.attackerMac === threat.attackerMac && t.attackName === threat.attackName) {
              next[t.id] = 'Ignored';
            }
          }
        }
        return next;
      });
      toast.show(
        threat.hasValidMac
          ? `Ignored ${threat.attackerMac} for 30m and cleared matching active alerts`
          : 'Marked as false positive and acknowledged',
        'success',
      );
      await refreshSecurityState();
    } finally {
      setBusyId(null);
    }
  };

  const blockOrReleaseThreat = async (threat: EnrichedThreat) => {
    if (!threat.hasValidMac) {
      setSelectedId(threat.id);
      toast.show('No attacker MAC could be resolved from this alert for quarantine', 'warning');
      return;
    }

    const isQuarantined = Boolean(quarantinedMacs[threat.attackerMac]);
    setBusyId(threat.id);
    try {
      if (isQuarantined) {
        const res = await fetch('/api/containment/release', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mac: threat.attackerMac }),
        });
        if (!res.ok) {
          toast.show(await readError(res, 'Release quarantine failed'), 'error');
          return;
        }
        toast.show(`Released quarantine for ${threat.attackerMac}`, 'info');
        setOverrideStatuses((prev) => ({ ...prev, [threat.id]: 'Investigating' }));
      } else {
        const res = await fetch('/api/containment/block', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mac: threat.attackerMac,
            reason: threat.attackName.slice(0, 200),
            source: 'threat_map',
            score: threat.aiConfidencePct,
          }),
        });
        if (!res.ok) {
          toast.show(await readError(res, 'Quarantine failed'), 'error');
          return;
        }
        const out = await res.json().catch(() => ({}));
        const alertId = Number(threat.id);
        if (Number.isInteger(alertId) && alertId > 0) {
          await setVerdict(alertId, 'true_positive', inferAttackLabel(threat.attackName));
          await ackAlert(alertId);
        }
        setOverrideStatuses((prev) => ({ ...prev, [threat.id]: 'Mitigated' }));
        toast.show(`Quarantined ${threat.attackerMac} (${out.mode || containmentMode})`, 'warning');
      }
      await refreshSecurityState();
    } finally {
      setBusyId(null);
    }
  };

  const inspectedProfile = inspectedThreat?.hasValidMac ? profiles[inspectedThreat.attackerMac] : undefined;
  const inspectedQuarantine = inspectedThreat?.hasValidMac ? quarantinedMacs[inspectedThreat.attackerMac] : undefined;
  const inspectedDossier = inspectedThreat?.hasValidMac ? reconByBssid[inspectedThreat.attackerMac] : undefined;

  const observingReconCount = useMemo(
    () => reconItems.filter((r) => BAY_STATES.includes(r.state)).length,
    [reconItems],
  );

  const visibleReconItems = useMemo(() => {
    const q = search.trim().toLowerCase();
    return reconItems.filter((item) => {
      if (!showPassiveDossiers && item.state === 'passive') return false;
      if (!q) return true;
      return (
        item.bssid.toLowerCase().includes(q) ||
        item.ssid.toLowerCase().includes(q) ||
        item.vendor.toLowerCase().includes(q) ||
        item.activitySummary.toLowerCase().includes(q)
      );
    });
  }, [reconItems, showPassiveDossiers, search]);

  const isolateThreatToBay = async (threat: EnrichedThreat) => {
    if (!threat.hasValidMac) {
      toast.show('No actionable BSSID/MAC resolved on this alert to isolate', 'warning');
      return;
    }
    setBusyId(threat.id);
    try {
      const res = await isolateToObservationBay(
        threat.attackerMac,
        threat.ssid !== '(Observed Network)' ? threat.ssid : undefined,
        `SOC isolated from "${threat.attackName}" for live L2 behavior recon`,
      );
      setOverrideStatuses((prev) => {
        const next = { ...prev };
        for (const t of threats) {
          if (t.attackerMac === threat.attackerMac) next[t.id] = 'Investigating';
        }
        return next;
      });
      toast.show(
        `Moved ${threat.attackerMac} to Observation Bay (${res.clearedAlerts} alert(s) cleared for recon)`,
        'info',
      );
      setActiveTab('recon');
      await refreshSecurityState();
    } catch (err) {
      toast.show(err instanceof Error ? err.message : 'Isolation failed', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handlePinChannel = async (bssid: string, channel?: number) => {
    setReconBusyBssid(bssid);
    try {
      const out = await pinChannelRecon(bssid, channel);
      toast.show(`Monitor radio pinned to CH ${out.channel} for 4s recon dwell`, 'info');
      await refreshSecurityState();
    } catch (err) {
      toast.show(err instanceof Error ? err.message : 'Channel pin failed', 'error');
    } finally {
      setReconBusyBssid(null);
    }
  };

  const handleReconVerdict = async (bssid: string, action: 'clear' | 'promote') => {
    setReconBusyBssid(bssid);
    try {
      await resolveReconVerdict(
        bssid,
        action,
        action === 'clear' ? 'Cleared as benign after L2 observation' : 'Confirmed threat via L2 recon forensics',
      );
      toast.show(
        action === 'clear' ? `Cleared ${bssid} as benign` : `Confirmed ${bssid} as Verified Threat`,
        action === 'clear' ? 'success' : 'warning',
      );
      await refreshSecurityState();
    } catch (err) {
      toast.show(err instanceof Error ? err.message : 'Recon verdict failed', 'error');
    } finally {
      setReconBusyBssid(null);
    }
  };

  const openActiveTest = async (bssid: string, test: ActiveTestId) => {
    setReconBusyBssid(bssid);
    try {
      const preview = await previewActiveTest(bssid, test);
      if (!preview.allowed || !preview.plan) {
        toast.show(`${ACTIVE_TEST_LABELS[test]} not allowed: ${preview.detail || preview.reason || 'policy denied'}`, 'warning');
        return;
      }
      setActiveDialog({ bssid, test, plan: preview.plan });
    } catch (err) {
      toast.show(err instanceof Error ? err.message : 'Active test preview failed', 'error');
    } finally {
      setReconBusyBssid(null);
    }
  };

  const resolveActiveTest = async (approve: boolean) => {
    if (!activeDialog) return;
    const { bssid, test } = activeDialog;
    setReconBusyBssid(bssid);
    try {
      if (approve) {
        const out = await approveActiveTest(bssid, test);
        if (out.result.decision === 'dry_run_logged') toast.show(`Dry run logged for ${bssid}: ${out.result.plan.frameCount} frame(s) planned, nothing transmitted`, 'info');
        else toast.show(`${ACTIVE_TEST_LABELS[test]} denied: ${out.result.detail}`, 'warning');
      } else {
        await denyActiveTest(bssid, test, 'Denied by SOC analyst in approval dialog');
        toast.show(`${ACTIVE_TEST_LABELS[test]} denied for ${bssid}`, 'info');
      }
      await refreshSecurityState();
    } catch (err) {
      toast.show(err instanceof Error ? err.message : 'Active test request failed', 'error');
    } finally {
      setActiveDialog(null);
      setReconBusyBssid(null);
    }
  };

  return (
    <div className="space-y-6">
      <ActionDialog
        open={activeDialog !== null}
        title={activeDialog ? `Approve ${ACTIVE_TEST_LABELS[activeDialog.test]}?` : ''}
        description={activeDialog ? `${activeDialog.bssid}. ${describePlan(activeDialog.plan)}` : ''}
        confirmLabel="Approve"
        cancelLabel="Deny"
        busy={activeDialog !== null && reconBusyBssid === activeDialog.bssid}
        onCancel={() => resolveActiveTest(false)}
        onConfirm={() => resolveActiveTest(true)}
      />
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <h1 className="text-xl font-semibold">
              {activeTab === 'threats'
                ? `Active Threats${filteredThreats.length > 0 ? ` (${filteredThreats.length})` : ''}`
                : `Observation & Recon Bay (${observingReconCount})`}
            </h1>
            <span
              className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium border ${
                containmentMode === 'enforce'
                  ? 'bg-red-500/12 text-red-300 border-red-500/35'
                  : 'bg-sky-500/12 text-sky-300 border-sky-500/30'
              }`}
            >
              {containmentMode === 'enforce' ? 'Auto-Block Active' : 'Alert-Only Mode'}
            </span>
          </div>
          <p className="text-sm text-[var(--color-text-secondary)] mt-1">
            {activeTab === 'threats'
              ? 'Review suspicious Wi-Fi activity, isolate uncertain APs for passive L2 forensics, or quarantine verified attacks.'
              : 'Isolated AP watchbay: inspect real-time TSF uptime, PMF policy, deauth reasons, EAPOL exchanges, CSA/NAV injections, and LAN ARP correlation.'}
          </p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <div className="inline-flex rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-0.5">
            <button
              type="button"
              onClick={() => setActiveTab('threats')}
              className={`h-[26px] px-2.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                activeTab === 'threats'
                  ? 'bg-[var(--color-accent-blue)] text-white'
                  : 'text-[var(--color-text-secondary)] hover:text-[var(--color-text)]'
              }`}
            >
              Threats ({openThreatCount})
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('recon')}
              className={`h-[26px] px-2.5 rounded-md text-xs font-medium transition-colors flex items-center gap-1.5 cursor-pointer ${
                activeTab === 'recon'
                  ? 'bg-amber-500/85 text-black font-semibold'
                  : 'text-[var(--color-text-secondary)] hover:text-[var(--color-text)]'
              }`}
            >
              <Radar size={12} /> Recon Bay ({observingReconCount})
            </button>
          </div>
          <div className="flex items-center gap-2 h-[30px] px-2.5 rounded-lg bg-[var(--color-card)] border border-[var(--color-border)] w-full sm:w-44">
            <Crosshair size={12} className="text-[var(--color-text-muted)] shrink-0" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search BSSID, SSID..."
              className="bg-transparent text-xs outline-none w-full placeholder:text-[var(--color-text-muted)]"
            />
          </div>
          {activeTab === 'threats' ? (
            <>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="h-[30px] px-2 rounded-lg text-xs bg-[var(--color-card)] border border-[var(--color-border)] text-[var(--color-text-secondary)]"
              >
                <option value="all">All Severity</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
              </select>
              <button
                type="button"
                onClick={() => setShowHistory((v) => !v)}
                className={`h-[30px] px-2.5 rounded-lg text-xs font-medium border transition-colors cursor-pointer ${
                  showHistory
                    ? 'bg-sky-500/15 border-sky-400/45 text-sky-300'
                    : 'bg-[var(--color-card)] border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)]'
                }`}
              >
                {showHistory ? `Showing All (${threats.length})` : `Active Only (${openThreatCount})`}
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={() => setShowPassiveDossiers((v) => !v)}
              className={`h-[30px] px-2.5 rounded-lg text-xs font-medium border transition-colors cursor-pointer ${
                showPassiveDossiers
                  ? 'bg-sky-500/15 border-sky-400/45 text-sky-300'
                  : 'bg-[var(--color-card)] border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)]'
              }`}
            >
              {showPassiveDossiers ? `Showing All APs (${reconItems.length})` : `Isolated / Flagged Only`}
            </button>
          )}
        </div>
      </div>

      {activeTab === 'recon' ? (
        visibleReconItems.length === 0 ? (
          <Card className="p-12 text-center" hover={false}>
            <Radar size={36} className="mx-auto text-amber-400 mb-3 opacity-80" />
            <h3 className="text-base font-semibold">Observation &amp; Recon Bay Empty</h3>
            <p className="text-xs text-[var(--color-text-muted)] max-w-md mx-auto mt-1 leading-relaxed">
              Click <strong>Isolate &amp; Recon</strong> on any Active Threat or Wi-Fi Network AP to silence speculative scoring and observe its real 802.11 L2 behavior (TSF, PMF, deauths, EAPOL, CSA/NAV, LAN ARP).
            </p>
            {reconItems.length > 0 && !showPassiveDossiers && (
              <button
                type="button"
                onClick={() => setShowPassiveDossiers(true)}
                className="mt-4 h-8 px-3.5 rounded-lg text-xs font-medium border border-[var(--color-border)] bg-[var(--color-bg)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)] cursor-pointer"
              >
                Inspect {reconItems.length} Passively Tracked AP Dossier(s)
              </button>
            )}
          </Card>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {visibleReconItems.map((d) => {
              const busy = reconBusyBssid === d.bssid;
              const stateBadge =
                d.state === 'observing'
                  ? 'bg-amber-500/15 text-amber-300 border-amber-500/35'
                  : d.state === 'probing'
                    ? 'bg-sky-500/12 text-sky-300 border-sky-500/30'
                    : d.state === 'verified_threat'
                    ? 'bg-red-500/15 text-red-300 border-red-500/35'
                    : d.state === 'cleared'
                      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                      : 'bg-slate-500/15 text-slate-300 border-slate-500/30';
              return (
                <Card key={d.bssid} className="p-5 border-[var(--color-border)]" delay={0}>
                  <div className="flex items-start justify-between gap-3 mb-3">
                    <div>
                      <div className="flex items-center gap-2 flex-wrap">
                        <h3 className="text-sm font-semibold">{d.ssid || '<Hidden SSID>'}</h3>
                        <span className={`px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase border ${stateBadge}`}>
                          {String(d.state ?? 'unknown').replace('_', ' ')}
                        </span>
                      </div>
                      <p className="text-xs text-[var(--color-text-muted)] data-mono mt-1">
                        {d.bssid} · {d.vendor || 'Unknown'} · CH {d.channel || '—'} · {d.rssi} dBm · {d.lastSeenSecsAgo}s ago
                      </p>
                      {d.note && (
                        <p className="text-[11px] text-amber-300/90 mt-1">{d.note}</p>
                      )}
                    </div>
                  </div>

                  <ReconForensicsPanel dossier={d} />

                  {isAdmin && (
                    <div className="flex items-center gap-2 pt-3 mt-3 border-t border-[var(--color-border-soft)] flex-wrap">
                      <ActionButton
                        icon={Radio}
                        label={d.pinnedUntilMs > Date.now() ? 'Pinned (4s)...' : `Pin CH ${d.channel || '?'} (4s)`}
                        onClick={() => handlePinChannel(d.bssid, d.channel)}
                        active={d.pinnedUntilMs > Date.now()}
                        disabled={busy || d.channel <= 0}
                      />
                      <ActionButton
                        icon={Crosshair}
                        label="Karma Probe"
                        onClick={() => openActiveTest(d.bssid, 'karma_probe')}
                        disabled={busy || !PROBE_READY_STATES.includes(d.state)}
                      />
                      <ActionButton
                        icon={Radar}
                        label="IE Consistency"
                        onClick={() => openActiveTest(d.bssid, 'probe_consistency')}
                        disabled={busy || !PROBE_READY_STATES.includes(d.state)}
                      />
                      <ActionButton
                        icon={CheckCircle2}
                        label="Clear (Benign)"
                        onClick={() => handleReconVerdict(d.bssid, 'clear')}
                        active={d.state === 'cleared'}
                        disabled={busy}
                      />
                      <ActionButton
                        icon={ShieldAlert}
                        label="Confirm Threat"
                        onClick={() => handleReconVerdict(d.bssid, 'promote')}
                        danger
                        active={d.state === 'verified_threat'}
                        disabled={busy}
                      />
                    </div>
                  )}
                </Card>
              );
            })}
          </div>
        )
      ) : filteredThreats.length === 0 ? (
        <Card className="p-12 text-center" hover={false}>
          <ShieldCheck size={36} className="mx-auto text-[var(--color-accent-green)] mb-3 opacity-80" />
          <h3 className="text-base font-semibold">No Active Threats</h3>
          <p className="text-xs text-[var(--color-text-muted)] max-w-md mx-auto mt-1 leading-relaxed">
            {search || severityFilter !== 'all'
              ? 'No threats match your current filters.'
              : threats.length > 0 && !showHistory
                ? `No open live threats. ${threats.length} acknowledged or demo record(s) are in history.`
                : 'Monitoring is clean. New threats will appear here immediately when detected.'}
          </p>
          {!showHistory && threats.length > 0 && (
            <button
              type="button"
              onClick={() => setShowHistory(true)}
              className="mt-4 h-8 px-3.5 rounded-lg text-xs font-medium border border-[var(--color-border)] bg-[var(--color-bg)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)] cursor-pointer"
            >
              Show {threats.length} Historical / Demo Records
            </button>
          )}
        </Card>
      ) : (
        <>
          <Card className="p-3 overflow-x-auto" delay={0.03}>
            <div className="flex items-center gap-1 min-w-max">
              {filteredThreats.slice(0, 20).map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setSelectedId(t.id)}
                  className={`flex flex-col items-center gap-1 min-w-[42px] px-1 py-0.5 rounded transition-colors ${
                    selectedId === t.id ? 'bg-[var(--color-accent-blue)]/15' : 'hover:bg-[var(--color-bg)]'
                  }`}
                  title={`${t.detectedAt} - ${t.attackName} (${t.attackerMac})`}
                >
                  <span
                    className={`w-3 h-3 rounded-full shrink-0 ${
                      t.severity === 'Critical' ? 'bg-red-500' : t.severity === 'High' ? 'bg-orange-500' : 'bg-yellow-500'
                    }`}
                  />
                  <span className="text-[8px] text-[var(--color-text-muted)] data-mono">{t.detectedAt.split(' ').pop()?.slice(0, 5)}</span>
                </button>
              ))}
              {filteredThreats.length > 20 && <span className="text-[9px] text-[var(--color-text-muted)] ml-2">+{filteredThreats.length - 20} more</span>}
            </div>
          </Card>

          {inspectedThreat && (
            <Card className="p-5 border-[var(--color-accent-blue)]/40" delay={0}>
              <div className="flex items-start justify-between gap-3 mb-3">
                <div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <h3 className="text-sm font-semibold">Investigation: {inspectedThreat.attackName}</h3>
                    <StatusBadge status={inspectedThreat.severity} />
                    {inspectedQuarantine && (
                      <span className="px-2 py-0.5 rounded text-[10px] font-semibold data-mono bg-red-500/15 text-red-400 border border-red-500/30">
                        QUARANTINED ({inspectedQuarantine.mode})
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-[var(--color-text-muted)] mt-1 data-mono">
                    Network: {inspectedThreat.ssid}{inspectedThreat.vendor ? ` (${inspectedThreat.vendor})` : ''} • Attacker: {inspectedThreat.attackerMac} • Detector: {inspectedThreat.detector || 'engine'} • Verdict: {inspectedThreat.verdict || 'pending'}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedId(null)}
                  className="p-1 rounded text-[var(--color-text-muted)] hover:text-[var(--color-text)]"
                  aria-label="Close investigation panel"
                >
                  <X size={16} />
                </button>
              </div>

              <p className="text-xs text-[var(--color-text-secondary)] bg-[var(--color-bg)] border border-[var(--color-border-soft)] rounded p-3 mb-3 leading-relaxed">
                {inspectedThreat.detail}
              </p>

              {inspectedProfile && (
                <div className="mb-3 space-y-2">
                  <div className="flex flex-wrap items-center gap-3 text-xs data-mono">
                    <span>Composite Threat Score: <strong>{inspectedProfile.score.toFixed(0)}/100</strong></span>
                    {inspectedProfile.attack_tactic && <span className="text-[var(--color-accent-blue)]">{inspectedProfile.attack_tactic}</span>}
                    {inspectedProfile.correlation_active && <span className="text-amber-400">Multi-source correlation active</span>}
                  </div>
                  {inspectedProfile.evidence.length > 0 && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      {inspectedProfile.evidence.slice(-4).map((ev, idx) => (
                        <div key={idx} className="text-[11px] px-2.5 py-1.5 rounded bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
                          <span className="data-mono text-[var(--color-accent-blue)]">[{ev.source} +{ev.weight.toFixed(0)}]</span>{' '}
                          <span className="text-[var(--color-text-secondary)]">{ev.description}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {inspectedDossier && (
                <div className="mb-3 pt-2 border-t border-[var(--color-border-soft)]">
                  <div className="text-[11px] font-medium text-[var(--color-text-secondary)] uppercase mb-2">
                    Live L2 Behavioral Forensics
                  </div>
                  <ReconForensicsPanel dossier={inspectedDossier} />
                </div>
              )}

              <div className="flex items-center gap-2 flex-wrap text-xs">
                <button
                  type="button"
                  onClick={() => navigate('intel')}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)]"
                >
                  <ExternalLink size={12} /> Open Threat Intel
                </button>
                <button
                  type="button"
                  onClick={() => navigate('scoring')}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)]"
                >
                  <ExternalLink size={12} /> Open Threat Scores
                </button>
                <button
                  type="button"
                  onClick={() => navigate('ai')}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)]"
                >
                  <ExternalLink size={12} /> Open AI &amp; False-Positive Controls
                </button>
              </div>
            </Card>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {filteredThreats.slice(0, 50).map((t, i) => {
              const isQuarantined = t.hasValidMac && Boolean(quarantinedMacs[t.attackerMac]);
              const isBusy = busyId === t.id;
              return (
                <Card key={t.id} className="p-5" delay={0.03 * i}>
                  <div className="flex items-start justify-between mb-4">
                    <div className="flex items-center gap-2.5">
                      <div className="w-9 h-9 rounded-lg bg-[var(--color-accent-danger)]/10 flex items-center justify-center">
                        <ShieldAlert size={17} className="text-[var(--color-accent-danger)]" />
                      </div>
                      <div>
                        <h3 className="text-sm font-semibold">{t.attackName}</h3>
                        <div className="flex items-center gap-2 flex-wrap">
                          <p className="text-xs text-[var(--color-accent-blue)] font-medium">
                            {t.ssid}
                            {t.vendor ? <span className="text-[var(--color-text-muted)] font-normal"> · {t.vendor}</span> : null}
                          </p>
                          {isQuarantined && (
                            <span className="px-1.5 py-0.5 rounded text-[9px] font-semibold data-mono bg-red-500/15 text-red-400 border border-red-500/30">
                              QUARANTINED
                            </span>
                          )}
                        </div>
                        {t.evidenceSummary && (
                          <p className="text-[11px] text-[var(--color-text-muted)] mt-0.5 line-clamp-1">{t.evidenceSummary}</p>
                        )}
                      </div>
                    </div>
                    <StatusBadge status={t.severity} />
                  </div>

                  <div className="grid grid-cols-2 gap-3 text-sm mb-4">
                    <InfoRow icon={Crosshair} label="Target MAC" value={t.targetMac} mono />
                    <InfoRow icon={Crosshair} label="Attacker BSSID" value={t.attackerMac} mono />
                    <InfoRow icon={Wifi} label="Channel" value={t.channel > 0 ? String(t.channel) : '—'} mono />
                    <InfoRow icon={Clock} label="Detected At" value={t.detectedAt} mono />
                    <InfoRow icon={Gauge} label="Severity Score" value={`${t.aiConfidencePct}%`} mono />
                    <InfoRow icon={ShieldAlert} label="Status" value="" custom={<StatusBadge status={t.status} />} />
                  </div>

                  {isAdmin ? (
                    <div className="flex items-center gap-2 pt-3 border-t border-[var(--color-border-soft)] flex-wrap">
                      <ActionButton
                        icon={Eye}
                        label="Investigate"
                        onClick={() => investigateThreat(t)}
                        active={selectedId === t.id || t.status === 'Investigating'}
                        disabled={isBusy}
                      />
                      <ActionButton
                        icon={Radar}
                        label="Isolate & Recon"
                        onClick={() => isolateThreatToBay(t)}
                        active={Boolean(reconByBssid[t.attackerMac]?.state === 'observing')}
                        disabled={isBusy || !t.hasValidMac}
                      />
                      <ActionButton
                        icon={ShieldCheck}
                        label="Confirm Attack"
                        onClick={() => confirmAttack(t)}
                        active={t.verdict === 'true_positive'}
                        disabled={isBusy}
                      />
                      <ActionButton
                        icon={EyeOff}
                        label="Ignore"
                        onClick={() => ignoreThreat(t)}
                        active={t.status === 'Ignored'}
                        disabled={isBusy}
                      />
                      <ActionButton
                        icon={isQuarantined ? Unlock : Ban}
                        label={isQuarantined ? 'Release' : 'Quarantine'}
                        onClick={() => blockOrReleaseThreat(t)}
                        active={isQuarantined}
                        danger={!isQuarantined}
                        disabled={isBusy}
                      />
                    </div>
                  ) : (
                    <div className="flex items-center justify-between gap-2 pt-3 border-t border-[var(--color-border-soft)]">
                      <p className="text-[11px] text-[var(--color-text-muted)]">
                        Admin sign-in required for containment or verdicts.
                      </p>
                      <button
                        type="button"
                        onClick={() => setSelectedId(t.id)}
                        className="text-xs text-[var(--color-accent-blue)] hover:underline"
                      >
                        Inspect details
                      </button>
                    </div>
                  )}
                </Card>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}

function InfoRow({
  icon: Icon,
  label,
  value,
  mono,
  custom,
}: {
  icon: typeof Crosshair;
  label: string;
  value: string;
  mono?: boolean;
  custom?: React.ReactNode;
}) {
  return (
    <div>
      <div className="flex items-center gap-1.5 text-[var(--color-text-muted)] text-xs mb-1">
        <Icon size={12} />
        {label}
      </div>
      {custom ?? <span className={mono ? 'data-mono text-xs' : 'text-xs'}>{value}</span>}
    </div>
  );
}

function ActionButton({
  icon: Icon,
  label,
  onClick,
  active,
  danger,
  disabled,
}: {
  icon: typeof Eye;
  label: string;
  onClick: () => void;
  active?: boolean;
  danger?: boolean;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onClick}
      className={`flex-1 flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium transition-colors disabled:opacity-45 disabled:cursor-not-allowed focus-visible:outline focus-visible:outline-2 focus-visible:outline-[var(--color-accent-blue)] ${
        active
          ? danger
            ? 'bg-[var(--color-accent-danger)] text-white'
            : 'bg-[var(--color-accent-blue)] text-white'
          : danger
            ? 'bg-[var(--color-accent-danger)]/15 border border-[var(--color-accent-danger)]/35 text-[var(--color-accent-danger)] hover:bg-[var(--color-accent-danger)]/25'
            : 'bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)] hover:border-[var(--color-border-soft)]'
      }`}
    >
      <Icon size={13} />
      {label}
    </button>
  );
}
