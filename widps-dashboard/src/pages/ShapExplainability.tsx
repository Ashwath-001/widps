import { useState, useEffect } from 'react';
import {
  BrainCircuit,
  Layers,
  ArrowUp,
  ArrowDown,
  Info,
  Eye,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Code2,
  ArrowRight,
} from 'lucide-react';
import Card from '../components/common/Card';

interface ShapFeature {
  feature: string;
  readable?: string;
  shap_value: number;
  feature_value: number;
  contribution_pct: number;
  direction: 'supports' | 'opposes' | 'attack' | 'normal';
}

interface ExplanationV1 {
  id: number;
  time: string;
  label: string;
  confidence: number;
  prediction_id: number | null;
  bssid: string | null;
  base_value: number | null;
  explain_ms: number | null;
  model_dir: string | null;
  top_features: ShapFeature[];
}

interface ShapRecord {
  timestamp: string;
  prediction_label: string;
  confidence: number;
  top_features: string;
  shap_values: string;
}

interface ParsedShap {
  id?: number;
  timestamp: string;
  label: string;
  confidence: number;
  bssid?: string | null;
  baseValue?: number | null;
  explainMs?: number | null;
  modelDir?: string | null;
  features: ShapFeature[];
}

function isSupportingDirection(direction: ShapFeature['direction']): boolean {
  return direction === 'supports' || direction === 'attack';
}

interface FeatureTranslation {
  title: string;
  summary: string;
  baseline: string;
  decodedValue: string;
  decodedToken?: string;
}

function navigateTo(path: string) {
  window.history.pushState(null, '', path);
  window.dispatchEvent(new PopStateEvent('popstate'));
}

const FRAME_SUBTYPES: Record<string, Record<string, string>> = {
  '0': {
    '0': 'Association Request',
    '1': 'Association Response',
    '4': 'Probe Request',
    '5': 'Probe Response',
    '8': 'AP Beacon',
    '10': 'Disassociation',
    '11': 'Authentication',
    '12': 'Deauthentication',
    '13': 'Action Frame',
  },
  '1': {
    '9': 'Block Ack',
    '11': 'RTS Control',
    '12': 'CTS Control',
    '13': 'ACK Control',
  },
  '2': {
    '0': 'Standard Data',
    '4': 'Null Data',
    '8': 'QoS Data',
  },
};

function decodeTfidfToken(raw: string): { title: string; summary: string; tokenDesc: string } | null {
  const match = raw.match(/tfidf_t(\d+)s(\d+)(?:_b(\d+))?(?:_r(\d+))?(?:_p(\d+))?(?:_rt(\d+))?(?:_d(\d+))?/i);
  if (!match) return null;
  const [, fType, fSub, bcast, reasonFlag, prot, retry, ds] = match;
  const typeLabel = fType === '0' ? 'Management' : fType === '1' ? 'Control' : 'Data';
  const subLabel = FRAME_SUBTYPES[fType]?.[fSub] ?? `Subtype ${fSub}`;
  const isBroadcast = bcast === '1';
  const isProtected = prot === '1';
  const isRetry = retry === '1' || reasonFlag === '1';

  const parts = [
    `${typeLabel} (${subLabel})`,
    isBroadcast ? 'Broadcast FF:FF:FF:FF:FF:FF' : bcast === '0' ? 'Targeted Unicast' : null,
    isProtected ? 'Encrypted/Protected' : prot === '0' ? 'Unencrypted (no PMF)' : null,
    isRetry ? 'Retry/Anomaly flag set' : null,
    ds === '1' ? 'DS-routed' : null,
  ].filter(Boolean);

  const shortTitle = `${isBroadcast ? 'Broadcast ' : ''}${!isProtected && prot === '0' ? 'Unprotected ' : ''}${subLabel} Token`;
  return {
    title: shortTitle,
    summary: `Recurring 802.11 packet signature decoded as: ${parts.join(' · ')}. Attack tools emit bursts of these identical raw frame headers.`,
    tokenDesc: parts.join(' | '),
  };
}

function translateFeature(feature: string, val: number): FeatureTranslation {
  const decoded = decodeTfidfToken(feature);
  if (decoded) {
    return {
      title: decoded.title,
      summary: decoded.summary,
      baseline: 'Normal baseline: < 0.05 TF-IDF weight',
      decodedValue: `${(val * 100).toFixed(0)}% window density`,
      decodedToken: decoded.tokenDesc,
    };
  }

  const map: Record<string, (v: number) => FeatureTranslation> = {
    deauth_disassoc_ratio: (v) => ({
      title: 'Disconnect Frame Dominance',
      summary: `${(v * 100).toFixed(0)}% of frames in this 1-second window were Deauthentication or Disassociation commands, forcibly kicking stations offline.`,
      baseline: 'Normal baseline: < 2% of traffic',
      decodedValue: `${(v * 100).toFixed(1)}% deauth/disassoc`,
    }),
    broadcast_ratio: (v) => ({
      title: 'Broadcast Destination Flooding',
      summary: `${(v * 100).toFixed(0)}% of frames targeted the all-devices broadcast address (FF:FF:FF:FF:FF:FF) instead of individual clients.`,
      baseline: 'Normal baseline: 10–35% (beacons)',
      decodedValue: `${(v * 100).toFixed(1)}% broadcast`,
    }),
    inter_frame_time_mean: (v) => ({
      title: 'Ultra-Tight Burst Timing',
      summary: `Packets arrived every ${(v * 1000).toFixed(1)} ms on average — characteristic of automated script injection rather than natural AP intervals.`,
      baseline: 'Normal AP beacon: ~102.4 ms',
      decodedValue: `${(v * 1000).toFixed(1)} ms avg gap`,
    }),
    inter_frame_time_std: (v) => ({
      title: 'Synthetic Timing Regularity',
      summary: `Inter-packet jitter was ${(v * 1000).toFixed(1)} ms, showing machine-driven packet pacing.`,
      baseline: 'Normal jitter: 15–80 ms',
      decodedValue: `${(v * 1000).toFixed(1)} ms std dev`,
    }),
    beacon_ratio: (v) => ({
      title: 'Legitimate AP Beacon Share',
      summary: `${(v * 100).toFixed(1)}% of frames were standard AP heartbeat beacons. Higher beacon share helps rule out pure flood attacks.`,
      baseline: 'Normal idle channel: 25–70%',
      decodedValue: `${(v * 100).toFixed(1)}% beacons`,
    }),
    auth_ratio: (v) => ({
      title: 'Authentication Request Surge',
      summary: `${(v * 100).toFixed(0)}% of traffic consisted of 802.11 Authentication handshakes — indicative of Auth Flood / state-table exhaustion.`,
      baseline: 'Normal baseline: < 3%',
      decodedValue: `${(v * 100).toFixed(1)}% auth frames`,
    }),
    probe_req_ratio: (v) => ({
      title: 'Active Probe Scanning Rate',
      summary: `${(v * 100).toFixed(0)}% of packets were client Probe Requests scanning for SSIDs.`,
      baseline: 'Normal baseline: 5–20%',
      decodedValue: `${(v * 100).toFixed(1)}% probes`,
    }),
    rssi_std: (v) => ({
      title: 'Signal Strength (RSSI) Variance',
      summary: `Signal power fluctuated by ±${v.toFixed(1)} dBm in one second, suggesting a spoofed transmitter at a different distance from the real AP.`,
      baseline: 'Same stationary radio: < 3 dBm',
      decodedValue: `±${v.toFixed(1)} dBm spread`,
    }),
    rssi_mean: (v) => ({
      title: 'Average Received Signal Power',
      summary: `Measured signal averaged ${v.toFixed(0)} dBm during the classified burst window.`,
      baseline: 'Typical range: -85 to -35 dBm',
      decodedValue: `${v.toFixed(0)} dBm`,
    }),
    seq_backwards_count: (v) => ({
      title: 'Out-of-Order Sequence Numbers',
      summary: `Observed ${v.toFixed(0)} backwards/reset 802.11 sequence counters — strong evidence of MAC spoofing by a second transmitter.`,
      baseline: 'Single radio: 0 backwards jumps',
      decodedValue: `${v.toFixed(0)} resets`,
    }),
    retry_ratio: (v) => ({
      title: '802.11 Retransmission Ratio',
      summary: `${(v * 100).toFixed(1)}% of frames had the Retry flag set — elevated retries often accompany handshake replay (KRACK) or RF jamming.`,
      baseline: 'Clean RF link: < 12%',
      decodedValue: `${(v * 100).toFixed(1)}% retries`,
    }),
  };

  if (map[feature]) {
    return map[feature](val);
  }

  const pretty = feature.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
  return {
    title: pretty,
    summary: `Measured statistic ${pretty} reached ${val} within the 1-second capture window.`,
    baseline: 'Compared against trained normal traffic distribution',
    decodedValue: `value ${val}`,
  };
}

interface AttackPlaybook {
  friendlyName: string;
  whatItMeans: string;
  mitigation: string;
}

const ATTACK_PLAYBOOK: Record<string, AttackPlaybook> = {
  Deauth_Flood: {
    friendlyName: 'Deauthentication Flood (DoS / Handshake Capture)',
    whatItMeans:
      'An attacker is forging unencrypted 802.11 management disconnect frames to knock legitimate users off Wi-Fi and force a 4-way handshake recapture.',
    mitigation: 'Quarantine the attacking BSSID in Containment, enable 802.11w Protected Management Frames (PMF) on campus APs, and verify Evil Twin SSIDs.',
  },
  Evil_Twin: {
    friendlyName: 'Evil Twin / Rogue Access Point',
    whatItMeans:
      'An unauthorized transmitter is impersonating a known Wi-Fi SSID with mismatched vendor hardware, security posture, or signal characteristics.',
    mitigation: 'Immediately block the spoofed BSSID via Containment (while keeping whitelisted campus APs protected) and alert users off the rogue channel.',
  },
  Auth_Flood: {
    friendlyName: 'Authentication Flood (State Table Exhaustion)',
    whatItMeans:
      'A high-velocity stream of spoofed 802.11 Auth/Assoc frames is saturating the target AP association table so valid clients cannot connect.',
    mitigation: 'Quarantine the flooding MAC/OUI, enable rate-limiting on wireless controllers, and check for randomized-MAC flood scripts nearby.',
  },
  Krack: {
    friendlyName: 'KRACK Key Reinstallation / EAPOL Replay',
    whatItMeans:
      'Repeated M3/EAPOL key handshake frames indicate an attacker forcing nonce reuse to decrypt WPA2 traffic.',
    mitigation: 'Isolate the targeted BSSID/peer immediately, verify patched WPA2/WPA3 firmware on APs, and audit recent client sessions.',
  },
  Kr00k: {
    friendlyName: 'Kr00k Disassociation Key-Zero Leakage',
    whatItMeans:
      'Forced disassociation timing paired with unencrypted/all-zero key data leakage was detected in vulnerable Wi-Fi chipsets.',
    mitigation: 'Contain offending BSSID and patch Broadcom/Cypress Wi-Fi drivers on affected stations.',
  },
};

function buildNarrative(label: string, confidence: number, features: ShapFeature[]): { headline: string; paragraph: string; playbook: AttackPlaybook } {
  const playbook = ATTACK_PLAYBOOK[label] ?? {
    friendlyName: label.replace(/_/g, ' '),
    whatItMeans: 'Traffic statistics deviated strongly from clean Wi-Fi management baselines in this capture window.',
    mitigation: 'Review the offending BSSID in Threat Intel and apply dry-run or enforced quarantine if unauthorized.',
  };

  const attackDrivers = features.filter((f) => isSupportingDirection(f.direction)).slice(0, 3);
  const driverText =
    attackDrivers.length > 0
      ? attackDrivers
          .map((f) => {
            const t = translateFeature(f.feature, f.feature_value);
            return `${t.title} (${t.decodedValue}, ${f.contribution_pct.toFixed(0)}% weight)`;
          })
          .join(', ')
      : 'multi-feature timing and frame distribution anomalies';

  return {
    headline: `AI Verdict: ${playbook.friendlyName}`,
    paragraph: `The detector is ${(confidence * 100).toFixed(1)}% confident this 1-second window represents ${playbook.friendlyName}. The top three pieces of evidence driving this conclusion were ${driverText}. ${playbook.whatItMeans}`,
    playbook,
  };
}

const SAMPLE_EXPLANATIONS: Record<'deauth' | 'evil_twin', ParsedShap> = {
  deauth: {
    timestamp: 'Sample Walkthrough (Deauth)',
    label: 'Deauth_Flood',
    confidence: 0.94,
    features: [
      { feature: 'deauth_disassoc_ratio', shap_value: 0.412, feature_value: 0.88, contribution_pct: 42.5, direction: 'attack' },
      { feature: 'tfidf_t0s12_b1_r1_p0_rt0_d0', shap_value: 0.248, feature_value: 0.74, contribution_pct: 25.6, direction: 'attack' },
      { feature: 'broadcast_ratio', shap_value: 0.136, feature_value: 0.91, contribution_pct: 14.0, direction: 'attack' },
      { feature: 'inter_frame_time_mean', shap_value: 0.089, feature_value: 0.004, contribution_pct: 9.2, direction: 'attack' },
      { feature: 'beacon_ratio', shap_value: -0.054, feature_value: 0.06, contribution_pct: 5.6, direction: 'normal' },
    ],
  },
  evil_twin: {
    timestamp: 'Sample Walkthrough (Evil Twin)',
    label: 'Evil_Twin',
    confidence: 0.91,
    features: [
      { feature: 'rssi_std', shap_value: 0.341, feature_value: 16.4, contribution_pct: 37.8, direction: 'attack' },
      { feature: 'seq_backwards_count', shap_value: 0.264, feature_value: 11, contribution_pct: 29.2, direction: 'attack' },
      { feature: 'tfidf_t0s8_b1_r0_p0_rt0_d0', shap_value: 0.172, feature_value: 0.62, contribution_pct: 19.0, direction: 'attack' },
      { feature: 'beacon_ratio', shap_value: 0.081, feature_value: 0.89, contribution_pct: 9.0, direction: 'attack' },
      { feature: 'retry_ratio', shap_value: -0.045, feature_value: 0.03, contribution_pct: 5.0, direction: 'normal' },
    ],
  },
};

async function fetchShap(): Promise<ParsedShap[]> {
  try {
    const v1Res = await fetch('/api/v1/ai/explanations?limit=25');
    if (v1Res.ok) {
      const payload = (await v1Res.json()) as { items?: ExplanationV1[] };
      if (Array.isArray(payload.items)) {
        return payload.items.map((r) => ({
          id: r.id,
          timestamp: r.time,
          label: r.label,
          confidence: r.confidence,
          bssid: r.bssid,
          baseValue: r.base_value,
          explainMs: r.explain_ms,
          modelDir: r.model_dir,
          features: Array.isArray(r.top_features) ? r.top_features : [],
        }));
      }
    }
  } catch { /* fallback below */ }

  const tryParse = (raw: ShapRecord[]): ParsedShap[] =>
    raw.map((r) => ({
      timestamp: r.timestamp,
      label: r.prediction_label,
      confidence: r.confidence,
      features: (() => {
        try {
          return JSON.parse(r.top_features);
        } catch {
          return [];
        }
      })(),
    }));

  try {
    const res = await fetch('/api/ai/shap');
    if (res.ok) return tryParse(await res.json());
  } catch { /* offline */ }
  return [];
}

function NarrativeEvidenceRow({ feature, showRawMath }: { feature: ShapFeature; showRawMath: boolean }) {
  const tr = translateFeature(feature.feature, feature.feature_value);
  const title = feature.readable && tr.title === feature.feature.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
    ? feature.readable
    : tr.title;
  const width = Math.min(feature.contribution_pct, 100);
  const isAttack = isSupportingDirection(feature.direction);

  return (
    <div className="p-3.5 rounded-xl border border-[var(--color-border-soft)] bg-[var(--color-bg)]/55 space-y-2.5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          {isAttack ? (
            <span className="w-6 h-6 rounded-md bg-red-500/15 border border-red-500/30 flex items-center justify-center shrink-0">
              <ArrowUp size={13} className="text-red-400" />
            </span>
          ) : (
            <span className="w-6 h-6 rounded-md bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center shrink-0">
              <ArrowDown size={13} className="text-emerald-400" />
            </span>
          )}
          <div className="min-w-0">
            <h4 className="text-sm font-semibold text-[var(--color-text)] truncate">{title}</h4>
            <p className="text-[11px] text-[var(--color-text-muted)]">{tr.baseline}</p>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0 flex-wrap">
          <span
            className={`text-[11px] data-mono px-2.5 py-0.5 rounded-full border ${
              isAttack
                ? 'bg-red-500/12 text-red-300 border-red-500/30'
                : 'bg-emerald-500/12 text-emerald-300 border-emerald-500/30'
            }`}
          >
            Observed: {tr.decodedValue}
          </span>
          <span className="text-xs data-mono font-semibold text-[var(--color-text)]">
            {isAttack ? '+' : '-'}{feature.contribution_pct.toFixed(1)}% weight
          </span>
        </div>
      </div>

      <p className="text-xs text-[var(--color-text-secondary)] leading-relaxed">{tr.summary}</p>

      <div className="flex items-center gap-3">
        <div className="flex-1 h-2 rounded-full bg-[var(--color-bg-elevated)] overflow-hidden">
          <div
            className={`h-full rounded-full transition-all duration-500 ${
              isAttack ? 'bg-gradient-to-r from-amber-400 to-red-500' : 'bg-emerald-500/75'
            }`}
            style={{ width: `${width}%` }}
          />
        </div>
        <span className="text-[10px] uppercase tracking-wider text-[var(--color-text-muted)] shrink-0">
          {isAttack ? 'Pushes Attack' : 'Supports Normal'}
        </span>
      </div>

      {showRawMath && (
        <div className="pt-2 border-t border-[var(--color-border-soft)] flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-[var(--color-text-muted)]">
          <span>raw_feature: {feature.feature}</span>
          <span>
            shap_phi={feature.shap_value > 0 ? '+' : ''}
            {feature.shap_value.toFixed(4)} · raw_val={feature.feature_value}
          </span>
        </div>
      )}
    </div>
  );
}

export default function ShapExplainability() {
  const [explanations, setExplanations] = useState<ParsedShap[]>([]);
  const [selected, setSelected] = useState<number>(0);
  const [sampleKey, setSampleKey] = useState<'deauth' | 'evil_twin' | null>('deauth');
  const [showRawMath, setShowRawMath] = useState<boolean>(false);

  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      const data = await fetchShap();
      if (!cancelled) setExplanations(data);
      if (!cancelled) setTimeout(poll, 5000);
    };
    poll();
    return () => {
      cancelled = true;
    };
  }, []);

  const current = explanations[selected] || (sampleKey ? SAMPLE_EXPLANATIONS[sampleKey] : null);
  const isLive = explanations.length > 0 && Boolean(explanations[selected]);
  const narrative = current ? buildNarrative(current.label, current.confidence, current.features) : null;

  const basePriorPct = current?.baseValue !== null && current?.baseValue !== undefined
    ? current.baseValue * 100
    : 16.7;
  const attackPushPct = current
    ? current.features
        .filter((f) => isSupportingDirection(f.direction))
        .reduce((acc, f) => acc + Math.abs(f.shap_value) * 100, 0)
    : 0;
  const normalPullPct = current
    ? current.features
        .filter((f) => !isSupportingDirection(f.direction))
        .reduce((acc, f) => acc + Math.abs(f.shap_value) * 100, 0)
    : 0;

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold flex items-center gap-2">
            <Layers size={20} className="text-[var(--color-accent-blue)]" />
            AI Verdict Explainability
          </h1>
          <p className="text-sm text-[var(--color-text-secondary)] mt-1">
            Plain-English reasoning behind every 802.11 attack classification — translating 120 raw wireless features into actionable evidence.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap self-start sm:self-auto">
          <button
            type="button"
            onClick={() => setShowRawMath((v) => !v)}
            className={`h-9 px-3 rounded-lg border text-xs font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
              showRawMath
                ? 'border-[var(--color-accent-cyan)]/50 bg-[var(--color-accent-cyan)]/10 text-[var(--color-accent-cyan)]'
                : 'border-[var(--color-border)] bg-[var(--color-card)] text-[var(--color-text-secondary)]'
            }`}
          >
            <Code2 size={13} />
            {showRawMath ? 'Hide Raw SHAP Math' : 'Show Raw SHAP Math'}
          </button>

          {explanations.length === 0 && (
            <button
              type="button"
              onClick={() => setSampleKey((prev) => (prev ? null : 'deauth'))}
              className="h-9 px-3.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] text-xs font-medium inline-flex items-center gap-1.5 hover:border-sky-400/50 transition-colors cursor-pointer"
            >
              <Eye size={13} className="text-sky-400" />
              {sampleKey ? 'Hide Sample Walkthrough' : 'Preview Sample Explanation'}
            </button>
          )}
        </div>
      </div>

      {/* Live vs Sample switcher */}
      {explanations.length > 0 ? (
        <Card className="p-4" delay={0.02}>
          <div className="flex items-center gap-3 flex-wrap">
            <p className="text-xs text-[var(--color-text-muted)]">Live Captured Explanations:</p>
            <div className="flex gap-2 flex-wrap">
              {explanations.slice(0, 10).map((ex, i) => (
                <button
                  key={i}
                  type="button"
                  onClick={() => setSelected(i)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-all cursor-pointer ${
                    selected === i
                      ? 'bg-[var(--color-accent-blue)] text-white border-[var(--color-accent-blue)]'
                      : 'bg-[var(--color-card)] text-[var(--color-text-secondary)] border-[var(--color-border)] hover:border-[var(--color-accent-blue)]'
                  }`}
                >
                  {ex.label} ({(ex.confidence * 100).toFixed(0)}%)
                </button>
              ))}
            </div>
          </div>
        </Card>
      ) : sampleKey ? (
        <Card className="p-3.5 flex flex-wrap items-center justify-between gap-3" delay={0.02}>
          <span className="text-xs text-[var(--color-text-secondary)] flex items-center gap-2">
            <Sparkles size={14} className="text-sky-400" />
            Interactive Walkthrough Mode (no live attack windows recorded yet)
          </span>
          <div className="flex items-center gap-2">
            {(['deauth', 'evil_twin'] as const).map((k) => (
              <button
                key={k}
                type="button"
                onClick={() => setSampleKey(k)}
                className={`px-3 py-1 rounded-md text-xs font-medium border cursor-pointer transition-colors ${
                  sampleKey === k
                    ? 'bg-[var(--color-accent-blue)] text-white border-[var(--color-accent-blue)]'
                    : 'bg-[var(--color-bg)] text-[var(--color-text-secondary)] border-[var(--color-border)]'
                }`}
              >
                {k === 'deauth' ? 'Deauth Flood Case' : 'Evil Twin Spoof Case'}
              </button>
            ))}
          </div>
        </Card>
      ) : null}

      {current && narrative ? (
        <>
          {/* Human Narrative + Playbook Summary */}
          <Card className="p-5 sm:p-6 border-l-4 border-l-[var(--color-accent-danger)]" delay={0.04}>
            <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
              <div className="space-y-2.5 flex-1">
                <div className="flex items-center gap-2.5 flex-wrap">
                  <BrainCircuit size={18} className="text-[var(--color-accent-warning)]" />
                  <h2 className="text-base sm:text-lg font-semibold text-[var(--color-text)]">
                    {narrative.headline}
                  </h2>
                  {!isLive && (
                    <span className="text-[10px] data-mono px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-400 border border-sky-400/30">
                      SAMPLE WALKTHROUGH
                    </span>
                  )}
                </div>

                <p className="text-xs sm:text-sm text-[var(--color-text-secondary)] leading-relaxed">
                  {narrative.paragraph}
                </p>

                <div className="pt-2 flex flex-wrap items-center gap-3 text-xs">
                  <div className="px-3 py-2 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border-soft)] flex items-start gap-2 flex-1 min-w-[240px]">
                    <ShieldAlert size={15} className="text-[var(--color-accent-cyan)] shrink-0 mt-0.5" />
                    <div>
                      <span className="font-semibold text-[var(--color-text)] block">Recommended Defense Action</span>
                      <span className="text-[var(--color-text-secondary)]">{narrative.playbook.mitigation}</span>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => navigateTo('/intel')}
                    className="h-10 px-4 rounded-lg bg-[var(--color-accent-blue)] text-white text-xs font-medium inline-flex items-center gap-1.5 hover:opacity-90 transition-opacity cursor-pointer shrink-0"
                  >
                    Open Threat Intel &amp; Containment
                    <ArrowRight size={13} />
                  </button>
                </div>
              </div>

              <div className="shrink-0 lg:text-right flex lg:flex-col items-center lg:items-end justify-between gap-2 p-3.5 rounded-xl bg-[var(--color-bg)] border border-[var(--color-border-soft)] min-w-[165px]">
                <span className="text-[10px] uppercase tracking-wider text-[var(--color-text-muted)]">
                  Model Confidence
                </span>
                <span className="text-2xl sm:text-3xl font-bold data-mono text-[var(--color-accent-danger)]">
                  {(current.confidence * 100).toFixed(1)}%
                </span>
                <span className="text-[11px] text-[var(--color-text-muted)]">{current.timestamp}</span>
                {current.bssid && (
                  <span className="text-[10px] data-mono px-2 py-0.5 rounded bg-white/5 text-[var(--color-accent-cyan)]">
                    {current.bssid}
                  </span>
                )}
                {(current.explainMs !== null && current.explainMs !== undefined) && (
                  <span className="text-[10px] text-[var(--color-text-muted)] data-mono">
                    {current.explainMs.toFixed(0)} ms{current.modelDir ? ` · ${current.modelDir}` : ''}
                  </span>
                )}
              </div>
            </div>

            {/* Probability Bridge */}
            <div className="mt-5 pt-4 border-t border-[var(--color-border-soft)]">
              <p className="text-[11px] uppercase tracking-wider text-[var(--color-text-muted)] mb-2.5">
                How the Model Reached This Decision (Probability Bridge)
              </p>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
                <div className="p-2.5 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
                  <span className="text-[10px] text-[var(--color-text-muted)] block">6-Class Baseline Prior</span>
                  <span className="data-mono font-semibold text-sm">{basePriorPct.toFixed(1)}%</span>
                </div>
                <div className="p-2.5 rounded-lg bg-red-500/8 border border-red-500/25">
                  <span className="text-[10px] text-red-300 block">Attack Evidence Push</span>
                  <span className="data-mono font-semibold text-sm text-red-400">+{attackPushPct.toFixed(1)}%</span>
                </div>
                <div className="p-2.5 rounded-lg bg-emerald-500/8 border border-emerald-500/25">
                  <span className="text-[10px] text-emerald-300 block">Normal Traffic Offset</span>
                  <span className="data-mono font-semibold text-sm text-emerald-400">-{normalPullPct.toFixed(1)}%</span>
                </div>
                <div className="p-2.5 rounded-lg bg-[var(--color-accent-blue)]/12 border border-[var(--color-accent-blue)]/35">
                  <span className="text-[10px] text-sky-300 block">Final Verdict Score</span>
                  <span className="data-mono font-semibold text-sm text-[var(--color-text)]">
                    {(current.confidence * 100).toFixed(1)}%
                  </span>
                </div>
              </div>
            </div>
          </Card>

          {/* Translated Feature Breakdown */}
          <Card className="p-5 sm:p-6" delay={0.06}>
            <div className="flex items-center justify-between gap-3 mb-4">
              <div>
                <h3 className="text-sm sm:text-base font-semibold">Key Behavioral Evidence</h3>
                <p className="text-xs text-[var(--color-text-muted)] mt-0.5">
                  Ranked by how strongly each observed wireless metric changed the AI decision.
                </p>
              </div>
              <span className="text-xs data-mono text-[var(--color-text-muted)]">
                {current.features.length} factors explained
              </span>
            </div>

            <div className="space-y-3">
              {current.features.map((feat, i) => (
                <NarrativeEvidenceRow key={i} feature={feat} showRawMath={showRawMath} />
              ))}
            </div>
          </Card>
        </>
      ) : (
        <Card className="p-12 text-center" delay={0.06}>
          <BrainCircuit size={32} className="mx-auto text-[var(--color-text-muted)] opacity-50 mb-3" />
          <p className="text-sm font-medium text-[var(--color-text-secondary)]">
            No attack predictions captured yet to explain
          </p>
          <p className="text-xs text-[var(--color-text-muted)] mt-1">
            When the RF engine detects a threat with confidence &ge; 70%, a full plain-English explanation will appear here automatically.
          </p>
          <button
            type="button"
            onClick={() => setSampleKey('deauth')}
            className="mt-4 h-9 px-4 rounded-lg bg-[var(--color-accent-blue)] text-white text-xs font-medium inline-flex items-center gap-1.5 hover:opacity-90 cursor-pointer"
          >
            <Eye size={13} />
            Load Interactive Sample Explanation
          </button>
        </Card>
      )}

      {/* Concise Pipeline Methodology Footer */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <Card className="p-4 flex items-start gap-3" delay={0.08}>
          <Info size={16} className="text-[var(--color-accent-blue)] mt-0.5 shrink-0" />
          <div className="text-xs text-[var(--color-text-secondary)]">
            <p className="font-semibold text-[var(--color-text)]">1. Packet Decoding</p>
            <p className="mt-1 leading-relaxed">
              Raw 802.11 management timing, RSSI jitter, and TF-IDF frame header n-grams are translated into readable wireless behaviors.
            </p>
          </div>
        </Card>
        <Card className="p-4 flex items-start gap-3" delay={0.1}>
          <BrainCircuit size={16} className="text-sky-400 mt-0.5 shrink-0" />
          <div className="text-xs text-[var(--color-text-secondary)]">
            <p className="font-semibold text-[var(--color-text)]">2. Exact Shapley Attribution</p>
            <p className="mt-1 leading-relaxed">
              <code className="data-mono">shap_explainer.py</code> measures how each tree branch shifts probability away from normal traffic.
            </p>
          </div>
        </Card>
        <Card className="p-4 flex items-start gap-3" delay={0.12}>
          <ShieldCheck size={16} className="text-emerald-400 mt-0.5 shrink-0" />
          <div className="text-xs text-[var(--color-text-secondary)]">
            <p className="font-semibold text-[var(--color-text)]">3. Defense Linking</p>
            <p className="mt-1 leading-relaxed">
              Analysts can verify why a BSSID was flagged before enforcing containment or exporting forensic reports.
            </p>
          </div>
        </Card>
      </div>
    </div>
  );
}
