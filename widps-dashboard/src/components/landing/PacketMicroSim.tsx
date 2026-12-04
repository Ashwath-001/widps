import { useState } from 'react';
import { motion } from 'framer-motion';
import { Radio, ShieldAlert, ShieldCheck, Wifi, Zap, CheckCircle2, BrainCircuit } from 'lucide-react';

export type ThreatMode = 'shield' | 'deauth' | 'ml' | 'honeypot';
export type ScenarioId = 'campus' | 'deauth' | 'eviltwin' | 'krack';

interface PacketMicroSimProps {
  onScenarioChange: (mode: ThreatMode, triggerPulse: boolean) => void;
  reducedMotion: boolean;
}

interface ScenarioConfig {
  id: ScenarioId;
  tabLabel: string;
  threatMode: ThreatMode;
  headerTitle: string;
  headerBadge: string;
  badgeTone: string;
  score: number;
  verdict: string;
  actionSummary: string;
  lanes: Array<{
    ch: string;
    label: string;
    rate: string;
    tone: 'cyan' | 'green' | 'danger' | 'amber';
    duration: string;
    delay: string;
  }>;
  shapTop: Array<{ name: string; impact: string; pct: number; positive: boolean }>;
  blips: Array<{ id: string; label: string; x: string; y: string; color: string; danger: boolean }>;
}

const SCENARIOS: Record<ScenarioId, ScenarioConfig> = {
  campus: {
    id: 'campus',
    tabLabel: 'Campus + Hotspots',
    threatMode: 'shield',
    headerTitle: 'Campus Airspace (Benign + Student Hotspots)',
    headerBadge: 'NORMAL • 12/100',
    badgeTone: 'bg-emerald-500/15 border-emerald-500/35 text-emerald-400',
    score: 12,
    verdict: 'Trusted Infrastructure + PersonalHotspot Classified Quietly',
    actionSummary: 'Locally-administered MACs (iPhone/Android) stay PersonalHotspot without Rogue AP false positives.',
    lanes: [
      { ch: 'CH 06 (2.4G)', label: 'CollegeWiFi (Authorized)', rate: '38 pkt/s', tone: 'cyan', duration: '2.6s', delay: '0s' },
      { ch: 'CH 44 (5G)', label: 'eduroam WPA2-Ent (PMF)', rate: '54 pkt/s', tone: 'green', duration: '2.3s', delay: '0.5s' },
      { ch: 'CH 11 (2.4G)', label: 'Student iPhone Hotspot', rate: '14 pkt/s', tone: 'amber', duration: '3.1s', delay: '0.2s' },
    ],
    shapTop: [
      { name: 'beacon_interval_std', impact: '-0.31', pct: 62, positive: false },
      { name: 'auth_failure_ratio', impact: '-0.19', pct: 38, positive: false },
      { name: 'local_mac_hotspot', impact: '+0.04', pct: 12, positive: true },
    ],
    blips: [
      { id: 'ap-1', label: 'CollegeWiFi-5G', x: '64%', y: '28%', color: 'bg-sky-400', danger: false },
      { id: 'hs-1', label: 'iPhone-Hotspot', x: '32%', y: '62%', color: 'bg-emerald-400', danger: false },
      { id: 'st-1', label: 'Lab304-Client', x: '72%', y: '68%', color: 'bg-sky-300', danger: false },
    ],
  },
  deauth: {
    id: 'deauth',
    tabLabel: 'Deauth Flood',
    threatMode: 'deauth',
    headerTitle: 'Deauthentication Flood Intercepted (0xC0)',
    headerBadge: 'CRITICAL • 94/100',
    badgeTone: 'bg-red-500/15 border-red-500/45 text-red-400',
    score: 94,
    verdict: 'Rule + ML (1.5x Correlation) -> Critical Alert + Signed Webhook',
    actionSummary: 'DeauthFloodDetector + RF classifier both hit BSSID within 10s; chained to SQLite HMAC audit log.',
    lanes: [
      { ch: 'CH 01 (2.4G)', label: 'Baseline Beacons', rate: '24 pkt/s', tone: 'cyan', duration: '2.8s', delay: '0s' },
      { ch: 'CH 06 (5G)', label: 'Protected 802.11w APs', rate: '31 pkt/s', tone: 'green', duration: '2.5s', delay: '0.6s' },
      { ch: 'CH 11 (2.4G)', label: 'Deauth Flood (FF:FF:FF)', rate: '18 pkt/5s!', tone: 'danger', duration: '0.7s', delay: '0.1s' },
    ],
    shapTop: [
      { name: 'deauth_frame_ratio', impact: '+0.46', pct: 92, positive: true },
      { name: 'broadcast_dst_pct', impact: '+0.31', pct: 64, positive: true },
      { name: 'seq_jump_variance', impact: '+0.19', pct: 40, positive: true },
    ],
    blips: [
      { id: 'ap-1', label: 'CollegeWiFi', x: '62%', y: '30%', color: 'bg-sky-400', danger: false },
      { id: 'cl-1', label: 'Victim STA', x: '34%', y: '66%', color: 'bg-amber-400', danger: false },
      { id: 'atk-1', label: 'Deauth Spoofer', x: '74%', y: '66%', color: 'bg-red-500', danger: true },
    ],
  },
  eviltwin: {
    id: 'eviltwin',
    tabLabel: 'PMF Downgrade',
    threatMode: 'ml',
    headerTitle: 'WPA3-SAE / PMF Downgrade Evil Twin Detected',
    headerBadge: 'CRITICAL • 91/100',
    badgeTone: 'bg-red-500/15 border-red-500/45 text-red-400',
    score: 91,
    verdict: 'RogueApDetector Caught SAE+pmf=Req -> PSK+pmf=None Clone',
    actionSummary: 'IE cipher & RSN capability mismatch on trusted SSID immediately triggers Evil Twin escalation.',
    lanes: [
      { ch: 'CH 36 (5G)', label: 'CollegeWiFi [SAE,pmf=Req]', rate: '10 pkt/s', tone: 'green', duration: '2.4s', delay: '0s' },
      { ch: 'CH 06 (2.4G)', label: 'Clone SSID [PSK,pmf=None]', rate: '45 pkt/s!', tone: 'danger', duration: '0.85s', delay: '0.2s' },
      { ch: 'HONEYPOT', label: 'Honeypot Trap Watch', rate: 'Tracking', tone: 'amber', duration: '2.1s', delay: '0.4s' },
    ],
    shapTop: [
      { name: 'rsn_cipher_mismatch', impact: '+0.41', pct: 84, positive: true },
      { name: 'oui_vendor_mismatch', impact: '+0.28', pct: 58, positive: true },
      { name: 'pmf_required_dropped', impact: '+0.22', pct: 46, positive: true },
    ],
    blips: [
      { id: 'ap-1', label: 'Cisco Infra AP', x: '35%', y: '32%', color: 'bg-emerald-400', danger: false },
      { id: 'rg-1', label: 'Evil-Twin (Espressif)', x: '72%', y: '64%', color: 'bg-red-500', danger: true },
      { id: 'cl-1', label: 'Target Client', x: '54%', y: '48%', color: 'bg-sky-400', danger: false },
    ],
  },
  krack: {
    id: 'krack',
    tabLabel: 'KRACK / EAPOL',
    threatMode: 'honeypot',
    headerTitle: 'EAPOL-Key M3 Key Reinstallation Burst (0x888E)',
    headerBadge: 'CRITICAL • 90/100',
    badgeTone: 'bg-red-500/15 border-red-500/45 text-red-400',
    score: 90,
    verdict: 'EapolDetector Intercepted Repeated M3 Handshake Frames',
    actionSummary: 'Data-frame BPF filter (0x888E) inspects 4-way M1–M4 key frames in real time for KRACK & PMKID bursts.',
    lanes: [
      { ch: '0x888E M1', label: 'EAPOL Key Message 1', rate: '2 req/s', tone: 'cyan', duration: '2.3s', delay: '0s' },
      { ch: '0x888E M3', label: 'M3 Replayed (Retry=1!)', rate: '4 replays/10s!', tone: 'danger', duration: '0.75s', delay: '0.15s' },
      { ch: 'CH 06 (2.4G)', label: 'Session Key Protect', rate: 'Alerted', tone: 'amber', duration: '1.9s', delay: '0.3s' },
    ],
    shapTop: [
      { name: 'eapol_m3_repeat_cnt', impact: '+0.49', pct: 95, positive: true },
      { name: 'retry_flag_density', impact: '+0.26', pct: 52, positive: true },
      { name: 'inter_frame_delta_ms', impact: '+0.15', pct: 32, positive: true },
    ],
    blips: [
      { id: 'ap-1', label: 'Hostel AP', x: '44%', y: '30%', color: 'bg-sky-400', danger: false },
      { id: 'atk-1', label: 'MitM Relay (M3)', x: '70%', y: '62%', color: 'bg-red-500', danger: true },
      { id: 'cl-1', label: 'Station 8A:2F', x: '28%', y: '64%', color: 'bg-amber-400', danger: false },
    ],
  },
};

export default function PacketMicroSim({ onScenarioChange, reducedMotion }: PacketMicroSimProps) {
  const [scenarioId, setScenarioId] = useState<ScenarioId>('campus');
  const scenario = SCENARIOS[scenarioId];
  const isDanger = scenario.score >= 85;

  const selectScenario = (id: ScenarioId) => {
    setScenarioId(id);
    const next = SCENARIOS[id];
    onScenarioChange(next.threatMode, next.score >= 85);
  };

  return (
    <div className="cyber-glass rounded-2xl p-4 sm:p-6 space-y-5 relative overflow-hidden">
      {/* Interactive Scenario Selector Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <div
            className={`w-9 h-9 rounded-xl flex items-center justify-center border shrink-0 ${
              isDanger
                ? 'bg-red-500/15 border-red-500/40 text-red-400'
                : 'bg-emerald-500/12 border-emerald-400/30 text-emerald-400'
            }`}
          >
            {isDanger ? <ShieldAlert size={18} /> : <Radio size={18} />}
          </div>
          <div className="min-w-0">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-[var(--color-text-secondary)]">
              Interactive Airspace &amp; Attack Lab
            </p>
            <h3 className="text-sm sm:text-base font-semibold text-[var(--color-text)] truncate">
              {scenario.headerTitle}
            </h3>
          </div>
        </div>

        <span className={`px-2.5 py-1 rounded-full text-[11px] data-mono font-semibold border shrink-0 ${scenario.badgeTone}`}>
          {scenario.headerBadge}
        </span>
      </div>

      {/* 4 Real-World Scenario Tabs */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
        {(Object.keys(SCENARIOS) as ScenarioId[]).map((key) => {
          const item = SCENARIOS[key];
          const active = scenarioId === key;
          return (
            <button
              key={key}
              type="button"
              onClick={() => selectScenario(key)}
              className={`px-3 py-2 rounded-xl text-xs font-medium border text-left transition-all cursor-pointer flex items-center justify-between gap-1.5 ${
                active
                  ? item.score >= 85
                    ? 'bg-red-500/15 border-red-400/50 text-red-300 shadow-[0_0_16px_rgba(248,81,73,0.18)]'
                    : 'bg-sky-500/15 border-sky-400/50 text-sky-300 shadow-[0_0_16px_rgba(56,189,248,0.18)]'
                  : 'bg-[var(--color-bg-elevated)]/70 border-[var(--color-border-soft)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)]'
              }`}
            >
              <span className="truncate">{item.tabLabel}</span>
              <Zap size={12} className={active ? (item.score >= 85 ? 'text-red-400' : 'text-sky-400') : 'opacity-40'} />
            </button>
          );
        })}
      </div>

      {/* Packet lanes + Rotating RF Radar */}
      <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-center">
        <div className="md:col-span-7 space-y-2.5">
          {scenario.lanes.map((lane) => {
            const pillColor =
              lane.tone === 'danger'
                ? 'bg-red-400 shadow-[0_0_12px_rgba(248,81,73,0.9)]'
                : lane.tone === 'amber'
                  ? 'bg-amber-400 shadow-[0_0_10px_rgba(210,153,34,0.65)]'
                  : lane.tone === 'green'
                    ? 'bg-emerald-400 shadow-[0_0_10px_rgba(63,185,80,0.65)]'
                    : 'bg-sky-400 shadow-[0_0_10px_rgba(56,189,248,0.65)]';

            return (
              <div
                key={lane.ch + lane.label}
                className={`rounded-xl border p-3 transition-colors ${
                  lane.tone === 'danger'
                    ? 'border-red-500/45 bg-red-500/10'
                    : 'border-[var(--color-border-soft)] bg-[var(--color-bg-elevated)]/80'
                }`}
              >
                <div className="flex items-center justify-between text-[11px] mb-2 gap-2">
                  <span className="flex items-center gap-1.5 font-medium text-[var(--color-text)] min-w-0">
                    <Wifi size={12} className="text-sky-400 shrink-0" />
                    <span className="data-mono text-sky-400 shrink-0">{lane.ch}</span>
                    <span className="text-[var(--color-text-secondary)] truncate">{lane.label}</span>
                  </span>
                  <span className={`data-mono text-[10px] shrink-0 ${lane.tone === 'danger' ? 'text-red-300 font-bold' : 'text-[var(--color-text-muted)]'}`}>
                    {lane.rate}
                  </span>
                </div>

                <div className="relative h-2 rounded-full bg-[var(--color-bg)] overflow-hidden border border-[var(--color-border-soft)]">
                  {!reducedMotion ? (
                    <>
                      <span
                        className={`absolute top-0.5 h-1 w-6 rounded-full animate-packet-travel ${pillColor}`}
                        style={{ animationDuration: lane.duration, animationDelay: lane.delay }}
                      />
                      <span
                        className={`absolute top-0.5 h-1 w-3 rounded-full animate-packet-travel opacity-75 ${pillColor}`}
                        style={{ animationDuration: lane.duration, animationDelay: '1.1s' }}
                      />
                    </>
                  ) : (
                    <span className={`block h-full w-1/3 rounded-full ${pillColor}`} />
                  )}
                </div>
              </div>
            );
          })}
        </div>

        {/* Circular Rotating RF Radar */}
        <div className="md:col-span-5 flex flex-col items-center justify-center">
          <div className="relative w-44 h-44 sm:w-48 sm:h-48 rounded-full border border-sky-400/25 bg-[var(--color-bg)]/85 flex items-center justify-center overflow-hidden">
            <div className="absolute inset-4 rounded-full border border-sky-400/15" />
            <div className="absolute inset-10 rounded-full border border-sky-400/15" />
            <div className="absolute inset-x-0 top-1/2 h-px bg-sky-400/10" />
            <div className="absolute inset-y-0 left-1/2 w-px bg-sky-400/10" />

            {!reducedMotion && (
              <div
                className="absolute inset-0 animate-radar-sweep"
                style={{
                  background: isDanger
                    ? 'conic-gradient(from 0deg, rgba(248,81,73,0.34) 0deg, rgba(248,81,73,0.03) 68deg, transparent 92deg)'
                    : 'conic-gradient(from 0deg, rgba(56,189,248,0.28) 0deg, rgba(56,189,248,0.02) 68deg, transparent 92deg)',
                }}
              />
            )}

            <div className="relative z-10 w-3 h-3 rounded-full bg-sky-400 shadow-[0_0_12px_rgba(56,189,248,0.9)]" />

            {scenario.blips.map((blip) => (
              <div
                key={blip.id}
                style={{ left: blip.x, top: blip.y }}
                className="absolute -translate-x-1/2 -translate-y-1/2 flex flex-col items-center gap-0.5"
              >
                <span className="relative flex h-2.5 w-2.5">
                  {blip.danger && !reducedMotion && (
                    <span className="absolute inline-flex h-full w-full rounded-full bg-red-400 pulse-ring" />
                  )}
                  <span className={`relative inline-flex rounded-full h-2.5 w-2.5 ${blip.color}`} />
                </span>
                <span className="text-[9px] data-mono text-[var(--color-text-secondary)] whitespace-nowrap bg-[var(--color-bg)]/85 px-1 rounded">
                  {blip.label}
                </span>
              </div>
            ))}
          </div>
          <p className="text-[11px] data-mono text-[var(--color-text-muted)] mt-2">
            2.4 + 5 GHz RF sweeps • live correlation
          </p>
        </div>
      </div>

      {/* SHAP Feature Impact + Verdict Bar */}
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 pt-3 border-t border-[var(--color-border-soft)] items-center">
        <div className="md:col-span-7 space-y-1.5">
          <p className="text-[11px] data-mono text-[var(--color-text-secondary)] flex items-center gap-1.5">
            <BrainCircuit size={12} className="text-sky-400" />
            TOP SHAP TREEEXPLAINER ATTRIBUTION (120-DIM WINDOW)
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            {scenario.shapTop.map((feat) => (
              <div key={feat.name} className="p-2 rounded-lg bg-[var(--color-bg-elevated)]/80 border border-[var(--color-border-soft)]">
                <div className="flex justify-between text-[10px] data-mono">
                  <span className="truncate text-[var(--color-text-secondary)]">{feat.name}</span>
                  <span className={feat.positive ? 'text-red-400 font-semibold' : 'text-emerald-400 font-semibold'}>
                    {feat.impact}
                  </span>
                </div>
                <div className="h-1 rounded-full bg-[var(--color-bg)] mt-1.5 overflow-hidden">
                  <motion.div
                    key={`${scenarioId}-${feat.name}`}
                    initial={reducedMotion ? { width: `${feat.pct}%` } : { width: 0 }}
                    animate={{ width: `${feat.pct}%` }}
                    transition={{ duration: 0.35 }}
                    className={`h-full rounded-full ${feat.positive ? 'bg-red-400' : 'bg-emerald-400'}`}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="md:col-span-5 rounded-xl p-3 bg-[var(--color-bg-elevated)]/85 border border-[var(--color-border-soft)]">
          <p className={`text-xs font-semibold flex items-center gap-1.5 ${isDanger ? 'text-red-400' : 'text-emerald-400'}`}>
            {isDanger ? <ShieldAlert size={14} /> : <CheckCircle2 size={14} />}
            <span className="truncate">{scenario.verdict}</span>
          </p>
          <p className="text-[11px] text-[var(--color-text-secondary)] mt-1 leading-relaxed flex items-start gap-1.5">
            <ShieldCheck size={12} className="shrink-0 mt-0.5 text-sky-400" />
            <span>{scenario.actionSummary}</span>
          </p>
        </div>
      </div>
    </div>
  );
}
