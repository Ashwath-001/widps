import { Suspense, lazy, useEffect, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import Lenis from 'lenis';
import {
  ArrowRight,
  BrainCircuit,
  Bug,
  Cpu,
  Gauge,
  Layers,
  Lock,
  Radio,
  Share2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Wifi,
  Zap,
} from 'lucide-react';
import type { PageKey } from '../config/navigation';
import { usePrefersReducedMotion } from '../hooks/usePrefersReducedMotion';
import PacketMicroSim, { type ThreatMode } from '../components/landing/PacketMicroSim';
import LayerPipelinePanels from '../components/landing/LayerPipelinePanels';
import DeploymentWorkbench from '../components/landing/DeploymentWorkbench';
import TacticalNav from '../components/landing/TacticalNav';
import { CHAPTERS, type ChapterId } from '../components/landing/chapters';

const RfSpectrumScene = lazy(() => import('../components/landing/RfSpectrumScene'));

interface LandingExperienceProps {
  isAuthenticated: boolean;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  onEnterConsole: (targetPage?: PageKey) => void;
}

const CONSOLE_MODULES: Array<{
  key: PageKey;
  title: string;
  desc: string;
  icon: typeof Wifi;
  tag: string;
}> = [
  { key: 'overview', title: 'Ops Overview', desc: 'Live KPIs, SoC telemetry, channel hopping & alert summary.', icon: Gauge, tag: 'Core' },
  { key: 'network', title: 'Live Network', desc: 'Scanned BSSIDs, RSSI sparklines, cipher audit & CSV export.', icon: Wifi, tag: 'RF' },
  { key: 'ai', title: 'AI Engine', desc: 'Random Forest + Isolation Forest predictions & 6×6 matrix.', icon: BrainCircuit, tag: 'ML' },
  { key: 'shap', title: 'SHAP Explainability', desc: 'Feature attribution waterfalls per classification window.', icon: Layers, tag: 'XAI' },
  { key: 'threats', title: 'Threat Map', desc: 'Active wireless attacks with verdict & mitigation workflow.', icon: ShieldAlert, tag: 'Defense' },
  { key: 'honeypot', title: 'Deception Honeypot', desc: 'Dynamic trap SSIDs, captive portal & forensic logs.', icon: Bug, tag: 'Trap' },
  { key: 'topology', title: 'Device Topology', desc: 'Interactive AP-to-client & rogue node relationship graph.', icon: Share2, tag: 'Graph' },
  { key: 'audit', title: 'Security Audit', desc: 'HMAC-SHA256 alert chain integrity verification.', icon: Lock, tag: 'Audit' },
];

const PIPELINE_STEPS = [
  { step: '01', title: 'Dual-Band & EAPOL Capture', spec: '2.4/5 GHz iw Hop + 0x888E + --replay', detail: 'Lock-free ring queue', icon: Radio },
  { step: '02', title: 'Rust Core Engine', spec: '8 Rule Detectors + RSN PMF + Scorer', detail: 'Time-decay & correlation', icon: Cpu },
  { step: '03', title: 'Python ML + SHAP + IF', spec: '150-Tree RF (120 feats) + Isolation Forest', detail: 'Exact TreeExplainer XAI', icon: BrainCircuit },
  { step: '04', title: 'Webhooks, SIEM & Audit', spec: 'Signed JSON Hooks + Syslog/CEF + HMAC', detail: 'Rules 100001–100010', icon: Shield },
];

interface LiveHudSnapshot {
  monitoringActive?: boolean;
  interfaceName?: string;
  currentChannel?: number;
  packetsPerSecond?: number;
  nearbyApCount?: number;
  aiModelStatus?: string;
}

export default function LandingExperience({
  isAuthenticated,
  theme,
  onToggleTheme,
  onEnterConsole,
}: LandingExperienceProps) {
  const reducedMotion = usePrefersReducedMotion();
  const scrollProgressRef = useRef(0);
  const [pulseSignal, setPulseSignal] = useState(0);
  const [threatMode, setThreatMode] = useState<ThreatMode>('shield');
  const [activeChapter, setActiveChapter] = useState<ChapterId>('sec-hero');
  const [liveHud, setLiveHud] = useState<LiveHudSnapshot | null>(null);

  useEffect(() => {
    if (!isAuthenticated) {
      setLiveHud(null);
      return;
    }
    let cancelled = false;
    const pollStatus = async () => {
      try {
        const res = await fetch('/api/status');
        if (res.ok && !cancelled) {
          setLiveHud(await res.json());
        }
      } catch {
        /* fallback to static blueprint tags */
      }
    };
    pollStatus();
    const timer = window.setInterval(pollStatus, 4000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [isAuthenticated]);

  useEffect(() => {
    const updateScrollState = () => {
      const maxScroll = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      const ratio = Math.max(0, Math.min(1, window.scrollY / maxScroll));
      scrollProgressRef.current = ratio;

      if (ratio < 0.22) setThreatMode('shield');
      else if (ratio < 0.5) setThreatMode('deauth');
      else if (ratio < 0.76) setThreatMode('ml');
      else setThreatMode('honeypot');

      // Track active chapter from viewport midpoint
      const probeY = window.innerHeight * 0.42;
      let current: ChapterId = 'sec-hero';
      for (const ch of CHAPTERS) {
        const el = document.getElementById(ch.id);
        if (!el) continue;
        const rect = el.getBoundingClientRect();
        if (rect.top <= probeY) {
          current = ch.id;
        }
      }
      setActiveChapter(current);
    };

    window.addEventListener('scroll', updateScrollState, { passive: true });
    updateScrollState();

    if (reducedMotion) {
      return () => window.removeEventListener('scroll', updateScrollState);
    }

    const lenis = new Lenis({
      lerp: 0.085,
      smoothWheel: true,
      wheelMultiplier: 0.95,
    });

    let rafId = 0;
    const raf = (time: number) => {
      lenis.raf(time);
      rafId = requestAnimationFrame(raf);
    };
    rafId = requestAnimationFrame(raf);

    return () => {
      cancelAnimationFrame(rafId);
      lenis.destroy();
      window.removeEventListener('scroll', updateScrollState);
    };
  }, [reducedMotion]);

  const scrollToSection = (id: ChapterId) => {
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth' });
    }
  };

  return (
    <div className="relative w-full min-h-screen bg-[var(--color-bg)] text-[var(--color-text)] ops-grid-bg overflow-x-clip">
      {/* Sticky Full-Viewport 3D WebGL RF Spectrum Layer */}
      <div className="fixed inset-0 z-0 pointer-events-none">
        <Suspense fallback={<div className="w-full h-full" aria-hidden="true" />}>
          <RfSpectrumScene
            scrollProgressRef={scrollProgressRef}
            pulseSignal={pulseSignal}
            threatMode={threatMode}
            theme={theme}
            reducedMotion={reducedMotion}
          />
        </Suspense>
        {/* Subtle cyber-vignette for crisp foreground readability */}
        <div
          className="absolute inset-0"
          style={{
            background:
              theme === 'dark'
                ? 'radial-gradient(circle at 65% 42%, transparent 20%, rgba(8,12,18,0.58) 70%, rgba(8,12,18,0.9) 100%)'
                : 'radial-gradient(circle at 65% 42%, transparent 25%, rgba(244,247,251,0.68) 72%, rgba(244,247,251,0.94) 100%)',
          }}
        />
      </div>

      {/* Unique Floating Tactical HUD Navbar + Right Edge Telemetry Rail */}
      <TacticalNav
        activeChapter={activeChapter}
        isAuthenticated={isAuthenticated}
        theme={theme}
        onToggleTheme={onToggleTheme}
        onSelectChapter={scrollToSection}
        onEnterConsole={() => onEnterConsole('overview')}
      />

      {/* Full-Width Fluid Main Canvas (scales across Mobile, Tablet, Laptop, PC, Ultrawide) */}
      <main className="relative z-10 w-full px-4 sm:px-8 lg:px-12 xl:px-16 2xl:px-24">
        {/* SECTION 1: FULL-WIDTH ASYMMETRIC HERO */}
        <section
          id="sec-hero"
          className="w-full pt-24 sm:pt-28 pb-16 sm:pb-24 min-h-screen flex items-center"
        >
          <div className="w-full grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-10 items-center">
            {/* Left Editorial + Command Column */}
            <div className="lg:col-span-7 xl:col-span-7 space-y-6">
              <motion.div
                initial={reducedMotion ? false : { opacity: 0, y: 14 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.4 }}
                className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full cyber-glass text-[11px] sm:text-xs font-medium text-sky-400"
              >
                <ShieldCheck size={14} />
                <span className="data-mono tracking-wide">802.11 SPECTRUM DEFENSE • EDGE SENSOR</span>
              </motion.div>

              <motion.h1
                initial={reducedMotion ? false : { opacity: 0, y: 18 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.5, delay: 0.05 }}
                className="font-display font-bold tracking-tight leading-[1.03] text-[clamp(2.35rem,5.2vw,4.9rem)]"
              >
                See Every{' '}
                <span className="bg-gradient-to-r from-sky-400 via-cyan-300 to-emerald-400 bg-clip-text text-transparent">
                  Wireless Threat
                </span>{' '}
                Before It Drops a Frame.
              </motion.h1>

              <motion.p
                initial={reducedMotion ? false : { opacity: 0, y: 16 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.5, delay: 0.1 }}
                className="text-sm sm:text-base lg:text-lg text-[var(--color-text-secondary)] max-w-2xl leading-relaxed"
              >
                WIDPS unites a dual-band 2.4/5 GHz Rust monitor &amp; EAPOL capture engine with 8 rule detectors, Random Forest + Isolation Forest AI with SHAP explainability, deception honeypots, signed webhooks, and Wazuh SIEM forwarding.
              </motion.p>

              <motion.div
                initial={reducedMotion ? false : { opacity: 0, y: 14 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.45, delay: 0.16 }}
                className="flex flex-wrap items-center gap-3 pt-1"
              >
                <button
                  type="button"
                  onClick={() => onEnterConsole('overview')}
                  className="h-11 sm:h-12 px-5 sm:px-7 rounded-full bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-sm flex items-center gap-2 transition-all shadow-[0_0_28px_rgba(56,189,248,0.34)] cursor-pointer"
                >
                  {isAuthenticated ? 'Open Operations Console' : 'Sign In & Launch Console'}
                  <ArrowRight size={16} />
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setThreatMode('deauth');
                    setPulseSignal((n) => n + 1);
                  }}
                  className="h-11 sm:h-12 px-5 rounded-full cyber-glass hover:border-red-400/50 text-sm font-medium flex items-center gap-2 text-[var(--color-text)] transition-colors cursor-pointer"
                >
                  <Zap size={15} className="text-red-400" />
                  Trigger RF Threat Pulse
                </button>
              </motion.div>

              {/* Full-width Bento Metrics Row */}
              <motion.div
                initial={reducedMotion ? false : { opacity: 0, y: 16 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.5, delay: 0.22 }}
                className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-4"
              >
                {[
                  { val: '8 Rules', label: 'Layer-1 + EAPOL/PMF' },
                  { val: '2.4 + 5G', label: 'Dual-Band Auto Hop' },
                  { val: '120 Dims', label: 'RF + IF + SHAP XAI' },
                  { val: 'HMAC-256', label: 'Tamper-Proof Audit' },
                ].map((stat) => (
                  <div key={stat.label} className="cyber-glass rounded-2xl p-3.5 sm:p-4">
                    <p className="data-mono text-base sm:text-xl font-bold text-sky-400">{stat.val}</p>
                    <p className="text-[11px] sm:text-xs text-[var(--color-text-secondary)] mt-0.5">{stat.label}</p>
                  </div>
                ))}
              </motion.div>
            </div>

            {/* Right Asymmetric 3D Viewport Frame + Live Authenticated HUD / Blueprint Callouts */}
            <div className="lg:col-span-5 xl:col-span-5 flex flex-col justify-end lg:items-end gap-3 pt-2 lg:pt-16">
              <div className="w-full max-w-md lg:max-w-sm space-y-2.5">
                {(isAuthenticated && liveHud
                  ? [
                      {
                        label: liveHud.monitoringActive ? 'LIVE ADAPTER' : 'SENSOR STANDBY',
                        value: `${liveHud.interfaceName ?? 'wlan1mon'} • Ch ${liveHud.currentChannel ?? 1}`,
                        tone: liveHud.monitoringActive ? 'text-emerald-400' : 'text-sky-400',
                      },
                      {
                        label: 'LIVE AIRSPACE',
                        value: `${liveHud.nearbyApCount ?? 0} APs • ${liveHud.packetsPerSecond ?? 0} pkt/s`,
                        tone: 'text-sky-400',
                      },
                      {
                        label: 'ML PIPELINE',
                        value: liveHud.aiModelStatus || 'RF + SHAP + IF',
                        tone: 'text-emerald-400',
                      },
                    ]
                  : [
                      { label: 'RADIO BANDS', value: '2.4 + 5 GHz • PMF / EAPOL', tone: 'text-sky-400' },
                      { label: 'ML WINDOW', value: '120 Dims • SHAP + IF Zero-Day', tone: 'text-emerald-400' },
                      { label: 'SECURITY', value: 'HMAC-256 • Signed Webhooks', tone: 'text-amber-400' },
                    ]
                ).map((tag, i) => (
                  <motion.div
                    key={tag.label}
                    initial={reducedMotion ? false : { opacity: 0, x: 18 }}
                    animate={{ opacity: 1, x: 0 }}
                    transition={{ duration: 0.4, delay: 0.2 + i * 0.08 }}
                    className="cyber-glass rounded-2xl px-4 py-3 flex items-center justify-between gap-3 border-l-2 border-l-sky-400/60"
                  >
                    <span className="data-mono text-[10px] tracking-widest text-[var(--color-text-muted)]">
                      {tag.label}
                    </span>
                    <span className={`data-mono text-xs font-semibold truncate ${tag.tone}`}>{tag.value}</span>
                  </motion.div>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* SECTION 2: PINNED SPLIT CHAPTER + NESTED MICRO-ANIMATIONS */}
        <section id="sec-telemetry" className="w-full py-16 sm:py-24">
          <div className="w-full grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-start">
            <div className="lg:col-span-5 lg:sticky lg:top-28 space-y-4">
              <span className="data-mono text-xs uppercase tracking-widest text-sky-400">
                02 / Real-Time Packet Telemetry
              </span>
              <h2 className="font-display text-2xl sm:text-3xl lg:text-4xl font-bold tracking-tight leading-tight">
                Sub-Millisecond Frame Inspection Across 2.4 &amp; 5 GHz
              </h2>
              <p className="text-sm sm:text-base text-[var(--color-text-secondary)] leading-relaxed">
                IEEE 802.11 management and EAPOL (<code className="data-mono text-sky-400">0x888E</code>) frames stream from monitor adapters—or offline PCAP traces—over a bounded lock-free queue. Select any scenario on the right to see how rule heuristics, PMF checks, and SHAP models react.
              </p>
              <div className="flex flex-wrap gap-2 pt-1">
                {['2.4 + 5 GHz Hop', 'RSN PMF / SAE', 'EAPOL KRACK', 'Campus Hotspot Safe'].map((pill) => (
                  <span
                    key={pill}
                    className="px-3 py-1 rounded-full text-xs data-mono bg-sky-500/10 border border-sky-400/25 text-sky-300"
                  >
                    {pill}
                  </span>
                ))}
              </div>
            </div>

            <div className="lg:col-span-7 space-y-5">
              <PacketMicroSim
                onScenarioChange={(mode, triggerPulse) => {
                  setThreatMode(mode);
                  if (triggerPulse) {
                    setPulseSignal((n) => n + 1);
                  }
                }}
                reducedMotion={reducedMotion}
              />

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="cyber-glass rounded-2xl p-5 space-y-2">
                  <p className="data-mono text-xs text-emerald-400">CAPTURE PIPELINE</p>
                  <h3 className="text-base font-semibold">Privilege-Separated Threads</h3>
                  <p className="text-xs sm:text-sm text-[var(--color-text-secondary)] leading-relaxed">
                    Dedicated pcap capture thread isolates raw socket access from detection workers and the Axum SSE web plane.
                  </p>
                </div>
                <div className="cyber-glass rounded-2xl p-5 space-y-2">
                  <p className="data-mono text-xs text-amber-400">TIME-DECAY SCORING</p>
                  <h3 className="text-base font-semibold">1.5x Cross-Engine Correlation</h3>
                  <p className="text-xs sm:text-sm text-[var(--color-text-secondary)] leading-relaxed">
                    When heuristics and ML flag the same BSSID within 10s, composite scores escalate automatically toward Critical (85+).
                  </p>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* SECTION 3: 3-TIER DETECTION & SHAP EXPLAINABILITY */}
        <section id="sec-layers" className="w-full py-16 sm:py-24">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 mb-8">
            <div className="max-w-3xl space-y-3">
              <span className="data-mono text-xs uppercase tracking-widest text-sky-400">
                03 / Layered Detection & Explainable AI
              </span>
              <h2 className="font-display text-2xl sm:text-3xl lg:text-4xl font-bold tracking-tight">
                Deterministic Rules Meet Interpretable Machine Learning
              </h2>
            </div>
            <p className="text-sm text-[var(--color-text-secondary)] max-w-md">
              Expand each defense tier below to inspect rule thresholds, AWID3 evaluation metrics, SHAP attribution, and deception traps.
            </p>
          </div>

          <LayerPipelinePanels reducedMotion={reducedMotion} />
        </section>

        {/* SECTION 4: EDGE-TO-SIEM ARCHITECTURE FLOW */}
        <section id="sec-architecture" className="w-full py-16 sm:py-24">
          <div className="cyber-glass rounded-3xl p-5 sm:p-8 lg:p-10 space-y-8">
            <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
              <div className="space-y-2 max-w-2xl">
                <span className="data-mono text-xs uppercase tracking-widest text-emerald-400">
                  04 / End-to-End Architecture
                </span>
                <h2 className="font-display text-2xl sm:text-3xl lg:text-4xl font-bold tracking-tight">
                  From Monitor Antenna to Tamper-Evident Audit
                </h2>
              </div>
              <span className="data-mono text-xs px-3.5 py-2 rounded-full bg-white/5 border border-[var(--color-border-soft)] text-[var(--color-text-secondary)] self-start lg:self-auto">
                SSE Real-Time Push • SQLite WAL • TLS via Nginx
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              {PIPELINE_STEPS.map((item, idx) => {
                const Icon = item.icon;
                return (
                  <motion.div
                    key={item.step}
                    initial={reducedMotion ? false : { opacity: 0, y: 16 }}
                    whileInView={{ opacity: 1, y: 0 }}
                    viewport={{ once: true, amount: 0.3 }}
                    transition={{ duration: 0.35, delay: reducedMotion ? 0 : idx * 0.08 }}
                    className="relative rounded-2xl p-5 bg-[var(--color-bg-elevated)]/85 border border-[var(--color-border-soft)] hover:border-sky-400/45 transition-colors flex flex-col justify-between gap-4"
                  >
                    <div className="flex items-center justify-between">
                      <span className="data-mono text-xs font-bold text-sky-400">{item.step}</span>
                      <div className="w-10 h-10 rounded-xl bg-sky-500/10 border border-sky-400/25 flex items-center justify-center text-sky-400">
                        <Icon size={18} />
                      </div>
                    </div>
                    <div>
                      <h3 className="text-base font-semibold text-[var(--color-text)]">{item.title}</h3>
                      <p className="text-xs sm:text-sm text-[var(--color-text-secondary)] mt-1.5 leading-relaxed">{item.spec}</p>
                    </div>
                    <p className="data-mono text-[11px] text-emerald-400 pt-2 border-t border-[var(--color-border-soft)]">
                      {item.detail}
                    </p>
                  </motion.div>
                );
              })}
            </div>

            <DeploymentWorkbench />
          </div>
        </section>

        {/* SECTION 5: 16-PAGE CONSOLE SHOWCASE + FINAL CTA */}
        <section id="sec-console" className="w-full pt-10 pb-24 space-y-8">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
            <div className="space-y-2 max-w-2xl">
              <span className="data-mono text-xs uppercase tracking-widest text-sky-400">
                05 / Operations Console
              </span>
              <h2 className="font-display text-2xl sm:text-3xl lg:text-4xl font-bold tracking-tight">
                Jump Directly Into Any WIDPS Module
              </h2>
              <p className="text-sm text-[var(--color-text-secondary)]">
                Select a module below to open the live dashboard view ({isAuthenticated ? 'active session detected' : 'sensor authentication required'}).
              </p>
            </div>
            <button
              type="button"
              onClick={() => onEnterConsole('overview')}
              className="h-11 px-5 rounded-full bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-xs sm:text-sm flex items-center gap-2 self-start sm:self-auto cursor-pointer shadow-[0_0_24px_rgba(56,189,248,0.28)]"
            >
              Open Full Console <ArrowRight size={15} />
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {CONSOLE_MODULES.map((mod, idx) => {
              const Icon = mod.icon;
              return (
                <motion.button
                  key={mod.key}
                  type="button"
                  onClick={() => onEnterConsole(mod.key)}
                  initial={reducedMotion ? false : { opacity: 0, y: 12 }}
                  whileInView={{ opacity: 1, y: 0 }}
                  viewport={{ once: true, amount: 0.2 }}
                  transition={{ duration: 0.25, delay: reducedMotion ? 0 : idx * 0.04 }}
                  className="group cyber-glass rounded-2xl p-5 text-left hover:border-sky-400/50 transition-all cursor-pointer flex flex-col justify-between gap-4"
                >
                  <div className="flex items-center justify-between">
                    <div className="w-10 h-10 rounded-xl bg-sky-500/10 border border-sky-400/25 flex items-center justify-center text-sky-400 group-hover:scale-105 transition-transform">
                      <Icon size={18} />
                    </div>
                    <span className="data-mono text-[10px] px-2.5 py-0.5 rounded-full bg-white/5 border border-[var(--color-border-soft)] text-[var(--color-text-muted)]">
                      {mod.tag}
                    </span>
                  </div>
                  <div>
                    <h3 className="text-base font-semibold text-[var(--color-text)] group-hover:text-sky-400 transition-colors flex items-center justify-between">
                      <span>{mod.title}</span>
                      <ArrowRight size={14} className="opacity-0 -translate-x-1 group-hover:opacity-100 group-hover:translate-x-0 transition-all" />
                    </h3>
                    <p className="text-xs sm:text-sm text-[var(--color-text-secondary)] mt-1.5 leading-relaxed">{mod.desc}</p>
                  </div>
                </motion.button>
              );
            })}
          </div>
        </section>
      </main>
    </div>
  );
}
