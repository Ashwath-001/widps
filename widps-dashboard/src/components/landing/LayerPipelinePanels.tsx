import { useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { ShieldAlert, BrainCircuit, Gauge, Bug, ChevronDown } from 'lucide-react';

interface LayerPipelinePanelsProps {
  reducedMotion: boolean;
}

const RULE_DETECTORS = [
  { name: 'Deauth Flood', trigger: 'Configurable threshold / 5s (0xC0/0xA0)', sev: 'Critical' },
  { name: 'Rogue AP / Evil Twin', trigger: 'SSID/OUI mismatch or SAE/PMF downgrade', sev: 'Critical' },
  { name: 'EAPOL / KRACK Replay', trigger: '3+ M3 replays or 10+ M1 PMKID / 10s', sev: 'Critical' },
  { name: 'Karma / MANA', trigger: 'Responds to 5+ unadvertised SSIDs', sev: 'High' },
  { name: 'Sequence Anomaly', trigger: '3+ backward/large SN jumps', sev: 'High' },
  { name: 'Beacon Flood', trigger: '50+ beacons/s synthetic BSSIDs', sev: 'High' },
  { name: 'Auth Flood', trigger: '20+ auth/assoc frames / 5s', sev: 'High' },
  { name: 'Probe Flood', trigger: '30+ probes from 1 MAC / 5s', sev: 'Medium' },
];

const SHAP_FEATURES = [
  { name: 'deauth_ratio', impact: '+0.42', pct: 84, tone: 'bg-red-400' },
  { name: 'seq_jump_variance', impact: '+0.29', pct: 58, tone: 'bg-orange-400' },
  { name: 'rssi_delta_dbm', impact: '+0.18', pct: 36, tone: 'bg-amber-400' },
  { name: 'beacon_interval_std', impact: '-0.07', pct: 18, tone: 'bg-sky-400' },
];

export default function LayerPipelinePanels({ reducedMotion }: LayerPipelinePanelsProps) {
  const [expanded, setExpanded] = useState<'rules' | 'ml' | 'scorer' | 'honeypot'>('rules');

  const panels = [
    {
      id: 'rules' as const,
      badge: 'Layer 1',
      title: '8 Deterministic Rule Detectors',
      summary: 'Sub-millisecond Rust heuristics inspecting 802.11 management frames, RSN PMF caps, and EAPOL M1–M4.',
      icon: ShieldAlert,
      accent: 'text-red-400 border-red-400/30 bg-red-500/10',
    },
    {
      id: 'ml' as const,
      badge: 'Layer 2',
      title: 'Random Forest + Isolation Forest + SHAP',
      summary: '120-feature 1s windows (20 statistical + 100 TF-IDF) with per-prediction feature attribution.',
      icon: BrainCircuit,
      accent: 'text-sky-400 border-sky-400/30 bg-sky-500/10',
    },
    {
      id: 'scorer' as const,
      badge: 'Layer 3',
      title: 'Composite Threat Scorer (0–100)',
      summary: 'Multi-source evidence accumulation with 1.5x correlation bonus and 0.5 pts/s decay.',
      icon: Gauge,
      accent: 'text-emerald-400 border-emerald-400/30 bg-emerald-500/10',
    },
    {
      id: 'honeypot' as const,
      badge: 'Deception + SOAR',
      title: 'Dynamic Honeypot, Webhooks & Wazuh SIEM',
      summary: 'Captive portal forensics (+25 score), signed HTTPS webhooks (X-WIDPS-Signature), and Syslog/CEF export.',
      icon: Bug,
      accent: 'text-amber-400 border-amber-400/30 bg-amber-500/10',
    },
  ];

  return (
    <div className="space-y-3">
      {panels.map((panel) => {
        const Icon = panel.icon;
        const isOpen = expanded === panel.id;

        return (
          <div
            key={panel.id}
            className={`cyber-glass rounded-2xl transition-colors ${
              isOpen ? 'border-sky-400/40' : 'hover:border-sky-400/25'
            }`}
          >
            <button
              type="button"
              onClick={() => setExpanded(panel.id)}
              aria-expanded={isOpen}
              className="w-full p-4 sm:p-5 flex items-center justify-between gap-3 text-left cursor-pointer"
            >
              <div className="flex items-start sm:items-center gap-3.5 min-w-0">
                <div className={`w-10 h-10 rounded-xl border flex items-center justify-center shrink-0 ${panel.accent}`}>
                  <Icon size={18} />
                </div>
                <div className="min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="data-mono text-[10px] uppercase tracking-wider px-2 py-0.5 rounded-full bg-white/5 border border-[var(--color-border-soft)] text-[var(--color-text-secondary)]">
                      {panel.badge}
                    </span>
                    <h3 className="text-sm sm:text-base font-semibold text-[var(--color-text)]">
                      {panel.title}
                    </h3>
                  </div>
                  <p className="text-xs sm:text-sm text-[var(--color-text-secondary)] mt-1">
                    {panel.summary}
                  </p>
                </div>
              </div>

              <ChevronDown
                size={18}
                className={`shrink-0 text-[var(--color-text-muted)] transition-transform duration-200 ${
                  isOpen ? 'rotate-180 text-sky-400' : ''
                }`}
              />
            </button>

            <AnimatePresence initial={false}>
              {isOpen && (
                <motion.div
                  initial={reducedMotion ? false : { height: 0, opacity: 0 }}
                  animate={{ height: 'auto', opacity: 1 }}
                  exit={reducedMotion ? undefined : { height: 0, opacity: 0 }}
                  transition={{ duration: 0.24, ease: 'easeOut' }}
                  className="overflow-hidden"
                >
                  <div className="px-4 sm:px-5 pb-5 pt-1 border-t border-[var(--color-border-soft)]">
                    {panel.id === 'rules' && (
                      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 pt-3">
                        {RULE_DETECTORS.map((d, i) => (
                          <motion.div
                            key={d.name}
                            initial={reducedMotion ? false : { opacity: 0, y: 8 }}
                            animate={{ opacity: 1, y: 0 }}
                            transition={{ duration: 0.2, delay: reducedMotion ? 0 : i * 0.04 }}
                            className="p-3 rounded-xl bg-[var(--color-bg-elevated)]/85 border border-[var(--color-border-soft)]"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="text-xs font-semibold text-[var(--color-text)]">{d.name}</span>
                              <span className={`text-[10px] data-mono px-1.5 py-0.5 rounded ${
                                d.sev === 'Critical'
                                  ? 'bg-red-500/15 text-red-400'
                                  : d.sev === 'High'
                                    ? 'bg-orange-500/15 text-orange-400'
                                    : 'bg-amber-500/15 text-amber-400'
                              }`}>
                                {d.sev}
                              </span>
                            </div>
                            <p className="text-[11px] text-[var(--color-text-muted)] mt-1 data-mono">{d.trigger}</p>
                          </motion.div>
                        ))}
                      </div>
                    )}

                    {panel.id === 'ml' && (
                      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-3">
                        <div className="p-3.5 rounded-xl bg-[var(--color-bg-elevated)]/85 border border-[var(--color-border-soft)] space-y-2.5">
                          <div className="flex items-center justify-between text-xs">
                            <span className="font-semibold text-[var(--color-text)]">SHAP Waterfall Attribution</span>
                            <span className="data-mono text-sky-400">Deauth_Flood (0.94)</span>
                          </div>
                          {SHAP_FEATURES.map((f, i) => (
                            <div key={f.name} className="space-y-1">
                              <div className="flex justify-between text-[11px] data-mono">
                                <span className="text-[var(--color-text-secondary)]">{f.name}</span>
                                <span className="text-[var(--color-text)]">{f.impact}</span>
                              </div>
                              <div className="h-1.5 rounded-full bg-[var(--color-bg)] overflow-hidden">
                                <motion.div
                                  initial={reducedMotion ? { width: `${f.pct}%` } : { width: 0 }}
                                  animate={{ width: `${f.pct}%` }}
                                  transition={{ duration: 0.55, delay: reducedMotion ? 0 : i * 0.08 }}
                                  className={`h-full rounded-full ${f.tone}`}
                                />
                              </div>
                            </div>
                          ))}
                        </div>

                        <div className="grid grid-cols-2 gap-2.5">
                          {[
                            { label: 'AWID3 Accuracy', val: '0.94', sub: 'Unseen test files' },
                            { label: 'Grouped 5-Fold CV', val: '0.95', sub: 'By capture file' },
                            { label: 'Attack Classes', val: '6', sub: 'Normal -> Kr00k' },
                            { label: 'Zero-Day Layer', val: 'IF', sub: 'Unsupervised anomaly' },
                          ].map((stat, i) => (
                            <motion.div
                              key={stat.label}
                              initial={reducedMotion ? false : { opacity: 0, scale: 0.96 }}
                              animate={{ opacity: 1, scale: 1 }}
                              transition={{ duration: 0.2, delay: reducedMotion ? 0 : i * 0.05 }}
                              className="p-3 rounded-xl bg-[var(--color-bg-elevated)]/85 border border-[var(--color-border-soft)] flex flex-col justify-between"
                            >
                              <p className="text-[11px] text-[var(--color-text-muted)]">{stat.label}</p>
                              <p className="text-lg font-bold data-mono text-sky-400 mt-1">{stat.val}</p>
                              <p className="text-[10px] text-[var(--color-text-secondary)]">{stat.sub}</p>
                            </motion.div>
                          ))}
                        </div>
                      </div>
                    )}

                    {panel.id === 'scorer' && (
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-3">
                        {[
                          { tier: 'Threshold 60+', label: 'High Severity Alert', detail: 'Triggered by correlated rule or sustained anomaly' },
                          { tier: 'Threshold 85+', label: 'Critical + Passive Block', detail: 'Immediate escalation & SIEM high-priority dispatch' },
                          { tier: '1.5x Bonus', label: 'Cross-Source Correlation', detail: '2+ engines hitting the same BSSID within 10s' },
                        ].map((item, i) => (
                          <motion.div
                            key={item.tier}
                            initial={reducedMotion ? false : { opacity: 0, y: 8 }}
                            animate={{ opacity: 1, y: 0 }}
                            transition={{ duration: 0.2, delay: reducedMotion ? 0 : i * 0.06 }}
                            className="p-3.5 rounded-xl bg-[var(--color-bg-elevated)]/85 border border-[var(--color-border-soft)]"
                          >
                            <p className="data-mono text-xs font-bold text-emerald-400">{item.tier}</p>
                            <p className="text-xs font-semibold text-[var(--color-text)] mt-1">{item.label}</p>
                            <p className="text-[11px] text-[var(--color-text-secondary)] mt-1">{item.detail}</p>
                          </motion.div>
                        ))}
                      </div>
                    )}

                    {panel.id === 'honeypot' && (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-3">
                        <div className="p-3.5 rounded-xl bg-[var(--color-bg-elevated)]/85 border border-[var(--color-border-soft)]">
                          <p className="text-xs font-semibold text-amber-400">Captive Portal Deception</p>
                          <p className="text-[11px] text-[var(--color-text-secondary)] mt-1 leading-relaxed">
                            Spawns dynamic SSIDs from attacker probe requests (`hostapd` + `dnsmasq`), captures DNS/HTTP forensics, and adds +25 threat score on engagement.
                          </p>
                        </div>
                        <div className="p-3.5 rounded-xl bg-[var(--color-bg-elevated)]/85 border border-[var(--color-border-soft)]">
                          <p className="text-xs font-semibold text-sky-400">Wazuh SIEM Rules (100001–100010)</p>
                          <p className="text-[11px] text-[var(--color-text-secondary)] mt-1 leading-relaxed">
                            Forwards structured Syslog/CEF/JSON events to port 1514 with custom decoders (`widps_decoder.xml`) and HMAC-SHA256 audit chains.
                          </p>
                        </div>
                      </div>
                    )}
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        );
      })}
    </div>
  );
}
