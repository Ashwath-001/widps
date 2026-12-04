import { useState } from 'react';
import { Check, Copy, Terminal, PlayCircle, Shield } from 'lucide-react';

type ModeKey = 'live' | 'replay' | 'prod';

const MODES: Record<
  ModeKey,
  {
    label: string;
    icon: typeof Terminal;
    badge: string;
    summary: string;
    commands: string;
  }
> = {
  live: {
    label: 'Live Monitor (wlan1mon)',
    icon: Terminal,
    badge: 'Edge RF Capture',
    summary: 'Capture real 2.4 & 5 GHz management + EAPOL frames from a monitor-mode Wi-Fi interface.',
    commands: `# 1. Put wireless adapter into monitor mode\nsudo airmon-ng start wlan1\n\n# 2. Launch WIDPS engine + Python RF/SHAP/IF worker\ncd widps-backend && ./target/release/widps`,
  },
  replay: {
    label: 'Offline PCAP Replay (--replay)',
    icon: PlayCircle,
    badge: 'No Hardware Needed',
    summary: 'Stream real .pcap attack traces through all 8 detectors, 120-dim ML, SHAP, and live dashboard SSE.',
    commands: `# Replay an AWID3 / Wireshark capture deterministically\ncd widps-backend\n./target/release/widps --replay ../captures/deauth_attack.pcap --loop`,
  },
  prod: {
    label: 'Production Hardened Stack',
    icon: Shield,
    badge: 'TLS + CAP_NET_RAW',
    summary: 'Least-privilege systemd unit (CAP_NET_RAW), Nginx HTTPS reverse proxy, force_relogin & forensic immutability.',
    commands: `# Install hardened service & nginx TLS proxy\nsudo bash deploy/make-local-ca.sh widps.local\nsudo bash deploy/install-service.sh\nsudo cp deploy/nginx.conf /etc/nginx/sites-available/widps`,
  },
};

export default function DeploymentWorkbench() {
  const [mode, setMode] = useState<ModeKey>('live');
  const [copied, setCopied] = useState(false);
  const current = MODES[mode];

  const copyCommands = async () => {
    try {
      await navigator.clipboard.writeText(current.commands);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      /* ignore clipboard fallback */
    }
  };

  return (
    <div className="rounded-2xl bg-[var(--color-bg-elevated)]/90 border border-[var(--color-border-soft)] p-4 sm:p-5 space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <span className="data-mono text-[11px] text-sky-400 uppercase tracking-wider">
            Practical Run Modes
          </span>
          <h3 className="text-sm sm:text-base font-semibold text-[var(--color-text)] mt-0.5">
            Run Live RF, Deterministic PCAP Replay, or Hardened Production Sensor
          </h3>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {(Object.keys(MODES) as ModeKey[]).map((key) => {
            const m = MODES[key];
            const Icon = m.icon;
            const active = mode === key;
            return (
              <button
                key={key}
                type="button"
                onClick={() => {
                  setMode(key);
                  setCopied(false);
                }}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 border transition-colors cursor-pointer ${
                  active
                    ? 'bg-sky-500/15 border-sky-400/50 text-sky-300'
                    : 'bg-[var(--color-bg)] border-[var(--color-border-soft)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)]'
                }`}
              >
                <Icon size={13} />
                <span>{m.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      <div className="rounded-xl bg-[var(--color-bg)] border border-[var(--color-border-soft)] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="px-2 py-0.5 rounded-full text-[10px] data-mono bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
              {current.badge}
            </span>
            <p className="text-xs text-[var(--color-text-secondary)]">{current.summary}</p>
          </div>
          <button
            type="button"
            onClick={copyCommands}
            className="h-7 px-2.5 rounded-md text-[11px] font-medium border border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)] hover:bg-white/[0.04] inline-flex items-center gap-1 cursor-pointer shrink-0"
          >
            {copied ? <Check size={12} className="text-emerald-400" /> : <Copy size={12} />}
            {copied ? 'Copied' : 'Copy'}
          </button>
        </div>

        <pre className="text-xs data-mono text-sky-300 overflow-x-auto leading-relaxed">
          {current.commands}
        </pre>
      </div>
    </div>
  );
}
