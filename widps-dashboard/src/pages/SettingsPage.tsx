import { useState, useEffect, useCallback } from 'react';
import {
  Shield,
  SlidersHorizontal,
  Bell,
  Database,
  Trash2,
  Plus,
  QrCode,
  Volume2,
  RefreshCw,
  Server,
  Webhook,
  Users,
  Send,
  Radio,
} from 'lucide-react';
import Card from '../components/common/Card';
import QRScanner from '../components/common/QRScanner';
import { ActionDialog } from '../components/common/ActionDialog';
import { useToastContext } from '../hooks/useToastContext';
import { useSession } from '../components/auth/SessionContext';
import { triggerCriticalAudioAlarm, useSystemStatus } from '../hooks/useLiveData';

function getSetting(id: string, defaultValue: boolean): boolean {
  const saved = localStorage.getItem(`widps_setting_${id}`);
  return saved !== null ? saved === 'true' : defaultValue;
}

function ToggleRow({
  id,
  label,
  description,
  defaultChecked = false,
  onChange,
}: {
  id: string;
  label: string;
  description: string;
  defaultChecked?: boolean;
  onChange?: (checked: boolean) => void;
}) {
  const [checked, setChecked] = useState<boolean>(() => getSetting(id, defaultChecked));

  const toggle = () => {
    const next = !checked;
    setChecked(next);
    localStorage.setItem(`widps_setting_${id}`, String(next));
    onChange?.(next);
  };

  return (
    <div
      onClick={toggle}
      className="flex items-center justify-between py-3.5 border-b border-[var(--color-border-soft)] last:border-0 cursor-pointer group select-none hover:bg-white/[0.02] px-1.5 rounded-md transition-colors"
    >
      <div className="pr-6">
        <p className="text-sm font-medium text-[var(--color-text)]">{label}</p>
        <p className="text-xs text-[var(--color-text-secondary)] mt-0.5 leading-relaxed">{description}</p>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        onClick={(e) => {
          e.stopPropagation();
          toggle();
        }}
        className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none focus:ring-2 focus:ring-[var(--color-accent-blue)] ${
          checked ? 'bg-[var(--color-accent-green)]' : 'bg-[var(--color-border)]'
        }`}
      >
        <span
          className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow-md ring-0 transition duration-200 ease-in-out ${
            checked ? 'translate-x-5' : 'translate-x-0'
          }`}
        />
      </button>
    </div>
  );
}

interface SensorConfig {
  channel_hopping: boolean;
  client_tracking: boolean;
  passive_blocking: boolean;
  retention_days: number;
  auto_archive_hours: number;
  hop_interval_ms: number;
  deauth_threshold: number;
  ml_confidence_pct: number;
  hotspot_alerts: boolean;
  band_mode: '2.4ghz' | '5ghz' | 'dual';
}

interface WirelessIface {
  name: string;
  mode: string;
  mac: string;
  state: string;
  isMonitor: boolean;
}

interface WebhookCfg {
  enabled: boolean;
  url: string;
  min_severity: 'Critical' | 'High' | 'Medium';
  has_secret: boolean;
}

interface OperatorUser {
  username: string;
  role: 'admin' | 'viewer';
  disabled: boolean;
  created_at: number;
  active_sessions: number;
}

interface WhitelistEntry {
  ssid: string;
  bssid: string;
}

interface InfraRule {
  ssid: string;
  oui_prefixes: string[];
  required_security: string | null;
}

interface DataSummary {
  active_alerts: number;
  total_alerts: number;
  networks: number;
  ml_predictions: number;
  shap_explanations: number;
  confirmed_samples: number;
  audit_log: number;
}

interface SiemStatus {
  enabled: boolean;
  target_host: string;
  target_port: string;
  format: string;
  protocol: string;
}

/** A switch whose state lives on the sensor (not in localStorage); shows "unknown" until loaded. */
function SensorToggle({
  label,
  description,
  value,
  disabled,
  onChange,
}: {
  label: string;
  description: string;
  value: boolean | undefined;
  disabled: boolean;
  onChange: (v: boolean) => void;
}) {
  const unknown = value === undefined;
  return (
    <div className="flex items-center justify-between py-3.5 border-b border-[var(--color-border-soft)] px-1.5">
      <div className="pr-6">
        <p className="text-sm font-medium text-[var(--color-text)]">{label}</p>
        <p className="text-xs text-[var(--color-text-secondary)] mt-0.5 leading-relaxed">{description}</p>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={unknown ? 'mixed' : value}
        aria-label={label}
        disabled={disabled || unknown}
        onClick={() => !unknown && onChange(!value)}
        className={`relative inline-flex h-6 w-11 shrink-0 rounded-full border-2 border-transparent transition-colors disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer ${
          value ? 'bg-[var(--color-accent-green)]' : 'bg-[var(--color-border)]'
        }`}
      >
        <span
          className={`inline-block h-5 w-5 transform rounded-full bg-white shadow-md transition ${
            value ? 'translate-x-5' : 'translate-x-0'
          }`}
        />
      </button>
    </div>
  );
}

export default function SettingsPage() {
  const toast = useToastContext();
  const status = useSystemStatus();
  const { session } = useSession() ?? {};
  const isAdmin = session?.role === 'admin';

  const [cfg, setCfg] = useState<SensorConfig | null>(null);
  const [cfgError, setCfgError] = useState(false);

  const [qrOpen, setQrOpen] = useState(false);
  const [whitelist, setWhitelist] = useState<WhitelistEntry[]>([]);
  const [infraRules, setInfraRules] = useState<InfraRule[]>([]);
  const [wlSearch, setWlSearch] = useState('');
  const [newSsid, setNewSsid] = useState('');
  const [newBssid, setNewBssid] = useState('');

  const [dataSummary, setDataSummary] = useState<DataSummary | null>(null);
  const [siem, setSiem] = useState<SiemStatus | null>(null);
  const [resetBusy, setResetBusy] = useState(false);
  const [confirmKind, setConfirmKind] = useState<'archive' | 'reset' | null>(null);

  const [ifaces, setIfaces] = useState<WirelessIface[]>([]);
  const [containPolicy, setContainPolicy] = useState<{
    mode: 'dry_run' | 'enforce';
    auto_quarantine_score: number;
    default_ttl_secs: number;
    webhook_url: string;
    has_secret: boolean;
  }>({
    mode: 'dry_run',
    auto_quarantine_score: 90,
    default_ttl_secs: 3600,
    webhook_url: '',
    has_secret: false,
  });
  const [containBusy, setContainBusy] = useState(false);
  const [webhookCfg, setWebhookCfg] = useState<WebhookCfg>({
    enabled: false,
    url: '',
    min_severity: 'Critical',
    has_secret: false,
  });
  const [webhookSecret, setWebhookSecret] = useState('');
  const [webhookBusy, setWebhookBusy] = useState(false);

  const [users, setUsers] = useState<OperatorUser[]>([]);
  const [newUser, setNewUser] = useState('');
  const [newUserPass, setNewUserPass] = useState('');
  const [newUserRole, setNewUserRole] = useState<'viewer' | 'admin'>('viewer');
  const [userBusy, setUserBusy] = useState(false);

  const [pollMs, setPollMs] = useState<number>(() => {
    const saved = Number(localStorage.getItem('widps_setting_poll_ms') || '');
    return Number.isFinite(saved) && saved >= 1000 ? saved : 2000;
  });
  const [notifPerm, setNotifPerm] = useState<string>(() =>
    typeof Notification !== 'undefined' ? Notification.permission : 'unsupported'
  );

  const loadAll = useCallback(async () => {
    try {
      const reqs: Promise<Response>[] = [
        fetch('/api/v1/config'),
        fetch('/api/whitelist'),
        fetch('/api/whitelist/infra'),
        fetch('/api/data/summary'),
        fetch('/api/siem/status'),
        fetch('/api/interfaces'),
        fetch('/api/containment'),
      ];
      if (isAdmin) {
        reqs.push(fetch('/api/webhook'), fetch('/api/users'));
      }
      const [cfgRes, wlRes, infraRes, sumRes, siemRes, ifRes, containRes, whRes, usrRes] = await Promise.all(reqs);
      if (cfgRes.ok) {
        setCfg(await cfgRes.json());
        setCfgError(false);
      } else {
        setCfgError(true);
      }
      if (wlRes.ok) setWhitelist(await wlRes.json());
      if (infraRes.ok) setInfraRules(await infraRes.json());
      if (sumRes.ok) setDataSummary(await sumRes.json());
      if (siemRes.ok) setSiem(await siemRes.json());
      if (ifRes.ok) {
        const d = await ifRes.json();
        if (Array.isArray(d.interfaces)) setIfaces(d.interfaces);
      }
      if (containRes && containRes.ok) {
        const cJson = await containRes.json();
        if (cJson?.policy) setContainPolicy(cJson.policy);
      }
      if (whRes && whRes.ok) setWebhookCfg(await whRes.json());
      if (usrRes && usrRes.ok) setUsers(await usrRes.json());
    } catch {
      setCfgError(true);
    }
  }, [isAdmin]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (getSetting('reduced_motion', false)) {
      document.documentElement.style.setProperty('--motion-duration', '0s');
    }
    if (getSetting('compact_tables', false)) {
      document.documentElement.classList.add('compact-tables');
    }
  }, []);

  const updateSensor = async (patch: Partial<SensorConfig>, label: string) => {
    try {
      const r = await fetch('/api/v1/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      const body = await r.json().catch(() => ({}));
      if (!r.ok) {
        toast.show(`Not saved: ${body?.error?.message || body?.error || `HTTP ${r.status}`}`, 'error');
        return;
      }
      setCfg(body.config as SensorConfig);
      toast.show(`Applied immediately: ${label}`, 'success');
    } catch {
      toast.show('Sensor unreachable; setting not saved', 'error');
    }
  };

  const addTrustedAp = async (ssid: string, bssid: string) => {
    try {
      const r = await fetch('/api/whitelist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ssid: ssid.trim(), bssid: bssid.trim() }),
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) {
        toast.show(data?.error?.message || data?.error || 'Failed to add AP', 'error');
        return false;
      }
      if (data.status === 'already_trusted') {
        toast.show('AP is already in the whitelist', 'info');
      } else {
        toast.show(`Trusted AP added: ${ssid} (${data.bssid || bssid})`, 'success');
      }
      await loadAll();
      return true;
    } catch {
      toast.show('Failed to reach backend', 'error');
      return false;
    }
  };

  const removeTrustedAp = async (entry: WhitelistEntry) => {
    try {
      const r = await fetch('/api/whitelist/remove', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(entry),
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) {
        toast.show(data?.error?.message || data?.error || 'Failed to remove AP', 'error');
        return;
      }
      toast.show(`Removed ${entry.ssid} (${entry.bssid})`, 'info');
      await loadAll();
    } catch {
      toast.show('Failed to reach backend', 'error');
    }
  };

  const handleArchiveAll = () => {
    setConfirmKind('archive');
  };

  const handleResetCapture = () => {
    setConfirmKind('reset');
  };

  const executeConfirmDialog = async () => {
    if (!confirmKind) return;
    setResetBusy(true);
    try {
      if (confirmKind === 'archive') {
        const r = await fetch('/api/v1/alerts/archive', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ confirm: 'CLEAR' }),
        });
        const body = await r.json().catch(() => ({}));
        if (!r.ok) {
          toast.show(body?.error?.message || 'Archive failed', 'error');
          return;
        }
        toast.show(`Archived ${body.archived} alerts cleanly`, 'success');
        setConfirmKind(null);
        await loadAll();
      } else {
        const r = await fetch('/api/v1/data/reset', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ confirm: 'RESET' }),
        });
        const body = await r.json().catch(() => ({}));
        if (!r.ok) {
          toast.show(body?.error?.message || body?.error || 'Reset failed', 'error');
          return;
        }
        localStorage.removeItem('widps_read_alerts');
        toast.show('Database & live stores reset for fresh capture', 'success');
        setConfirmKind(null);
        await loadAll();
      }
    } catch {
      toast.show('Sensor unreachable', 'error');
    } finally {
      setResetBusy(false);
    }
  };

  const handleReducedMotion = (enabled: boolean) => {
    if (enabled) document.documentElement.style.setProperty('--motion-duration', '0s');
    else document.documentElement.style.removeProperty('--motion-duration');
    toast.show(enabled ? 'Animations reduced' : 'Animations enabled', 'info');
  };

  const handleCompactTables = (enabled: boolean) => {
    if (enabled) document.documentElement.classList.add('compact-tables');
    else document.documentElement.classList.remove('compact-tables');
    toast.show(enabled ? 'High-density tables enabled' : 'Standard table spacing restored', 'info');
  };

  const handleDesktopNotif = (enabled: boolean) => {
    if (enabled && 'Notification' in window) {
      Notification.requestPermission().then((perm) => {
        setNotifPerm(perm);
        if (perm === 'granted') {
          toast.show('Desktop notifications enabled', 'success');
        } else {
          toast.show('Browser denied notification permission', 'error');
          localStorage.setItem('widps_setting_desktop_notif', 'false');
        }
      });
    } else if (!enabled) {
      toast.show('Desktop notifications disabled', 'info');
    }
  };

  const testNotification = async () => {
    if (!('Notification' in window)) {
      toast.show('Notifications unsupported in this browser', 'error');
      return;
    }
    const perm = await Notification.requestPermission();
    setNotifPerm(perm);
    if (perm !== 'granted') {
      toast.show('Grant notification permission in browser site settings first', 'warning');
      return;
    }
    new Notification('WIDPS Test Notification', {
      body: 'Desktop alert pipeline verified.',
      icon: '/favicon.svg',
    });
    toast.show('Test notification sent', 'success');
  };

  const handlePollRateChange = (ms: number) => {
    setPollMs(ms);
    localStorage.setItem('widps_setting_poll_ms', String(ms));
    toast.show(`Dashboard polling updated to ${ms / 1000}s`, 'success');
  };

  const filteredWhitelist = whitelist.filter((e) => {
    const q = wlSearch.trim().toLowerCase();
    if (!q) return true;
    return e.ssid.toLowerCase().includes(q) || e.bssid.toLowerCase().includes(q);
  });

  return (
    <div className="space-y-6 w-full">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Settings</h1>
          <p className="text-sm text-[var(--color-text-secondary)] mt-1">
            Configure Wi-Fi scanning, alert sensitivity, trusted networks, notifications, and data retention.
          </p>
        </div>
        <div className="flex items-center gap-2 self-start sm:self-auto">
          <button
            type="button"
            onClick={loadAll}
            className="h-8 px-3 rounded-lg text-xs font-medium border border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)] inline-flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw size={12} /> Refresh
          </button>
          <span className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full text-xs data-mono cyber-glass">
            Role: <strong className={isAdmin ? 'text-emerald-400' : 'text-sky-400'}>{session?.role ?? 'unknown'}</strong>
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left Column (7 cols): Live Sensor & Whitelist Controls */}
        <div className="xl:col-span-7 space-y-5">
          {/* Runtime Capture & Detector Engine */}
          <Card className="p-5 sm:p-6" delay={0.03}>
            <div className="flex items-center justify-between mb-1">
              <h3 className="text-sm font-semibold text-[var(--color-accent-cyan)] flex items-center gap-2">
                <SlidersHorizontal size={15} /> Capture & Detector Engine
              </h3>
              <span className="text-xs data-mono text-[var(--color-text-secondary)]">
                {status.monitoringActive ? 'LIVE' : 'STANDBY'} · {status.interfaceName}
              </span>
            </div>
            <p className="text-xs text-[var(--color-text-secondary)] mb-4">
              Persisted in sensor runtime and applied immediately.{!isAdmin && ' Read-only: admin role required to edit.'}
              {cfgError && ' Failed to reach /api/v1/config.'}
            </p>

            <SensorToggle
              label="Channel hopping"
              description="Cycle channels on supported 2.4 GHz / 5 GHz bands on the monitor interface"
              value={cfg?.channel_hopping}
              disabled={!isAdmin}
              onChange={(v) => updateSensor({ channel_hopping: v }, 'channel hopping')}
            />

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 py-3.5 border-b border-[var(--color-border-soft)] px-1.5">
              <div className="sm:pr-6">
                <p className="text-sm font-medium text-[var(--color-text)]">Radio band sweep</p>
                <p className="text-xs text-[var(--color-text-secondary)] mt-0.5">
                  Hop 2.4 GHz (Ch 1–11), 5 GHz (UNII channels), or both bands automatically discovered via iw
                </p>
              </div>
              <select
                aria-label="Radio band sweep"
                value={cfg?.band_mode ?? '2.4ghz'}
                disabled={!isAdmin || !cfg}
                onChange={(e) => updateSensor({ band_mode: e.target.value as SensorConfig['band_mode'] }, 'radio band sweep')}
                className="h-9 px-3 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] disabled:opacity-50 shrink-0"
              >
                <option value="2.4ghz">2.4 GHz Only</option>
                <option value="5ghz">5 GHz Only</option>
                <option value="dual">Dual-Band (2.4 + 5 GHz)</option>
              </select>
            </div>

            {ifaces.length > 0 && (
              <div className="py-3 border-b border-[var(--color-border-soft)] px-1.5">
                <p className="text-xs font-medium text-[var(--color-text-secondary)] mb-2 flex items-center gap-1.5">
                  <Radio size={12} className="text-[var(--color-accent-cyan)]" /> Host Wireless Adapters Detected ({ifaces.length})
                </p>
                <div className="flex flex-wrap gap-2">
                  {ifaces.map((ifc) => (
                    <span
                      key={ifc.name}
                      className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] data-mono border ${
                        ifc.isMonitor
                          ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                          : 'bg-[var(--color-bg)] text-[var(--color-text-secondary)] border-[var(--color-border-soft)]'
                      }`}
                    >
                      <strong>{ifc.name}</strong> ({ifc.mode}) · {ifc.mac || 'no-mac'}
                    </span>
                  ))}
                </div>
              </div>
            )}

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 py-3.5 border-b border-[var(--color-border-soft)] px-1.5">
              <div className="sm:pr-6">
                <p className="text-sm font-medium text-[var(--color-text)]">Channel dwell interval</p>
                <p className="text-xs text-[var(--color-text-secondary)] mt-0.5">
                  Time spent listening on each channel before hopping to the next
                </p>
              </div>
              <select
                aria-label="Channel dwell interval"
                value={cfg?.hop_interval_ms ?? ''}
                disabled={!isAdmin || !cfg}
                onChange={(e) => updateSensor({ hop_interval_ms: Number(e.target.value) }, 'channel dwell interval')}
                className="h-9 px-3 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] disabled:opacity-50 shrink-0"
              >
                {cfg && ![150, 300, 500, 1000].includes(cfg.hop_interval_ms) && (
                  <option value={cfg.hop_interval_ms}>{cfg.hop_interval_ms} ms</option>
                )}
                <option value={150}>150 ms (Fast sweep)</option>
                <option value={300}>300 ms (Balanced)</option>
                <option value={500}>500 ms (Deep inspection)</option>
                <option value={1000}>1000 ms (Long dwell)</option>
              </select>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 py-3.5 border-b border-[var(--color-border-soft)] px-1.5">
              <div className="sm:pr-6">
                <p className="text-sm font-medium text-[var(--color-text)]">Deauth flood threshold</p>
                <p className="text-xs text-[var(--color-text-secondary)] mt-0.5">
                  Deauthentication/disassociation frames within 5 seconds required before raising Critical flood alert
                </p>
              </div>
              <select
                aria-label="Deauth flood threshold"
                value={cfg?.deauth_threshold ?? ''}
                disabled={!isAdmin || !cfg}
                onChange={(e) => updateSensor({ deauth_threshold: Number(e.target.value) }, 'deauth threshold')}
                className="h-9 px-3 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] disabled:opacity-50 shrink-0"
              >
                {cfg && ![6, 12, 25, 50].includes(cfg.deauth_threshold) && (
                  <option value={cfg.deauth_threshold}>{cfg.deauth_threshold} frames / 5s</option>
                )}
                <option value={6}>6 frames / 5s (Strict)</option>
                <option value={12}>12 frames / 5s (Default)</option>
                <option value={25}>25 frames / 5s (Relaxed campus)</option>
                <option value={50}>50 frames / 5s (High density)</option>
              </select>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 py-3.5 border-b border-[var(--color-border-soft)] px-1.5">
              <div className="sm:pr-6">
                <p className="text-sm font-medium text-[var(--color-text)]">ML confidence gate</p>
                <p className="text-xs text-[var(--color-text-secondary)] mt-0.5">
                  Minimum Random Forest probability required before scoring threats and storing SHAP explanations
                </p>
              </div>
              <select
                aria-label="ML confidence threshold"
                value={cfg?.ml_confidence_pct ?? ''}
                disabled={!isAdmin || !cfg}
                onChange={(e) => updateSensor({ ml_confidence_pct: Number(e.target.value) }, 'ML confidence threshold')}
                className="h-9 px-3 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] disabled:opacity-50 shrink-0"
              >
                {cfg && ![60, 70, 80, 90].includes(cfg.ml_confidence_pct) && (
                  <option value={cfg.ml_confidence_pct}>{cfg.ml_confidence_pct}%</option>
                )}
                <option value={60}>60% (Sensitive)</option>
                <option value={70}>70% (Default)</option>
                <option value={80}>80% (Conservative)</option>
                <option value={90}>90% (High certainty only)</option>
              </select>
            </div>

            <SensorToggle
              label="Client association tracking"
              description="Record probe requests, auth/assoc hints, randomized MACs, and deauth victims"
              value={cfg?.client_tracking}
              disabled={!isAdmin}
              onChange={(v) => updateSensor({ client_tracking: v }, 'client tracking')}
            />
            <SensorToggle
              label="Passive blocking (blacklist)"
              description="Raise a Critical alert when a blacklisted MAC transmits again (rate-limited)"
              value={cfg?.passive_blocking}
              disabled={!isAdmin}
              onChange={(v) => updateSensor({ passive_blocking: v }, 'passive blocking')}
            />
            <SensorToggle
              label="Alert on personal hotspots"
              description="Raise a Medium notice when new student/mobile hotspots are detected (off by default to prevent noise)"
              value={cfg?.hotspot_alerts}
              disabled={!isAdmin}
              onChange={(v) => updateSensor({ hotspot_alerts: v }, 'hotspot alerting')}
            />

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 py-3.5 border-b border-[var(--color-border-soft)] px-1.5">
              <div className="sm:pr-6">
                <p className="text-sm font-medium text-[var(--color-text)]">Auto-acknowledge stale alerts</p>
                <p className="text-xs text-[var(--color-text-secondary)] mt-0.5">
                  Automatically mark unacknowledged alerts older than this window as read
                </p>
              </div>
              <select
                aria-label="Auto acknowledge hours"
                value={cfg?.auto_archive_hours ?? ''}
                disabled={!isAdmin || !cfg}
                onChange={(e) => updateSensor({ auto_archive_hours: Number(e.target.value) }, 'auto-acknowledge window')}
                className="h-9 px-3 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] disabled:opacity-50 shrink-0"
              >
                {cfg && ![0, 6, 12, 24, 72].includes(cfg.auto_archive_hours) && (
                  <option value={cfg.auto_archive_hours}>{cfg.auto_archive_hours} hours</option>
                )}
                <option value={0}>Disabled</option>
                <option value={6}>6 hours</option>
                <option value={12}>12 hours</option>
                <option value={24}>24 hours</option>
                <option value={72}>72 hours</option>
              </select>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 py-3.5 px-1.5">
              <div className="sm:pr-6">
                <p className="text-sm font-medium text-[var(--color-text)]">Data retention window</p>
                <p className="text-xs text-[var(--color-text-secondary)] mt-0.5">
                  Prune alerts and ML predictions older than N days (runs every 5 minutes, audited)
                </p>
              </div>
              <select
                aria-label="Data retention"
                value={cfg?.retention_days ?? ''}
                disabled={!isAdmin || !cfg}
                onChange={(e) => updateSensor({ retention_days: Number(e.target.value) }, 'data retention')}
                className="h-9 px-3 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] disabled:opacity-50 shrink-0"
              >
                {cfg && ![0, 7, 30, 90].includes(cfg.retention_days) && (
                  <option value={cfg.retention_days}>{cfg.retention_days} days</option>
                )}
                <option value={0}>Keep everything</option>
                <option value={90}>90 days</option>
                <option value={30}>30 days</option>
                <option value={7}>7 days</option>
              </select>
            </div>
          </Card>

          {/* Automated Prevention & Containment Policy */}
          <Card className="p-5 sm:p-6 space-y-4" delay={0.06}>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-[var(--color-accent-cyan)] flex items-center gap-2">
                  <Shield size={15} /> Automated Prevention &amp; Containment
                </h3>
                <p className="text-xs text-[var(--color-text-secondary)] mt-1">
                  Auto-quarantine hostile BSSIDs once threat score crosses threshold, with strict whitelist safety guards.
                </p>
              </div>
              <span
                className={`text-[11px] font-medium px-2.5 py-1 rounded-full border self-start sm:self-auto ${
                  containPolicy.mode === 'enforce'
                    ? 'bg-red-500/12 text-red-300 border-red-500/35'
                    : 'bg-sky-500/12 text-sky-300 border-sky-500/30'
                }`}
              >
                {containPolicy.mode === 'enforce' ? 'Auto-Block Active' : 'Alert-Only Mode'}
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
              <div>
                <label className="block text-[11px] text-[var(--color-text-muted)] mb-1">Response Mode</label>
                <select
                  aria-label="Containment response mode"
                  value={containPolicy.mode}
                  disabled={!isAdmin || containBusy}
                  onChange={(e) => setContainPolicy((p) => ({ ...p, mode: e.target.value as 'dry_run' | 'enforce' }))}
                  className="w-full h-9 px-2.5 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] disabled:opacity-50"
                >
                  <option value="dry_run">Alert-Only (Audit &amp; Notify)</option>
                  <option value="enforce">Auto-Block (Enforce Quarantine)</option>
                </select>
              </div>

              <div>
                <label className="block text-[11px] text-[var(--color-text-muted)] mb-1">Auto-Quarantine Threshold</label>
                <select
                  aria-label="Auto quarantine score"
                  value={containPolicy.auto_quarantine_score}
                  disabled={!isAdmin || containBusy}
                  onChange={(e) => setContainPolicy((p) => ({ ...p, auto_quarantine_score: Number(e.target.value) }))}
                  className="w-full h-9 px-2.5 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] disabled:opacity-50"
                >
                  <option value={0}>Manual Only (Off)</option>
                  <option value={80}>Score ≥ 80</option>
                  <option value={85}>Score ≥ 85</option>
                  <option value={90}>Score ≥ 90 (Recommended)</option>
                  <option value={95}>Score ≥ 95 (Strict)</option>
                </select>
              </div>

              <div>
                <label className="block text-[11px] text-[var(--color-text-muted)] mb-1">Default Quarantine TTL</label>
                <select
                  aria-label="Default quarantine TTL"
                  value={containPolicy.default_ttl_secs}
                  disabled={!isAdmin || containBusy}
                  onChange={(e) => setContainPolicy((p) => ({ ...p, default_ttl_secs: Number(e.target.value) }))}
                  className="w-full h-9 px-2.5 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] disabled:opacity-50"
                >
                  <option value={900}>15 minutes</option>
                  <option value={3600}>1 hour</option>
                  <option value={86400}>24 hours</option>
                  <option value={0}>Permanent (until released)</option>
                </select>
              </div>
            </div>

            <div className="flex flex-col sm:flex-row gap-2 items-stretch sm:items-end">
              <div className="flex-1">
                <label className="block text-[11px] text-[var(--color-text-muted)] mb-1">
                  Optional Controller / NAC Webhook URL (used only in Enforce mode)
                </label>
                <input
                  type="url"
                  placeholder="https://nac.campus.internal/api/widps-contain"
                  value={containPolicy.webhook_url}
                  disabled={!isAdmin || containBusy}
                  onChange={(e) => setContainPolicy((p) => ({ ...p, webhook_url: e.target.value }))}
                  className="w-full h-9 px-3 rounded-lg text-xs data-mono bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] disabled:opacity-50"
                />
              </div>
              {isAdmin && (
                <button
                  type="button"
                  disabled={containBusy}
                  onClick={async () => {
                    setContainBusy(true);
                    try {
                      const r = await fetch('/api/containment/policy', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                          mode: containPolicy.mode,
                          auto_quarantine_score: containPolicy.auto_quarantine_score,
                          default_ttl_secs: containPolicy.default_ttl_secs,
                          webhook_url: containPolicy.webhook_url,
                        }),
                      });
                      const b = await r.json().catch(() => ({}));
                      if (!r.ok) {
                        toast.show(b?.error?.message || b?.error || 'Failed to save containment policy', 'error');
                      } else {
                        setContainPolicy(b);
                        toast.show(`Containment policy saved (${b.mode})`, 'success');
                      }
                    } catch {
                      toast.show('Sensor unreachable', 'error');
                    } finally {
                      setContainBusy(false);
                    }
                  }}
                  className="h-9 px-4 rounded-lg text-xs font-medium bg-[var(--color-accent-blue)] text-white hover:opacity-90 disabled:opacity-50 shrink-0 cursor-pointer"
                >
                  Save Policy
                </button>
              )}
            </div>
          </Card>

          {/* Trusted Whitelist & Campus Rules */}
          <Card className="p-5 sm:p-6 space-y-4" delay={0.07}>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-[var(--color-accent-cyan)] flex items-center gap-2">
                  <Shield size={15} /> Trusted AP Whitelist ({whitelist.length})
                </h3>
                <p className="text-xs text-[var(--color-text-secondary)] mt-1">
                  Authorized campus/lab APs stored in <span className="data-mono">config/whitelist.toml</span>.
                </p>
              </div>
              <button
                type="button"
                disabled={!isAdmin}
                onClick={() => setQrOpen(true)}
                className="h-9 px-3.5 rounded-lg bg-[var(--color-accent-blue)] text-white text-xs font-medium hover:opacity-90 disabled:opacity-45 inline-flex items-center gap-1.5 shrink-0 cursor-pointer"
              >
                <QrCode size={13} />
                {isAdmin ? 'Enroll via QR / Modal' : 'Admin Required'}
              </button>
            </div>

            {isAdmin && (
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!newSsid.trim() || !newBssid.trim()) return;
                  const ok = await addTrustedAp(newSsid, newBssid);
                  if (ok) {
                    setNewSsid('');
                    setNewBssid('');
                  }
                }}
                className="grid grid-cols-1 sm:grid-cols-12 gap-2"
              >
                <input
                  value={newSsid}
                  onChange={(e) => setNewSsid(e.target.value)}
                  placeholder="SSID (e.g. CollegeWiFi)"
                  className="sm:col-span-5 h-9 px-3 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] outline-none"
                />
                <input
                  value={newBssid}
                  onChange={(e) => setNewBssid(e.target.value)}
                  placeholder="BSSID (AA:BB:CC:DD:EE:FF)"
                  className="sm:col-span-5 h-9 px-3 rounded-lg text-xs data-mono bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] outline-none"
                />
                <button
                  type="submit"
                  className="sm:col-span-2 h-9 px-3 rounded-lg text-xs font-medium bg-emerald-500/15 border border-emerald-500/35 text-emerald-400 hover:bg-emerald-500/25 inline-flex items-center justify-center gap-1 cursor-pointer"
                >
                  <Plus size={13} /> Add
                </button>
              </form>
            )}

            <input
              value={wlSearch}
              onChange={(e) => setWlSearch(e.target.value)}
              placeholder="Filter trusted SSIDs or BSSIDs..."
              className="w-full h-8 px-3 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border-soft)] text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] outline-none"
            />

            <div className="max-h-56 overflow-y-auto divide-y divide-[var(--color-border-soft)] border border-[var(--color-border-soft)] rounded-lg">
              {filteredWhitelist.length === 0 ? (
                <p className="text-xs text-[var(--color-text-muted)] text-center py-6">No matching whitelisted APs.</p>
              ) : (
                filteredWhitelist.map((entry) => (
                  <div key={`${entry.ssid}-${entry.bssid}`} className="flex items-center justify-between px-3 py-2 text-xs hover:bg-white/[0.02]">
                    <div className="min-w-0 pr-3">
                      <p className="font-medium text-[var(--color-text)] truncate">{entry.ssid}</p>
                      <p className="data-mono text-[var(--color-accent-cyan)]">{entry.bssid}</p>
                    </div>
                    {isAdmin && (
                      <button
                        type="button"
                        onClick={() => removeTrustedAp(entry)}
                        title="Remove from whitelist"
                        className="p-1.5 rounded-md text-[var(--color-text-muted)] hover:text-red-400 hover:bg-red-500/10 transition-colors cursor-pointer shrink-0"
                      >
                        <Trash2 size={13} />
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>

            {infraRules.length > 0 && (
              <div className="pt-2 border-t border-[var(--color-border-soft)]">
                <p className="text-xs font-semibold text-[var(--color-text-secondary)] mb-2">
                  Campus Infrastructure Multi-AP Rules ({infraRules.length})
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {infraRules.map((rule) => (
                    <div key={rule.ssid} className="p-2.5 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border-soft)] text-xs">
                      <p className="font-semibold text-[var(--color-text)]">{rule.ssid}</p>
                      <p className="text-[11px] text-[var(--color-text-secondary)] mt-0.5">
                        Sec: {rule.required_security || 'Any'} · OUIs: {rule.oui_prefixes.length || 'Any'}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </Card>
        </div>

        {/* Right Column (5 cols): Alerting Diagnostics, Display, Data Maintenance & Stack */}
        <div className="xl:col-span-5 space-y-5">
          {/* Alerting & Polling */}
          <Card className="p-5 sm:p-6" delay={0.05}>
            <div className="flex items-center justify-between mb-2">
              <h3 className="text-sm font-semibold text-[var(--color-accent-cyan)] flex items-center gap-2">
                <Bell size={15} /> Alerting & Refresh
              </h3>
              <span className="text-[11px] data-mono px-2 py-0.5 rounded border border-[var(--color-border-soft)] text-[var(--color-text-secondary)]">
                Notif: {notifPerm}
              </span>
            </div>
            <ToggleRow
              id="desktop_notif"
              label="Desktop notifications"
              description="Show a browser notification when a new Critical alert arrives"
              defaultChecked
              onChange={handleDesktopNotif}
            />
            <ToggleRow
              id="sound_critical"
              label="Audio alarm on critical threats"
              description="Play an audio alarm when Critical severity events are detected"
            />
            <div className="flex items-center gap-2 pt-3 pb-3.5 border-b border-[var(--color-border-soft)]">
              <button
                type="button"
                onClick={testNotification}
                className="flex-1 h-8 px-3 rounded-lg text-xs font-medium border border-[var(--color-border)] text-[var(--color-text)] hover:bg-white/[0.04] inline-flex items-center justify-center gap-1.5 cursor-pointer"
              >
                <Bell size={12} /> Test Notification
              </button>
              <button
                type="button"
                onClick={() => {
                  triggerCriticalAudioAlarm();
                  toast.show('Played critical threat test tone', 'info');
                }}
                className="flex-1 h-8 px-3 rounded-lg text-xs font-medium border border-[var(--color-border)] text-[var(--color-text)] hover:bg-white/[0.04] inline-flex items-center justify-center gap-1.5 cursor-pointer"
              >
                <Volume2 size={12} /> Test Audio Alarm
              </button>
            </div>
            <div className="flex items-center justify-between pt-3.5 px-1">
              <div>
                <p className="text-sm font-medium text-[var(--color-text)]">Dashboard poll cadence</p>
                <p className="text-xs text-[var(--color-text-secondary)] mt-0.5">How often views poll the sensor API</p>
              </div>
              <select
                aria-label="Dashboard poll cadence"
                value={pollMs}
                onChange={(e) => handlePollRateChange(Number(e.target.value))}
                className="h-9 px-3 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] shrink-0"
              >
                <option value={1500}>1.5s (Fast)</option>
                <option value={2000}>2.0s (Default)</option>
                <option value={3500}>3.5s (Balanced)</option>
                <option value={5000}>5.0s (Low CPU)</option>
              </select>
            </div>
          </Card>

          {/* Display Preferences */}
          <Card className="p-5 sm:p-6" delay={0.07}>
            <h3 className="text-sm font-semibold mb-2 text-[var(--color-accent-cyan)]">Display Preferences</h3>
            <ToggleRow
              id="reduced_motion"
              label="Reduced motion"
              description="Minimize page transitions and card animations"
              onChange={handleReducedMotion}
            />
            <ToggleRow
              id="compact_tables"
              label="High-density tables"
              description="Tighter row spacing across Network and Event Log tables"
              onChange={handleCompactTables}
            />
          </Card>

          {/* Database & Fresh Capture Lifecycle */}
          <Card className="p-5 sm:p-6 space-y-4" delay={0.09}>
            <h3 className="text-sm font-semibold text-[var(--color-accent-cyan)] flex items-center gap-2">
              <Database size={15} /> Database & Fresh Capture
            </h3>
            {dataSummary && (
              <div className="grid grid-cols-3 gap-2 text-center">
                <div className="p-2.5 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
                  <p className="data-mono text-base font-bold text-[var(--color-text)]">{dataSummary.active_alerts}</p>
                  <p className="text-[11px] text-[var(--color-text-secondary)]">Active Alerts</p>
                </div>
                <div className="p-2.5 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
                  <p className="data-mono text-base font-bold text-[var(--color-text)]">{dataSummary.networks}</p>
                  <p className="text-[11px] text-[var(--color-text-secondary)]">DB Networks</p>
                </div>
                <div className="p-2.5 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
                  <p className="data-mono text-base font-bold text-[var(--color-text)]">{dataSummary.ml_predictions}</p>
                  <p className="text-[11px] text-[var(--color-text-secondary)]">ML Rows</p>
                </div>
              </div>
            )}
            <div className="flex flex-col sm:flex-row gap-2">
              <button
                type="button"
                disabled={!isAdmin || resetBusy}
                onClick={handleArchiveAll}
                className="flex-1 h-9 px-3 rounded-lg text-xs font-medium border border-[var(--color-border)] text-[var(--color-text)] hover:bg-white/[0.04] disabled:opacity-40 cursor-pointer"
              >
                Archive All Alerts
              </button>
              <button
                type="button"
                disabled={!isAdmin || resetBusy}
                onClick={handleResetCapture}
                className="flex-1 h-9 px-3 rounded-lg text-xs font-medium border border-red-500/40 bg-red-500/10 text-red-400 hover:bg-red-500/20 disabled:opacity-40 cursor-pointer"
              >
                Reset Capture Data
              </button>
            </div>
            <p className="text-[11px] text-[var(--color-text-muted)]">
              Reset clears alerts, scanned APs, client memory, threat scores, and ML/SHAP tables while keeping user accounts and audit logs.
            </p>
          </Card>

          {/* Webhook Notifications (Admin Only) */}
          {isAdmin && (
            <Card className="p-5 sm:p-6 space-y-3.5" delay={0.1}>
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-[var(--color-accent-cyan)] flex items-center gap-2">
                  <Webhook size={15} /> Webhook Alerting
                </h3>
                <span className={`text-[11px] px-2 py-0.5 rounded-full border ${
                  webhookCfg.enabled
                    ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                    : 'bg-[var(--color-bg)] text-[var(--color-text-muted)] border-[var(--color-border-soft)]'
                }`}>
                  {webhookCfg.enabled ? 'Enabled' : 'Disabled'}
                </span>
              </div>
              <p className="text-xs text-[var(--color-text-secondary)]">
                Push signed JSON alerts (<span className="data-mono">X-WIDPS-Signature</span>) to Slack, Discord, or SOAR endpoints.
              </p>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  setWebhookBusy(true);
                  try {
                    const r = await fetch('/api/webhook', {
                      method: 'POST',
                      headers: { 'Content-Type': 'application/json' },
                      body: JSON.stringify({
                        enabled: webhookCfg.enabled,
                        url: webhookCfg.url,
                        min_severity: webhookCfg.min_severity,
                        ...(webhookSecret ? { secret: webhookSecret } : {}),
                      }),
                    });
                    const data = await r.json().catch(() => ({}));
                    if (!r.ok) {
                      toast.show(data?.error?.message || data?.error || 'Failed to save webhook', 'error');
                    } else {
                      setWebhookCfg(data);
                      setWebhookSecret('');
                      toast.show('Webhook settings saved', 'success');
                    }
                  } catch {
                    toast.show('Sensor unreachable', 'error');
                  } finally {
                    setWebhookBusy(false);
                  }
                }}
                className="space-y-2.5"
              >
                <div className="flex items-center justify-between">
                  <label className="text-xs text-[var(--color-text-secondary)]">Enable outbound webhook</label>
                  <input
                    type="checkbox"
                    checked={webhookCfg.enabled}
                    onChange={(e) => setWebhookCfg((p) => ({ ...p, enabled: e.target.checked }))}
                    className="h-4 w-4 accent-[var(--color-accent-green)] cursor-pointer"
                  />
                </div>
                <input
                  value={webhookCfg.url}
                  onChange={(e) => setWebhookCfg((p) => ({ ...p, url: e.target.value }))}
                  placeholder="https://hooks.example.com/widps"
                  className="w-full h-9 px-3 rounded-lg text-xs data-mono bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] outline-none"
                />
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <select
                    aria-label="Minimum webhook severity"
                    value={webhookCfg.min_severity}
                    onChange={(e) => setWebhookCfg((p) => ({ ...p, min_severity: e.target.value as WebhookCfg['min_severity'] }))}
                    className="h-9 px-3 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)]"
                  >
                    <option value="Critical">Critical Only</option>
                    <option value="High">High &amp; Critical</option>
                    <option value="Medium">Medium &amp; Above</option>
                  </select>
                  <input
                    type="password"
                    value={webhookSecret}
                    onChange={(e) => setWebhookSecret(e.target.value)}
                    placeholder={webhookCfg.has_secret ? 'Secret configured (enter to replace)' : 'Optional HMAC secret'}
                    className="h-9 px-3 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] outline-none"
                  />
                </div>
                <div className="flex gap-2">
                  <button
                    type="submit"
                    disabled={webhookBusy}
                    className="flex-1 h-9 rounded-lg text-xs font-medium bg-[var(--color-accent-blue)] text-white hover:opacity-90 disabled:opacity-45 cursor-pointer"
                  >
                    Save Webhook
                  </button>
                  <button
                    type="button"
                    disabled={webhookBusy || !webhookCfg.url}
                    onClick={async () => {
                      setWebhookBusy(true);
                      try {
                        const r = await fetch('/api/webhook/test', { method: 'POST' });
                        const d = await r.json().catch(() => ({}));
                        if (r.ok) toast.show('Test webhook delivered', 'success');
                        else toast.show(d?.detail || d?.error?.message || d?.error || 'Delivery failed', 'error');
                      } catch {
                        toast.show('Sensor unreachable', 'error');
                      } finally {
                        setWebhookBusy(false);
                      }
                    }}
                    className="h-9 px-3.5 rounded-lg text-xs font-medium border border-[var(--color-border)] text-[var(--color-text)] hover:bg-white/[0.04] disabled:opacity-40 inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Send size={12} /> Test
                  </button>
                </div>
              </form>
            </Card>
          )}

          {/* Operator Accounts (Admin Only) */}
          {isAdmin && (
            <Card className="p-5 sm:p-6 space-y-3.5" delay={0.11}>
              <h3 className="text-sm font-semibold text-[var(--color-accent-cyan)] flex items-center gap-2">
                <Users size={15} /> Operator Accounts ({users.length})
              </h3>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  setUserBusy(true);
                  try {
                    const r = await fetch('/api/users', {
                      method: 'POST',
                      headers: { 'Content-Type': 'application/json' },
                      body: JSON.stringify({ username: newUser.trim(), password: newUserPass, role: newUserRole }),
                    });
                    const d = await r.json().catch(() => ({}));
                    if (!r.ok) {
                      toast.show(d?.error?.message || d?.error || 'Could not create user', 'error');
                    } else {
                      toast.show(`Created ${newUserRole} account: ${newUser.trim()}`, 'success');
                      setNewUser('');
                      setNewUserPass('');
                      await loadAll();
                    }
                  } catch {
                    toast.show('Sensor unreachable', 'error');
                  } finally {
                    setUserBusy(false);
                  }
                }}
                className="space-y-2"
              >
                <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
                  <input
                    value={newUser}
                    onChange={(e) => setNewUser(e.target.value)}
                    placeholder="username (a-z0-9)"
                    className="sm:col-span-5 h-8 px-2.5 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] outline-none"
                  />
                  <input
                    type="password"
                    value={newUserPass}
                    onChange={(e) => setNewUserPass(e.target.value)}
                    placeholder="Password (12+ chars)"
                    className="sm:col-span-5 h-8 px-2.5 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] outline-none"
                  />
                  <select
                    aria-label="New operator role"
                    value={newUserRole}
                    onChange={(e) => setNewUserRole(e.target.value as 'viewer' | 'admin')}
                    className="sm:col-span-2 h-8 px-1.5 rounded-lg text-xs bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)]"
                  >
                    <option value="viewer">viewer</option>
                    <option value="admin">admin</option>
                  </select>
                </div>
                <button
                  type="submit"
                  disabled={userBusy || !newUser.trim() || newUserPass.length < 12}
                  className="w-full h-8 rounded-lg text-xs font-medium bg-emerald-500/15 border border-emerald-500/35 text-emerald-400 hover:bg-emerald-500/25 disabled:opacity-40 cursor-pointer"
                >
                  Create Operator Account
                </button>
              </form>
              <div className="divide-y divide-[var(--color-border-soft)] border border-[var(--color-border-soft)] rounded-lg max-h-44 overflow-y-auto">
                {users.map((u) => (
                  <div key={u.username} className="flex items-center justify-between px-3 py-2 text-xs">
                    <div>
                      <span className="font-semibold text-[var(--color-text)]">{u.username}</span>{' '}
                      <span className="data-mono text-[11px] text-[var(--color-accent-cyan)]">({u.role})</span>
                      <span className="text-[11px] text-[var(--color-text-muted)] ml-2">{u.active_sessions} active</span>
                    </div>
                    {u.username !== session?.username && (
                      <button
                        type="button"
                        onClick={async () => {
                          const r = await fetch(`/api/users/${encodeURIComponent(u.username)}/status`, {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ disabled: !u.disabled }),
                          });
                          if (r.ok) {
                            toast.show(`${u.username} ${u.disabled ? 'enabled' : 'disabled'}`, 'info');
                            await loadAll();
                          }
                        }}
                        className={`px-2 py-0.5 rounded text-[11px] border cursor-pointer ${
                          u.disabled
                            ? 'border-emerald-500/35 text-emerald-400 hover:bg-emerald-500/10'
                            : 'border-red-500/35 text-red-400 hover:bg-red-500/10'
                        }`}
                      >
                        {u.disabled ? 'Enable' : 'Disable'}
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </Card>
          )}

          {/* Sensor Stack & SIEM */}
          <Card className="p-5 sm:p-6" delay={0.11}>
            <h3 className="text-xs font-semibold mb-3 text-[var(--color-text-secondary)] uppercase tracking-wider flex items-center gap-2">
              <Server size={13} /> Sensor Stack & SIEM
            </h3>
            <div className="space-y-2 text-xs text-[var(--color-text-secondary)]">
              <div className="flex justify-between py-1.5 border-b border-[var(--color-border-soft)]">
                <span>Capture Engine</span>
                <span className="data-mono text-[var(--color-text)]">{status.detectionEngineStatus || 'Passive 802.11'}</span>
              </div>
              <div className="flex justify-between py-1.5 border-b border-[var(--color-border-soft)]">
                <span>ML Pipeline</span>
                <span className="data-mono text-[var(--color-text)]">{status.aiModelStatus || '150-Tree RF + SHAP'}</span>
              </div>
              <div className="flex justify-between py-1.5 border-b border-[var(--color-border-soft)]">
                <span>SIEM Forwarding</span>
                <span className={`data-mono ${siem?.enabled ? 'text-emerald-400' : 'text-[var(--color-text)]'}`}>
                  {siem?.enabled ? `${siem.protocol} ${siem.format.toUpperCase()} (${siem.target_host}:${siem.target_port})` : 'Disabled'}
                </span>
              </div>
              <div className="flex justify-between pt-1.5">
                <span>Signed-in Operator</span>
                <span className="data-mono text-[var(--color-text)]">
                  {session?.username ?? 'unknown'} ({session?.role ?? 'unknown'})
                </span>
              </div>
            </div>
          </Card>
        </div>
      </div>

      {qrOpen && (
        <QRScanner
          onSuccess={(ssid, bssid) => {
            addTrustedAp(ssid, bssid);
            setQrOpen(false);
          }}
          onClose={() => setQrOpen(false)}
        />
      )}

      <ActionDialog
        open={confirmKind !== null}
        title={confirmKind === 'reset' ? 'Reset All Captured Data' : 'Archive Visible Alerts'}
        description={
          confirmKind === 'reset'
            ? 'Reset ALL captured data (alerts, scanned networks, ML predictions, SHAP explanations, and client tracking) to start a fresh capture? User accounts and the audit log will remain intact.'
            : 'Archive all visible alerts? They will be exported cleanly to data/archive and cleared from active lists.'
        }
        confirmLabel={confirmKind === 'reset' ? 'Reset Data' : 'Archive Alerts'}
        tone={confirmKind === 'reset' ? 'danger' : 'default'}
        busy={resetBusy}
        onCancel={() => setConfirmKind(null)}
        onConfirm={() => {
          void executeConfirmDialog();
        }}
      />
    </div>
  );
}
