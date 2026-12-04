import { useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { X, BellOff, Check, CheckCheck, ArrowUpRight } from 'lucide-react';
import { ackAlert } from '../../lib/alertsApi';
import { useSession } from '../auth/SessionContext';
import { useToastContext } from '../../hooks/useToastContext';
import type { AlertItem, Severity } from '../../types';

const SEVERITY_DOT: Record<Severity, string> = {
  Low: 'bg-[var(--color-accent-green)]',
  Medium: 'bg-[var(--color-accent-warning)]',
  High: 'bg-orange-400',
  Critical: 'bg-[var(--color-accent-danger)]',
};

interface AlertCenterProps {
  open: boolean;
  onClose: () => void;
  alerts: AlertItem[];
  onMarkRead: (id: string) => void;
  onMarkAllRead: () => void;
  onAcked: (ids: string[]) => void;
  onOpenThreats: () => void;
}

export default function AlertCenter({
  open,
  onClose,
  alerts,
  onMarkRead,
  onMarkAllRead,
  onAcked,
  onOpenThreats,
}: AlertCenterProps) {
  const { session } = useSession() ?? {};
  const isAdmin = session?.role === 'admin';
  const toast = useToastContext();
  const [filter, setFilter] = useState<'active' | 'all'>('active');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  const activeAlerts = alerts.filter(
    (a) => !a.acknowledged && a.verdict !== 'false_positive' && a.verdict !== 'benign'
  );
  const unreadCount = activeAlerts.filter((a) => !a.read).length;
  const visible = filter === 'active' ? activeAlerts : alerts;

  const grouped: Record<Severity, AlertItem[]> = { Critical: [], High: [], Medium: [], Low: [] };
  visible.forEach((a) => grouped[a.severity].push(a));

  const ackOne = async (e: React.MouseEvent, alert: AlertItem) => {
    e.stopPropagation();
    const numId = Number(alert.alertId ?? alert.id);
    if (!Number.isInteger(numId) || numId <= 0) {
      onMarkRead(alert.id);
      return;
    }
    const res = await ackAlert(numId);
    if (res.ok) {
      onAcked([alert.id]);
      toast.show('Alert acknowledged', 'success');
    } else {
      toast.show(`Failed to acknowledge: ${res.error}`, 'error');
    }
  };

  const ackAllActive = async () => {
    const idsToAck = activeAlerts
      .map((a) => ({ strId: a.id, numId: Number(a.alertId ?? a.id) }))
      .filter((x) => Number.isInteger(x.numId) && x.numId > 0);
    if (idsToAck.length === 0) {
      onMarkAllRead();
      return;
    }
    setBusy(true);
    try {
      const results = await Promise.all(idsToAck.map((x) => ackAlert(x.numId)));
      const okStrIds = idsToAck.filter((_, idx) => results[idx].ok).map((x) => x.strId);
      if (okStrIds.length > 0) {
        onAcked(okStrIds);
        toast.show(`Acknowledged ${okStrIds.length} alert${okStrIds.length === 1 ? '' : 's'}`, 'success');
      } else {
        toast.show('Could not acknowledge alerts', 'error');
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <AnimatePresence>
      {open && (
        <>
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 bg-black/55 backdrop-blur-sm z-40"
            onClick={onClose}
          />
          <motion.div
            initial={{ x: '100%' }}
            animate={{ x: 0 }}
            exit={{ x: '100%' }}
            transition={{ duration: 0.25, ease: 'easeOut' }}
            role="dialog"
            aria-label="Alert Center"
            className="fixed right-0 top-0 h-full w-full max-w-md bg-[var(--color-bg-elevated)] border-l border-[var(--color-border)] z-50 flex flex-col"
          >
            <div className="h-16 flex items-center justify-between px-5 border-b border-[var(--color-border)] shrink-0">
              <div className="flex items-center gap-2.5">
                <h2 className="text-sm font-semibold">Alert Center</h2>
                <span className="px-2 py-0.5 rounded-full text-[11px] data-mono bg-white/5 border border-[var(--color-border-soft)] text-[var(--color-text-secondary)]">
                  {unreadCount} unread
                </span>
              </div>
              <div className="flex items-center gap-2">
                {unreadCount > 0 && (
                  <button
                    type="button"
                    onClick={onMarkAllRead}
                    className="text-xs text-[var(--color-accent-cyan)] hover:underline cursor-pointer"
                  >
                    Mark all read
                  </button>
                )}
                <button
                  type="button"
                  onClick={onClose}
                  aria-label="Close alert center"
                  className="w-8 h-8 rounded-lg flex items-center justify-center text-[var(--color-text-secondary)] hover:bg-white/10 cursor-pointer"
                >
                  <X size={16} />
                </button>
              </div>
            </div>

            {/* Filter Strip */}
            <div className="px-5 py-2.5 border-b border-[var(--color-border-soft)] flex items-center justify-between gap-2 shrink-0 bg-black/15">
              <div className="flex items-center gap-1 rounded-lg p-0.5 bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
                <button
                  type="button"
                  onClick={() => setFilter('active')}
                  className={`px-2.5 py-1 rounded text-xs font-medium cursor-pointer transition-colors ${
                    filter === 'active'
                      ? 'bg-[var(--color-accent-blue)] text-white'
                      : 'text-[var(--color-text-secondary)] hover:text-[var(--color-text)]'
                  }`}
                >
                  Active ({activeAlerts.length})
                </button>
                <button
                  type="button"
                  onClick={() => setFilter('all')}
                  className={`px-2.5 py-1 rounded text-xs font-medium cursor-pointer transition-colors ${
                    filter === 'all'
                      ? 'bg-[var(--color-accent-blue)] text-white'
                      : 'text-[var(--color-text-secondary)] hover:text-[var(--color-text)]'
                  }`}
                >
                  All ({alerts.length})
                </button>
              </div>

              {isAdmin && activeAlerts.length > 0 && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={ackAllActive}
                  className="px-2.5 py-1 rounded-lg text-xs font-medium border border-emerald-500/35 text-emerald-400 hover:bg-emerald-500/10 inline-flex items-center gap-1 disabled:opacity-45 cursor-pointer"
                >
                  <CheckCheck size={12} /> Ack All
                </button>
              )}
            </div>

            <div className="flex-1 overflow-y-auto px-5 py-4 space-y-5">
              {(['Critical', 'High', 'Medium', 'Low'] as Severity[]).map((sev) =>
                grouped[sev].length > 0 ? (
                  <div key={sev}>
                    <p className="text-[11px] font-semibold text-[var(--color-text-secondary)] uppercase tracking-wider mb-2">
                      {sev} Severity ({grouped[sev].length})
                    </p>
                    <div className="space-y-2">
                      {grouped[sev].map((a) => (
                        <div
                          key={a.id}
                          onClick={() => onMarkRead(a.id)}
                          role="button"
                          tabIndex={0}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              onMarkRead(a.id);
                            }
                          }}
                          className={`w-full text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                            a.read
                              ? 'border-[var(--color-border-soft)] bg-transparent opacity-65 hover:opacity-90'
                              : 'border-[var(--color-border)] bg-[var(--color-card)] hover:border-[var(--color-accent-cyan)]/45'
                          }`}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <div className="flex items-center gap-2 min-w-0">
                              <span className={`w-2 h-2 rounded-full shrink-0 ${SEVERITY_DOT[a.severity]}`} />
                              <p className="text-sm font-medium text-[var(--color-text)] truncate">{a.title}</p>
                            </div>
                            {isAdmin && !a.acknowledged && (
                              <button
                                type="button"
                                onClick={(e) => ackOne(e, a)}
                                title="Acknowledge on server"
                                className="px-2 py-0.5 rounded text-[11px] border border-emerald-500/30 text-emerald-400 hover:bg-emerald-500/15 inline-flex items-center gap-1 shrink-0 cursor-pointer"
                              >
                                <Check size={11} /> Ack
                              </button>
                            )}
                          </div>
                          {a.detail && (
                            <p className="text-xs text-[var(--color-text-secondary)] mt-1.5 leading-snug break-words">{a.detail}</p>
                          )}
                          <div className="flex items-center justify-between mt-2">
                            <p className="data-mono text-[11px] text-[var(--color-text-muted)]">{a.time}</p>
                            <span className="text-[11px] text-[var(--color-text-muted)]">
                              {a.acknowledged ? 'Acknowledged' : a.read ? 'Read' : 'Unread'}
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null
              )}

              {visible.length === 0 && (
                <div className="flex flex-col items-center justify-center text-center py-16 text-[var(--color-text-muted)]">
                  <BellOff size={30} className="mb-3 opacity-60" />
                  <p className="text-sm font-medium text-[var(--color-text-secondary)]">
                    {filter === 'active' ? 'No active alerts — all caught up' : 'No alerts recorded yet'}
                  </p>
                  <p className="text-xs text-[var(--color-text-muted)] mt-1">
                    New wireless detections will ring the bell and appear here in real time.
                  </p>
                </div>
              )}
            </div>

            <div className="p-4 border-t border-[var(--color-border)] shrink-0">
              <button
                type="button"
                onClick={onOpenThreats}
                className="w-full h-9 rounded-lg text-xs font-medium border border-[var(--color-border)] text-[var(--color-text)] hover:border-[var(--color-accent-cyan)]/45 hover:bg-white/[0.04] inline-flex items-center justify-center gap-1.5 cursor-pointer"
              >
                Open Threat Map &amp; Verdicts <ArrowUpRight size={13} />
              </button>
            </div>
          </motion.div>
        </>
      )}
    </AnimatePresence>
  );
}
