import { useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { Radio, ShieldAlert, Wifi, BrainCircuit, Activity, X, Trash2 } from 'lucide-react';
import type { LiveFeedItem } from '../../types';

const TONE_CONFIG: Record<LiveFeedItem['tone'], { dot: string; bg: string; icon: typeof ShieldAlert }> = {
  danger: { dot: 'bg-[var(--color-accent-danger)]', bg: 'bg-red-500/10', icon: ShieldAlert },
  warning: { dot: 'bg-[var(--color-accent-warning)]', bg: 'bg-yellow-500/10', icon: ShieldAlert },
  info: { dot: 'bg-[var(--color-accent-blue)]', bg: 'bg-blue-500/10', icon: Wifi },
  success: { dot: 'bg-[var(--color-accent-green)]', bg: 'bg-green-500/10', icon: Activity },
};

function getIcon(message: string, tone: LiveFeedItem['tone']) {
  if (message.startsWith('AI:')) return BrainCircuit;
  if (message.startsWith('Capturing')) return Radio;
  return TONE_CONFIG[tone].icon;
}

function navigateFromFeed(message: string) {
  const path = message.startsWith('AI:') ? '/ai' : '/threats';
  window.history.pushState(null, '', path);
  window.dispatchEvent(new PopStateEvent('popstate'));
}

interface LiveAttackFeedProps {
  items: LiveFeedItem[];
  mobileOpen?: boolean;
  onCloseMobile?: () => void;
}

function FeedBody({ items, onCloseMobile }: { items: LiveFeedItem[]; onCloseMobile?: () => void }) {
  return (
    <div className="flex-1 overflow-y-auto px-3 py-3 space-y-2">
      {items.length === 0 && (
        <div className="text-center py-12 px-3">
          <Radio size={26} className="mx-auto text-[var(--color-text-muted)] opacity-50 mb-2" />
          <p className="text-xs font-medium text-[var(--color-text-secondary)]">Waiting for live events...</p>
          <p className="text-[11px] text-[var(--color-text-muted)] mt-1 leading-relaxed">
            New alerts and ML predictions stream here automatically when monitor capture is active.
          </p>
        </div>
      )}
      <AnimatePresence initial={false}>
        {items.map((item) => {
          const config = TONE_CONFIG[item.tone];
          const Icon = getIcon(item.message, item.tone);
          return (
            <motion.button
              type="button"
              key={item.id}
              onClick={() => {
                navigateFromFeed(item.message);
                onCloseMobile?.();
              }}
              initial={{ opacity: 0, x: 20, height: 0 }}
              animate={{ opacity: 1, x: 0, height: 'auto' }}
              exit={{ opacity: 0, x: 20, height: 0 }}
              transition={{ duration: 0.2 }}
              className={`w-full text-left rounded-lg px-3 py-2.5 ${config.bg} border border-[var(--color-border-soft)] hover:border-[var(--color-accent-cyan)]/40 transition-colors cursor-pointer`}
            >
              <div className="flex items-start gap-2.5">
                <div className="mt-0.5 shrink-0">
                  <Icon
                    size={14}
                    className={
                      item.tone === 'danger'
                        ? 'text-[var(--color-accent-danger)]'
                        : item.tone === 'warning'
                          ? 'text-[var(--color-accent-warning)]'
                          : item.tone === 'success'
                            ? 'text-[var(--color-accent-green)]'
                            : 'text-[var(--color-accent-blue)]'
                    }
                  />
                </div>
                <div className="flex-1 min-w-0">
                  <p className="text-xs font-medium text-[var(--color-text)] leading-snug break-words">{item.message}</p>
                  <p className="data-mono text-[11px] text-[var(--color-text-muted)] mt-1">{item.time}</p>
                </div>
                <span className={`w-2 h-2 rounded-full shrink-0 mt-1.5 ${config.dot}`} />
              </div>
            </motion.button>
          );
        })}
      </AnimatePresence>
    </div>
  );
}

export default function LiveAttackFeed({ items, mobileOpen = false, onCloseMobile }: LiveAttackFeedProps) {
  const [clearedBeforeIds, setClearedBeforeIds] = useState<Set<string>>(() => new Set());
  const visibleItems = items.filter((i) => !clearedBeforeIds.has(i.id));
  const hasDanger = visibleItems.some((i) => i.tone === 'danger');

  const clearView = () => {
    setClearedBeforeIds((prev) => {
      const next = new Set(prev);
      items.forEach((i) => next.add(i.id));
      return next;
    });
  };

  return (
    <>
      {/* Desktop persistent feed (xl+) */}
      <aside className="hidden xl:flex flex-col w-[256px] 2xl:w-[300px] shrink-0 border-l border-[var(--color-border)] bg-[var(--color-bg-elevated)]/95 backdrop-blur-xl h-screen sticky top-0">
        <div className="h-16 flex items-center justify-between px-4 border-b border-[var(--color-border)] shrink-0">
          <div className="flex items-center gap-2">
            <span className="relative flex items-center justify-center">
              <Radio size={15} className="text-sky-400" />
              {hasDanger && (
                <span className="absolute -top-0.5 -right-0.5 w-2 h-2 rounded-full bg-[var(--color-accent-danger)] animate-pulse" />
              )}
            </span>
            <h2 className="text-sm font-semibold">Live Feed</h2>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-[11px] text-[var(--color-text-secondary)] data-mono">{visibleItems.length} events</span>
            {visibleItems.length > 0 && (
              <button
                type="button"
                onClick={clearView}
                title="Clear visible feed"
                className="p-1 rounded hover:bg-white/10 text-[var(--color-text-muted)] hover:text-[var(--color-text)] transition-colors cursor-pointer"
              >
                <Trash2 size={13} />
              </button>
            )}
          </div>
        </div>
        <FeedBody items={visibleItems} />
      </aside>

      {/* Mobile / Tablet slide-over feed (< xl) */}
      <AnimatePresence>
        {mobileOpen && (
          <>
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              className="fixed inset-0 bg-black/55 backdrop-blur-sm z-40 xl:hidden"
              onClick={onCloseMobile}
            />
            <motion.aside
              initial={{ x: '100%' }}
              animate={{ x: 0 }}
              exit={{ x: '100%' }}
              transition={{ duration: 0.25, ease: 'easeOut' }}
              className="fixed right-0 top-0 h-full w-full max-w-xs bg-[var(--color-bg-elevated)] border-l border-[var(--color-border)] z-50 flex flex-col xl:hidden"
            >
              <div className="h-14 flex items-center justify-between px-4 border-b border-[var(--color-border)] shrink-0">
                <div className="flex items-center gap-2">
                  <Radio size={15} className="text-sky-400" />
                  <h2 className="text-sm font-semibold">Live Feed</h2>
                  <span className="text-[11px] text-[var(--color-text-secondary)] data-mono">({visibleItems.length})</span>
                </div>
                <div className="flex items-center gap-1">
                  {visibleItems.length > 0 && (
                    <button
                      type="button"
                      onClick={clearView}
                      aria-label="Clear visible feed"
                      className="w-8 h-8 rounded-lg flex items-center justify-center text-[var(--color-text-secondary)] hover:bg-white/5"
                    >
                      <Trash2 size={14} />
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={onCloseMobile}
                    aria-label="Close live feed"
                    className="w-8 h-8 rounded-lg flex items-center justify-center text-[var(--color-text-secondary)] hover:bg-white/5"
                  >
                    <X size={16} />
                  </button>
                </div>
              </div>
              <FeedBody items={visibleItems} onCloseMobile={onCloseMobile} />
            </motion.aside>
          </>
        )}
      </AnimatePresence>
    </>
  );
}
