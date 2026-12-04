import { useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { ArrowRight, Menu, Moon, Sun, X } from 'lucide-react';
import { CHAPTERS, type ChapterId } from './chapters';

interface TacticalNavProps {
  activeChapter: ChapterId;
  isAuthenticated: boolean;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  onSelectChapter: (id: ChapterId) => void;
  onEnterConsole: () => void;
}

export default function TacticalNav({
  activeChapter,
  isAuthenticated,
  theme,
  onToggleTheme,
  onSelectChapter,
  onEnterConsole,
}: TacticalNavProps) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleJump = (id: ChapterId) => {
    setMobileOpen(false);
    onSelectChapter(id);
  };

  return (
    <>
      {/* Floating Tactical HUD Command Dock (not a traditional edge-to-edge top bar) */}
      <div className="fixed top-3 sm:top-5 left-0 right-0 z-40 px-3 sm:px-6 lg:px-10 xl:px-14 pointer-events-none">
        <div className="w-full flex items-center justify-between gap-3">
          {/* Left Identity Pill */}
          <button
            type="button"
            onClick={() => handleJump('sec-hero')}
            className="pointer-events-auto bg-[var(--color-bg-elevated)]/95 backdrop-blur-xl border border-[var(--color-border)] shadow-lg rounded-full pl-2.5 pr-4 py-1.5 flex items-center gap-2.5 hover:border-sky-400/45 transition-all cursor-pointer shrink-0"
          >
            <div className="w-7 h-7 rounded-full bg-sky-500/15 border border-sky-400/35 flex items-center justify-center shrink-0">
              <img src="/favicon.svg" alt="WIDPS" className="w-4 h-4" />
            </div>
            <div className="text-left leading-none">
              <span className="font-display font-bold text-xs sm:text-sm tracking-tight text-[var(--color-text)] block">
                WIDPS
              </span>
              <span className="data-mono text-[9px] text-emerald-400 flex items-center gap-1 mt-0.5">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                RF-GUARD
              </span>
            </div>
          </button>

          {/* Center Floating Segmented Chapter Dock (Desktop & Tablet md+) */}
          <nav
            aria-label="Section navigation"
            className="hidden lg:flex pointer-events-auto bg-[var(--color-bg-elevated)]/95 backdrop-blur-xl border border-[var(--color-border)] shadow-lg rounded-full p-1 items-center gap-1"
          >
            {CHAPTERS.map((ch) => {
              const active = activeChapter === ch.id;
              return (
                <button
                  key={ch.id}
                  type="button"
                  onClick={() => handleJump(ch.id)}
                  className={`relative px-3.5 py-1.5 rounded-full text-xs font-medium transition-colors cursor-pointer flex items-center gap-1.5 ${
                    active
                      ? 'text-slate-950 font-semibold'
                      : 'text-[var(--color-text-secondary)] hover:text-[var(--color-text)]'
                  }`}
                >
                  {active && (
                    <motion.span
                      layoutId="tactical-nav-pill"
                      transition={{ type: 'spring', stiffness: 420, damping: 32 }}
                      className="absolute inset-0 rounded-full bg-gradient-to-r from-sky-400 to-cyan-300 shadow-[0_0_18px_rgba(56,189,248,0.45)]"
                    />
                  )}
                  <span className={`relative z-10 data-mono text-[10px] ${active ? 'text-slate-900' : 'text-sky-400'}`}>
                    {ch.code}
                  </span>
                  <span className="relative z-10">{ch.label}</span>
                </button>
              );
            })}
          </nav>

          {/* Right Action Capsule */}
          <div className="pointer-events-auto bg-[var(--color-bg-elevated)]/95 backdrop-blur-xl border border-[var(--color-border)] shadow-lg rounded-full p-1 flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={onToggleTheme}
              aria-label="Toggle theme"
              className="w-8 h-8 rounded-full flex items-center justify-center text-[var(--color-text-secondary)] hover:text-[var(--color-text)] hover:bg-white/5 transition-colors cursor-pointer"
            >
              {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
            </button>

            <button
              type="button"
              onClick={onEnterConsole}
              className="h-8 px-3.5 sm:px-4 rounded-full bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-xs flex items-center gap-1.5 transition-all shadow-[0_0_20px_rgba(56,189,248,0.32)] cursor-pointer"
            >
              <span className="hidden sm:inline">{isAuthenticated ? 'Enter Console' : 'Launch Console'}</span>
              <span className="sm:hidden">Console</span>
              <ArrowRight size={13} />
            </button>

            <button
              type="button"
              onClick={() => setMobileOpen((o) => !o)}
              aria-label="Toggle navigation menu"
              className="lg:hidden w-8 h-8 rounded-full flex items-center justify-center text-[var(--color-text-secondary)] hover:text-[var(--color-text)] hover:bg-white/5 transition-colors cursor-pointer"
            >
              {mobileOpen ? <X size={16} /> : <Menu size={16} />}
            </button>
          </div>
        </div>

        {/* Tablet / Mobile Floating Tactile Grid Drawer */}
        <AnimatePresence>
          {mobileOpen && (
            <motion.div
              initial={{ opacity: 0, y: -8, scale: 0.98 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: -8, scale: 0.98 }}
              transition={{ duration: 0.18 }}
              className="lg:hidden pointer-events-auto mt-2.5 bg-[var(--color-bg-elevated)]/98 backdrop-blur-2xl border border-[var(--color-border)] shadow-2xl rounded-2xl p-3 grid grid-cols-2 sm:grid-cols-5 gap-2"
            >
              {CHAPTERS.map((ch) => {
                const active = activeChapter === ch.id;
                return (
                  <button
                    key={ch.id}
                    type="button"
                    onClick={() => handleJump(ch.id)}
                    className={`px-3 py-2.5 rounded-xl text-left transition-colors border cursor-pointer ${
                      active
                        ? 'bg-sky-500/15 border-sky-400/45 text-sky-400'
                        : 'bg-[var(--color-bg-elevated)]/70 border-[var(--color-border-soft)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)]'
                    }`}
                  >
                    <span className="data-mono text-[10px] text-sky-400 block">{ch.code}</span>
                    <span className="text-xs font-semibold text-[var(--color-text)]">{ch.label}</span>
                  </button>
                );
              })}
            </motion.div>
          )}
        </AnimatePresence>
      </div>

      {/* Right Edge Vertical Telemetry Chapter Rail (Desktop xl+) */}
      <aside
        aria-label="Scroll chapter telemetry"
        className="hidden xl:flex fixed right-5 top-1/2 -translate-y-1/2 z-30 flex-col items-end gap-2.5 pointer-events-none"
      >
        {CHAPTERS.map((ch) => {
          const active = activeChapter === ch.id;
          return (
            <button
              key={ch.id}
              type="button"
              onClick={() => handleJump(ch.id)}
              className="pointer-events-auto group flex items-center gap-2 cursor-pointer"
              title={`${ch.code} ${ch.label}`}
            >
              <span
                className={`data-mono text-[10px] transition-all ${
                  active
                    ? 'opacity-100 text-sky-400 translate-x-0'
                    : 'opacity-0 group-hover:opacity-80 text-[var(--color-text-muted)] translate-x-1 group-hover:translate-x-0'
                }`}
              >
                {ch.code} {ch.label}
              </span>
              <span
                className={`h-1.5 rounded-full transition-all ${
                  active
                    ? 'w-6 bg-sky-400 shadow-[0_0_12px_rgba(56,189,248,0.8)]'
                    : 'w-2 bg-[var(--color-border)] group-hover:w-4 group-hover:bg-sky-400/60'
                }`}
              />
            </button>
          );
        })}
      </aside>
    </>
  );
}
