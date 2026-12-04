import { useEffect, useState } from 'react';
import { Bell, Settings, Moon, Sun, Menu, LogOut, Radio, Sparkles } from 'lucide-react';
import { useSession } from '../auth/SessionContext';
import { logout } from '../../lib/session';
import ThreatLevelIndicator from './ThreatLevelIndicator';
import type { ThreatLevel } from '../../types';

interface TopBarProps {
  threatLevel: ThreatLevel;
  unreadAlerts: number;
  liveFeedHasDanger: boolean;
  onOpenAlerts: () => void;
  onOpenLiveFeed: () => void;
  onOpenLanding: () => void;
  onOpenSettings: () => void;
  onToggleSidebar: () => void;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
}

export default function TopBar({
  threatLevel,
  unreadAlerts,
  liveFeedHasDanger,
  onOpenAlerts,
  onOpenLiveFeed,
  onOpenLanding,
  onOpenSettings,
  onToggleSidebar,
  theme,
  onToggleTheme,
}: TopBarProps) {
  const [now, setNow] = useState(new Date());
  const auth = useSession();

  useEffect(() => {
    const id = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(id);
  }, []);

  return (
    <header className="h-14 sm:h-16 shrink-0 border-b border-[var(--color-border)] bg-[var(--color-bg-elevated)]/85 backdrop-blur-xl px-3 sm:px-6 flex items-center justify-between gap-2 sm:gap-4 sticky top-0 z-20">
      {/* Left: hamburger + title */}
      <div className="flex items-center gap-2 sm:gap-3 min-w-0">
        <button
          type="button"
          onClick={onToggleSidebar}
          className="lg:hidden w-9 h-9 rounded-lg flex items-center justify-center text-[var(--color-text-secondary)] hover:bg-white/5 hover:text-[var(--color-text)] transition-colors shrink-0"
          aria-label="Toggle menu"
        >
          <Menu size={18} />
        </button>
        <div className="flex items-center gap-2 min-w-0">
          <h1 className="text-sm sm:text-base font-semibold whitespace-nowrap shrink-0">WIDPS</h1>
          <button
            type="button"
            onClick={onOpenLanding}
            className="hidden md:inline-flex items-center gap-1 px-2 py-1 rounded-md text-[11px] font-medium bg-sky-500/10 border border-sky-400/25 text-sky-400 hover:bg-sky-500/20 transition-colors cursor-pointer"
          >
            <Sparkles size={11} />
            3D View
          </button>
        </div>
      </div>

      {/* Center: threat level */}
      <div className="hidden sm:flex items-center justify-center flex-1 min-w-0">
        <ThreatLevelIndicator level={threatLevel} />
      </div>

      {/* Right: action buttons */}
      <div className="flex items-center gap-1 sm:gap-2 shrink-0">
        <div className="sm:hidden">
          <ThreatLevelIndicator level={threatLevel} compact />
        </div>

        <span className="hidden lg:block data-mono text-xs text-[var(--color-text-secondary)] tabular-nums">
          {now.toLocaleTimeString('en-GB')}
        </span>

        {/* Mobile/Tablet Live Feed drawer trigger (since persistent sidebar is xl+) */}
        <button
          type="button"
          onClick={onOpenLiveFeed}
          className="xl:hidden relative w-8 h-8 sm:w-9 sm:h-9 rounded-lg flex items-center justify-center text-[var(--color-text-secondary)] hover:bg-white/5 hover:text-[var(--color-text)] transition-colors"
          aria-label="Open live feed"
          title="Live Feed"
        >
          <Radio size={16} className="text-sky-400" />
          {liveFeedHasDanger && (
            <span className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-[var(--color-accent-danger)] animate-pulse" />
          )}
        </button>

        <button
          type="button"
          onClick={onOpenAlerts}
          title={unreadAlerts > 0 ? `Alert Center — ${unreadAlerts} unread alert${unreadAlerts === 1 ? '' : 's'}` : 'Alert Center — No unread alerts'}
          aria-label={`Notifications (${unreadAlerts} unread)`}
          className={`relative w-9 h-9 rounded-lg flex items-center justify-center transition-colors cursor-pointer ${
            unreadAlerts > 0
              ? 'text-[var(--color-text)] bg-red-500/10 border border-red-500/30 hover:bg-red-500/20'
              : 'text-[var(--color-text-secondary)] hover:bg-white/5 hover:text-[var(--color-text)]'
          }`}
        >
          <Bell size={16} className={unreadAlerts > 0 ? 'text-red-400' : ''} />
          {unreadAlerts > 0 && (
            <span className="absolute -top-1 -right-1 min-w-[18px] h-[18px] px-1 rounded-full bg-[var(--color-accent-danger)] text-[10px] font-bold flex items-center justify-center text-white shadow-sm ring-2 ring-[var(--color-bg-elevated)]">
              {unreadAlerts > 99 ? '99+' : unreadAlerts}
            </span>
          )}
        </button>

        <button
          type="button"
          onClick={onOpenSettings}
          className="hidden sm:flex w-9 h-9 rounded-lg items-center justify-center text-[var(--color-text-secondary)] hover:bg-white/5 hover:text-[var(--color-text)] transition-colors cursor-pointer"
          aria-label="Settings"
        >
          <Settings size={17} />
        </button>

        <button
          type="button"
          onClick={onToggleTheme}
          className="w-8 h-8 sm:w-9 sm:h-9 rounded-lg flex items-center justify-center text-[var(--color-text-secondary)] hover:bg-white/5 hover:text-[var(--color-text)] transition-colors cursor-pointer"
          aria-label="Toggle theme"
        >
          {theme === 'dark' ? <Sun size={16} /> : <Moon size={16} />}
        </button>

        {auth && (
          <button
            type="button"
            onClick={() => logout().finally(auth.onSignedOut)}
            className="h-8 sm:h-9 px-2 rounded-lg flex items-center gap-1.5 text-xs text-[var(--color-text-secondary)] hover:bg-white/5 hover:text-[var(--color-text)] transition-colors cursor-pointer"
            aria-label={`Sign out ${auth.session.username}`}
            title={`${auth.session.username} (${auth.session.role})`}
          >
            <LogOut size={15} />
            <span className="hidden md:inline">{auth.session.username}</span>
          </button>
        )}
      </div>
    </header>
  );
}
