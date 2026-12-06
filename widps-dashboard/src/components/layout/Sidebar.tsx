import { useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { ChevronsLeft, ChevronsRight, ChevronDown, Sparkles, X } from 'lucide-react';
import { NAV_GROUPS, type PageKey } from '../../config/navigation';

interface SidebarProps {
  active: PageKey;
  onNavigate: (key: PageKey) => void;
  onOpenLanding: () => void;
  collapsed: boolean;
  onToggleCollapsed: () => void;
  onCloseMobile?: () => void;
}

export default function Sidebar({
  active,
  onNavigate,
  onOpenLanding,
  collapsed,
  onToggleCollapsed,
  onCloseMobile,
}: SidebarProps) {
  const [openGroups, setOpenGroups] = useState<Set<string>>(() => new Set(NAV_GROUPS.map((g) => g.id)));

  const toggleGroup = (id: string) => {
    setOpenGroups((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  return (
    <aside
      className={`h-[100dvh] sticky top-0 flex flex-col border-r border-[var(--color-border)] bg-[var(--color-bg-elevated)]/95 backdrop-blur-xl transition-[width] duration-300 ease-out shadow-2xl lg:shadow-none ${
        collapsed ? 'w-[72px]' : 'w-[272px] sm:w-[224px] 2xl:w-[244px]'
      }`}
    >
      <div className="h-14 sm:h-16 flex items-center justify-between gap-2 px-4 border-b border-[var(--color-border)] shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-8 h-8 rounded-lg bg-sky-500/12 border border-sky-400/30 flex items-center justify-center shrink-0 overflow-hidden">
            <img src="/favicon.svg" alt="WIDPS" className="w-5 h-5" />
          </div>
          {!collapsed && (
            <div className="min-w-0">
              <p className="text-sm font-bold leading-tight truncate">WIDPS</p>
              <p className="text-[10px] data-mono text-sky-400 leading-tight">SECURITY CONSOLE</p>
            </div>
          )}
        </div>
        {onCloseMobile && (
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            className="lg:hidden w-8 h-8 rounded-lg flex items-center justify-center text-[var(--color-text-secondary)] hover:bg-white/5 hover:text-[var(--color-text)] transition-colors cursor-pointer"
          >
            <X size={17} />
          </button>
        )}
      </div>

      <div className="px-2.5 pt-2.5 pb-1 shrink-0">
        <button
          type="button"
          onClick={onOpenLanding}
          title={collapsed ? '3D Spectrum View' : undefined}
          className="w-full flex items-center justify-center sm:justify-start gap-2.5 px-2.5 py-2 rounded-lg text-xs font-medium bg-sky-500/12 border border-sky-400/25 text-sky-400 hover:bg-sky-500/20 transition-colors cursor-pointer"
        >
          <Sparkles size={15} className="shrink-0" />
          {!collapsed && <span className="truncate">3D Spectrum View</span>}
        </button>
      </div>

      <nav className="flex-1 py-2 px-2.5 overflow-y-auto overscroll-contain space-y-1">
        {NAV_GROUPS.map((group) => {
          const isOpen = openGroups.has(group.id);
          const showItems = isOpen || collapsed;

          return (
            <div key={group.id} className="pb-1">
              {!collapsed && (
                <button
                  type="button"
                  onClick={() => toggleGroup(group.id)}
                  aria-expanded={isOpen}
                  className="w-full flex items-center justify-between px-2.5 py-2 rounded-md text-[11px] uppercase font-semibold tracking-wider text-[var(--color-text-secondary)]/85 hover:text-[var(--color-text)] hover:bg-white/[0.03] transition-colors cursor-pointer"
                >
                  <span>{group.label}</span>
                  <ChevronDown
                    size={12}
                    className={`transition-transform duration-200 ease-out ${isOpen ? 'rotate-0' : '-rotate-90'}`}
                  />
                </button>
              )}

              <AnimatePresence initial={false}>
                {showItems && (
                  <motion.div
                    initial={{ height: 0, opacity: 0 }}
                    animate={{ height: 'auto', opacity: 1 }}
                    exit={{ height: 0, opacity: 0 }}
                    transition={{ duration: 0.22, ease: [0.22, 1, 0.36, 1] }}
                    className="overflow-hidden"
                  >
                    <div className="space-y-0.5 pt-0.5 pb-1">
                      {group.items.map((item) => {
                        const isActive = active === item.key;
                        const Icon = item.icon;
                        return (
                          <button
                            type="button"
                            key={item.key}
                            onClick={() => onNavigate(item.key)}
                            title={collapsed ? item.label : undefined}
                            className={`group relative w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-[13px] font-medium transition-all duration-150 cursor-pointer ${
                              isActive
                                ? 'bg-sky-500/14 text-sky-400 border border-sky-400/25 shadow-[0_0_16px_rgba(56,189,248,0.08)]'
                                : 'text-[var(--color-text-secondary)] hover:bg-white/5 hover:text-[var(--color-text)] border border-transparent'
                            }`}
                          >
                            {isActive && (
                              <span className="absolute left-0 top-1.5 bottom-1.5 w-0.5 rounded-full bg-sky-400" />
                            )}
                            <Icon size={15} strokeWidth={2} className="shrink-0" />
                            {!collapsed && <span className="truncate">{item.label}</span>}
                          </button>
                        );
                      })}
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          );
        })}
      </nav>

      <button
        type="button"
        onClick={onToggleCollapsed}
        className="hidden lg:flex h-10 items-center justify-center gap-2 border-t border-[var(--color-border)] text-[var(--color-text-muted)] hover:text-[var(--color-text)] hover:bg-white/5 transition-colors text-xs shrink-0 cursor-pointer"
      >
        {collapsed ? <ChevronsRight size={16} /> : <><ChevronsLeft size={16} /> Collapse</>}
      </button>
    </aside>
  );
}
