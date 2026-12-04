import { useState } from 'react';
import { ChevronsLeft, ChevronsRight, ChevronDown, Sparkles } from 'lucide-react';
import { NAV_GROUPS, type PageKey } from '../../config/navigation';

interface SidebarProps {
  active: PageKey;
  onNavigate: (key: PageKey) => void;
  onOpenLanding: () => void;
  collapsed: boolean;
  onToggleCollapsed: () => void;
}

export default function Sidebar({
  active,
  onNavigate,
  onOpenLanding,
  collapsed,
  onToggleCollapsed,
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
      className={`h-screen sticky top-0 flex flex-col border-r border-[var(--color-border)] bg-[var(--color-bg-elevated)]/95 backdrop-blur-xl transition-[width] duration-300 ease-out ${
        collapsed ? 'w-[72px] lg:w-[72px]' : 'w-[260px] sm:w-[230px]'
      }`}
    >
      {/* Logo */}
      <div className="h-14 sm:h-16 flex items-center gap-2.5 px-4 border-b border-[var(--color-border)] shrink-0">
        <div className="w-8 h-8 rounded-lg bg-sky-500/12 border border-sky-400/30 flex items-center justify-center shrink-0 overflow-hidden">
          <img src="/favicon.svg" alt="WIDPS" className="w-5 h-5" />
        </div>
        {!collapsed && (
          <div className="min-w-0">
            <p className="text-sm font-bold leading-tight truncate">WIDPS</p>
            <p className="text-[10px] data-mono text-sky-400 leading-tight">OPS CONSOLE</p>
          </div>
        )}
      </div>

      {/* 3D Experience Switch */}
      <div className="px-2 pt-2.5 pb-1 shrink-0">
        <button
          type="button"
          onClick={onOpenLanding}
          title={collapsed ? '3D Spectrum Experience' : undefined}
          className="w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-xs font-medium bg-sky-500/10 border border-sky-400/25 text-sky-400 hover:bg-sky-500/18 transition-colors cursor-pointer"
        >
          <Sparkles size={15} className="shrink-0" />
          {!collapsed && <span className="truncate">3D Spectrum View</span>}
        </button>
      </div>

      {/* Navigation */}
      <nav className="flex-1 py-2 px-2 overflow-y-auto overscroll-contain">
        {NAV_GROUPS.map((group) => {
          const isOpen = openGroups.has(group.id);

          return (
            <div key={group.id} className="mb-1">
              {!collapsed && (
                <button
                  type="button"
                  onClick={() => toggleGroup(group.id)}
                  className="w-full flex items-center justify-between px-2.5 py-1.5 text-[11px] uppercase font-semibold tracking-wider text-[var(--color-text-secondary)]/80 hover:text-[var(--color-text)] transition-colors cursor-pointer"
                >
                  <span>{group.label}</span>
                  <ChevronDown size={10} className={`transition-transform ${isOpen ? '' : '-rotate-90'}`} />
                </button>
              )}

              {(isOpen || collapsed) && (
                <div className="space-y-0.5">
                  {group.items.map((item) => {
                    const isActive = active === item.key;
                    const Icon = item.icon;
                    return (
                      <button
                        type="button"
                        key={item.key}
                        onClick={() => onNavigate(item.key)}
                        title={collapsed ? item.label : undefined}
                        className={`group relative w-full flex items-center gap-2.5 px-2.5 py-[7px] rounded-lg text-[13px] font-medium transition-colors duration-150 cursor-pointer ${
                          isActive
                            ? 'bg-sky-500/12 text-sky-400 border border-sky-400/20'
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
              )}
            </div>
          );
        })}
      </nav>

      {/* Collapse toggle (desktop only) */}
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
