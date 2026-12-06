import type { LucideIcon } from 'lucide-react';
import Card from './Card';
import AnimatedNumber from './AnimatedNumber';

interface StatCardProps {
  icon: LucideIcon;
  label: string;
  value: number;
  suffix?: string;
  decimals?: number;
  tone?: 'default' | 'green' | 'blue' | 'warning' | 'danger';
  subtext?: string;
  delay?: number;
  onClick?: () => void;
}

const TONE_COLORS: Record<string, string> = {
  default: 'text-[var(--color-text)]',
  green: 'text-[var(--color-accent-green)]',
  blue: 'text-[var(--color-accent-blue)]',
  warning: 'text-[var(--color-accent-warning)]',
  danger: 'text-[var(--color-accent-danger)]',
};

const ICON_BG: Record<string, string> = {
  default: 'bg-[var(--color-border-soft)] text-[var(--color-text-secondary)]',
  green: 'bg-[var(--color-accent-green)]/10 text-[var(--color-accent-green)]',
  blue: 'bg-[var(--color-accent-blue)]/10 text-[var(--color-accent-blue)]',
  warning: 'bg-[var(--color-accent-warning)]/10 text-[var(--color-accent-warning)]',
  danger: 'bg-[var(--color-accent-danger)]/10 text-[var(--color-accent-danger)]',
};

export default function StatCard({
  icon: Icon,
  label,
  value,
  suffix = '',
  decimals = 0,
  tone = 'default',
  subtext,
  delay = 0,
  onClick,
}: StatCardProps) {
  return (
    <Card
      delay={delay}
      className={`p-3.5 sm:p-4.5 ${onClick ? 'cursor-pointer hover:border-[var(--color-accent-cyan)]/45 hover:-translate-y-0.5 transition-all' : ''}`}
    >
      <div
        onClick={onClick}
        role={onClick ? 'button' : undefined}
        tabIndex={onClick ? 0 : undefined}
        onKeyDown={onClick ? (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onClick(); } } : undefined}
        className="flex items-start justify-between gap-2 focus:outline-none min-w-0"
      >
        <div className="min-w-0">
          <p className="text-[11px] font-semibold text-[var(--color-text-secondary)] uppercase tracking-wide truncate">{label}</p>
          <p className={`mt-1.5 text-xl sm:text-2xl font-bold leading-none ${TONE_COLORS[tone]}`}>
            <AnimatedNumber value={value} decimals={decimals} suffix={suffix} />
          </p>
          {subtext && (
            <p className="mt-1.5 text-[11px] text-[var(--color-text-muted)] flex items-center gap-1 truncate">
              <span className="truncate">{subtext}</span>
              {onClick && <span className="text-[var(--color-accent-cyan)] shrink-0">→</span>}
            </p>
          )}
        </div>
        <div className={`w-9 h-9 sm:w-10 sm:h-10 rounded-lg flex items-center justify-center shrink-0 ${ICON_BG[tone]}`}>
          <Icon size={17} strokeWidth={2} />
        </div>
      </div>
    </Card>
  );
}
