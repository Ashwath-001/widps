import { useEffect, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, ShieldAlert, X } from 'lucide-react';

export interface ActionDialogProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  tone?: 'default' | 'success' | 'danger';
  inputLabel?: string;
  inputPlaceholder?: string;
  initialValue?: string;
  inputRequired?: boolean;
  busy?: boolean;
  onCancel: () => void;
  onConfirm: (value: string) => void;
}

/** In-app modal dialog replacing browser-native prompt() and confirm() popups. */
export function ActionDialog({
  open,
  title,
  description,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  tone = 'default',
  inputLabel,
  inputPlaceholder = 'Enter details…',
  initialValue = '',
  inputRequired = false,
  busy = false,
  onCancel,
  onConfirm,
}: ActionDialogProps) {
  const [value, setValue] = useState(initialValue);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    setValue(initialValue);
    const id = requestAnimationFrame(() => inputRef.current?.focus());
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) onCancel();
    };
    window.addEventListener('keydown', onKey);
    return () => {
      cancelAnimationFrame(id);
      window.removeEventListener('keydown', onKey);
    };
  }, [open, initialValue, busy, onCancel]);

  if (!open) return null;

  const hasInput = typeof inputLabel === 'string';
  const trimmed = value.trim();
  const canSubmit = !busy && (!hasInput || !inputRequired || trimmed.length > 0);

  const toneIcon =
    tone === 'danger' ? (
      <ShieldAlert size={18} className="text-[var(--color-accent-danger)]" />
    ) : tone === 'success' ? (
      <CheckCircle2 size={18} className="text-[var(--color-accent-green)]" />
    ) : (
      <AlertTriangle size={18} className="text-[var(--color-accent-cyan)]" />
    );

  const confirmClasses =
    tone === 'danger'
      ? 'bg-red-500/20 hover:bg-red-500/30 border-red-500/40 text-red-300'
      : tone === 'success'
      ? 'bg-emerald-500/20 hover:bg-emerald-500/30 border-emerald-500/40 text-emerald-300'
      : 'bg-sky-500/20 hover:bg-sky-500/30 border-sky-500/40 text-sky-200';

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-md"
      role="dialog"
      aria-modal="true"
      aria-labelledby="action-dialog-title"
      onClick={() => !busy && onCancel()}
    >
      <div
        className="w-full max-w-md rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3 px-5 pt-4 pb-3 border-b border-[var(--color-border-soft)]">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="h-8 w-8 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border)] flex items-center justify-center shrink-0">
              {toneIcon}
            </div>
            <h3 id="action-dialog-title" className="text-sm font-semibold text-[var(--color-text)] truncate">
              {title}
            </h3>
          </div>
          <button
            type="button"
            onClick={onCancel}
            disabled={busy}
            aria-label="Close dialog"
            className="h-7 w-7 rounded-md flex items-center justify-center text-[var(--color-text-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-bg)] transition-colors"
          >
            <X size={15} />
          </button>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (canSubmit) onConfirm(trimmed);
          }}
          className="px-5 py-4 space-y-4"
        >
          <p className="text-xs leading-relaxed text-[var(--color-text-secondary)]">
            {description}
          </p>

          {hasInput && (
            <div className="space-y-1.5">
              <label className="block text-[11px] font-medium text-[var(--color-text-muted)]">
                {inputLabel}
              </label>
              <input
                ref={inputRef}
                type="text"
                value={value}
                onChange={(e) => setValue(e.target.value)}
                placeholder={inputPlaceholder}
                disabled={busy}
                className="w-full h-9 px-3 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border)] text-xs text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] focus:outline-none focus:border-[var(--color-accent-cyan)] transition-colors"
              />
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              type="button"
              onClick={onCancel}
              disabled={busy}
              className="h-8 px-3 rounded-lg text-xs font-medium border border-[var(--color-border)] text-[var(--color-text-secondary)] hover:bg-[var(--color-bg)] transition-colors cursor-pointer disabled:opacity-50"
            >
              {cancelLabel}
            </button>
            <button
              type="submit"
              disabled={!canSubmit}
              className={`h-8 px-3.5 rounded-lg text-xs font-semibold border transition-colors cursor-pointer disabled:opacity-50 ${confirmClasses}`}
            >
              {busy ? 'Working…' : confirmLabel}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
