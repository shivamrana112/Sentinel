// Small shared building blocks. Kept deliberately plain: hierarchy comes from
// type and spacing, colour is reserved for state.
import type { ReactNode } from 'react';
import { AlertTriangle, Loader2 } from 'lucide-react';
import { clsx } from '../lib/format';

export function Panel({ title, aside, children, className, pad = true }: {
  title?: ReactNode; aside?: ReactNode; children: ReactNode; className?: string; pad?: boolean;
}) {
  return (
    <section className={clsx('panel flex flex-col min-w-0', className)}>
      {(title || aside) && (
        <header className="flex items-center justify-between gap-3 px-4 pt-3.5 pb-2">
          {title && <h2 className="text-[13px] font-semibold text-fg tracking-[0.01em]">{title}</h2>}
          {aside && <div className="flex items-center gap-2 text-xs text-fg-3">{aside}</div>}
        </header>
      )}
      <div className={clsx('min-w-0 flex-1', pad && 'px-4 pb-4')}>{children}</div>
    </section>
  );
}

export function Button({ children, onClick, tone = 'default', size = 'md', disabled, title, type = 'button', className }: {
  children: ReactNode; onClick?: () => void; tone?: 'default' | 'primary' | 'danger' | 'ghost'; size?: 'sm' | 'md';
  disabled?: boolean; title?: string; type?: 'button' | 'submit'; className?: string;
}) {
  const tones = {
    default: 'bg-ink-3 hover:bg-ink-4 text-fg border border-line',
    primary: 'bg-signal text-ink-0 hover:bg-[#62defa] border border-signal font-semibold',
    danger: 'bg-crit/12 text-crit hover:bg-crit/20 border border-crit/40',
    ghost: 'text-fg-2 hover:text-fg hover:bg-ink-3 border border-transparent',
  };
  return (
    <button
      type={type}
      title={title}
      disabled={disabled}
      onClick={onClick}
      className={clsx(
        'inline-flex items-center justify-center gap-1.5 rounded-md transition-colors duration-150 disabled:opacity-40 disabled:pointer-events-none whitespace-nowrap',
        size === 'sm' ? 'h-7 px-2.5 text-xs' : 'h-9 px-3.5 text-[13px]',
        tones[tone],
        className,
      )}
    >
      {children}
    </button>
  );
}

export function Tag({ children, tone = 'fg-3', className }: { children: ReactNode; tone?: string; className?: string }) {
  const map: Record<string, string> = {
    crit: 'text-crit bg-crit/10 border-crit/30',
    warn: 'text-warn bg-warn/10 border-warn/30',
    ok: 'text-ok bg-ok/10 border-ok/30',
    signal: 'text-signal bg-signal/10 border-signal/30',
    link: 'text-link bg-link/10 border-link/30',
    violet: 'text-violet bg-violet/10 border-violet/30',
    'fg-3': 'text-fg-2 bg-ink-3 border-line',
  };
  return (
    <span className={clsx('inline-flex items-center gap-1 rounded px-1.5 h-5 text-[11px] font-medium border whitespace-nowrap', map[tone] ?? map['fg-3'], className)}>
      {children}
    </span>
  );
}

export function Stat({ label, value, sub, tone, onClick }: {
  label: string; value: ReactNode; sub?: ReactNode; tone?: 'crit' | 'warn' | 'ok' | 'signal'; onClick?: () => void;
}) {
  const toneCls = tone ? { crit: 'text-crit', warn: 'text-warn', ok: 'text-ok', signal: 'text-signal' }[tone] : 'text-fg';
  const Comp = onClick ? 'button' : 'div';
  return (
    <Comp onClick={onClick} className={clsx('text-left min-w-0', onClick && 'group cursor-pointer')}>
      <div className={clsx('display text-[28px] leading-none', toneCls)}>{value}</div>
      <div className="mt-2 text-[12.5px] text-fg-2 group-hover:text-fg">{label}</div>
      {sub && <div className="mt-0.5 text-[11.5px] text-fg-3">{sub}</div>}
    </Comp>
  );
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 text-fg-3 text-sm">
      <Loader2 className="size-4 animate-spin" />
      {label}
    </div>
  );
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-start gap-2 py-8 px-2 max-w-md">
      <div className="text-[15px] font-semibold text-fg">{title}</div>
      {children && <div className="text-fg-2 text-[13px]">{children}</div>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function ErrorNote({ children }: { children: ReactNode }) {
  return (
    <div className="flex gap-2 items-start text-[13px] text-crit bg-crit/8 border border-crit/25 rounded-md p-3">
      <AlertTriangle className="size-4 mt-0.5 shrink-0" />
      <div>{children}</div>
    </div>
  );
}

// Horizontal bar used for scores and factor contributions.
export function Bar({ value, max = 100, tone = 'signal', className }: { value: number; max?: number; tone?: string; className?: string }) {
  const w = Math.max(0, Math.min(100, (value / max) * 100));
  const c: Record<string, string> = { signal: 'bg-signal', crit: 'bg-crit', warn: 'bg-warn', ok: 'bg-ok', link: 'bg-link', violet: 'bg-violet', 'fg-3': 'bg-fg-3' };
  return (
    <div className={clsx('h-1.5 rounded-full bg-ink-4 overflow-hidden', className)}>
      <div className={clsx('h-full rounded-full transition-[width] duration-500', c[tone] ?? 'bg-signal')} style={{ width: `${w}%` }} />
    </div>
  );
}

export function Segmented<T extends string>({ value, options, onChange, size = 'md' }: {
  value: T; options: { value: T; label: ReactNode }[]; onChange: (v: T) => void; size?: 'sm' | 'md';
}) {
  return (
    <div role="tablist" className="inline-flex rounded-md bg-ink-1 border border-line-soft p-0.5">
      {options.map((o) => (
        <button
          key={o.value}
          role="tab"
          aria-selected={value === o.value}
          onClick={() => onChange(o.value)}
          className={clsx(
            'rounded px-2.5 transition-colors',
            size === 'sm' ? 'h-6 text-xs' : 'h-7 text-[13px]',
            value === o.value ? 'bg-ink-4 text-fg shadow-[inset_0_0_0_1px_#34d3f566]' : 'text-fg-3 hover:text-fg-2',
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="flex flex-col gap-1 min-w-0">
      <span className="text-xs text-fg-2">{label}</span>
      {children}
      {hint && <span className="text-[11px] text-fg-3">{hint}</span>}
    </label>
  );
}

export const inputCls =
  'h-9 rounded-md bg-ink-1 border border-line px-2.5 text-[13px] text-fg placeholder:text-fg-3 focus:border-signal focus:outline-none min-w-0';

export function Select({ value, onChange, children, className }: { value: string; onChange: (v: string) => void; children: ReactNode; className?: string }) {
  return (
    <select value={value} onChange={(e) => onChange(e.target.value)} className={clsx(inputCls, 'pr-7', className)}>
      {children}
    </select>
  );
}

export function KeyValue({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(90px,auto)_1fr] gap-x-4 gap-y-1.5 text-[13px]">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-fg-3">{k}</dt>
          <dd className="text-fg min-w-0 break-words">{v}</dd>
        </div>
      ))}
    </dl>
  );
}
