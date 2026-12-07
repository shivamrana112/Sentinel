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
        <header className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 px-5 pt-4 pb-3">
          {title && <h2 className="display text-[19px] leading-snug">{title}</h2>}
          {aside && <div className="flex items-center gap-2 text-[12px] text-fg-3">{aside}</div>}
        </header>
      )}
      <div className={clsx('min-w-0 flex-1', pad && 'px-5 pb-5')}>{children}</div>
    </section>
  );
}

export function Button({ children, onClick, tone = 'default', size = 'md', disabled, title, type = 'button', className }: {
  children: ReactNode; onClick?: () => void; tone?: 'default' | 'primary' | 'danger' | 'ghost'; size?: 'sm' | 'md';
  disabled?: boolean; title?: string; type?: 'button' | 'submit'; className?: string;
}) {
  const tones = {
    default: 'bg-raised hover:bg-tint text-fg border border-hairline',
    primary: 'bg-primary text-white hover:bg-primary-hover border border-primary font-medium',
    danger: 'bg-raised text-crit hover:bg-crit/8 border border-crit/35',
    ghost: 'text-fg-2 hover:text-fg hover:bg-tint border border-transparent',
  };
  return (
    <button
      type={type}
      title={title}
      disabled={disabled}
      onClick={onClick}
      className={clsx(
        'inline-flex items-center justify-center gap-1.5 rounded-[7px] transition-colors duration-150 focus-visible:outline-offset-2 disabled:opacity-40 disabled:pointer-events-none whitespace-nowrap',
        size === 'sm' ? 'h-7 px-2.5 text-xs' : 'h-9 px-3.5 text-[13px]',
        tones[tone],
        className,
      )}
    >
      {children}
    </button>
  );
}

// Soft tinted badge. Status tones carry a small dot so the meaning never
// rests on the text colour alone.
export function Tag({ children, tone = 'fg-3', className }: { children: ReactNode; tone?: string; className?: string }) {
  const map: Record<string, string> = {
    crit: 'text-crit bg-danger/8 border-danger/20',
    warn: 'text-warn bg-amber/12 border-amber/25',
    ok: 'text-ok bg-teal/10 border-teal/25',
    track: 'text-track-text bg-track/10 border-track/25',
    signal: 'text-signal bg-primary/7 border-primary/20',
    link: 'text-link bg-info/8 border-info/20',
    violet: 'text-violet bg-violet/8 border-violet/20',
    'fg-3': 'text-fg-2 bg-raised border-hairline',
  };
  const dot: Record<string, string> = { crit: 'bg-danger', warn: 'bg-amber', ok: 'bg-teal', track: 'bg-track' };
  return (
    <span className={clsx('inline-flex items-center gap-1.5 rounded-full px-2 h-5 text-[11px] font-medium border whitespace-nowrap', map[tone] ?? map['fg-3'], className)}>
      {dot[tone] && <span aria-hidden className={clsx('size-1.5 rounded-full shrink-0', dot[tone])} />}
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
      <div className={clsx('display text-[32px] leading-none', toneCls)}>{value}</div>
      <div className="mt-2 text-[13px] text-fg-2 group-hover:text-fg">{label}</div>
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
      <div className="display text-[19px]">{title}</div>
      {children && <div className="text-fg-2 text-[13px]">{children}</div>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function ErrorNote({ children }: { children: ReactNode }) {
  return (
    <div role="alert" className="flex gap-2 items-start text-[13px] text-crit bg-danger/6 border border-danger/20 rounded-[10px] p-3">
      <AlertTriangle className="size-4 mt-0.5 shrink-0" />
      <div>{children}</div>
    </div>
  );
}

// Thin horizontal bar used for scores and factor contributions.
export function Bar({ value, max = 100, tone = 'signal', className }: { value: number; max?: number; tone?: string; className?: string }) {
  const w = Math.max(0, Math.min(100, (value / max) * 100));
  const c: Record<string, string> = { signal: 'bg-teal', crit: 'bg-danger', warn: 'bg-amber', ok: 'bg-teal', track: 'bg-track', link: 'bg-info', violet: 'bg-violet', 'fg-3': 'bg-subtle' };
  return (
    <div className={clsx('h-1.5 rounded-full bg-hairline overflow-hidden', className)}>
      <div className={clsx('h-full rounded-full transition-[width] duration-500 ease-out', c[tone] ?? 'bg-teal')} style={{ width: `${w}%` }} />
    </div>
  );
}

export function Segmented<T extends string>({ value, options, onChange, size = 'md' }: {
  value: T; options: { value: T; label: ReactNode }[]; onChange: (v: T) => void; size?: 'sm' | 'md';
}) {
  return (
    <div role="tablist" className="inline-flex rounded-lg bg-tint/70 border border-hairline p-0.5">
      {options.map((o) => (
        <button
          key={o.value}
          role="tab"
          aria-selected={value === o.value}
          onClick={() => onChange(o.value)}
          className={clsx(
            'rounded-md px-2.5 transition-colors whitespace-nowrap',
            size === 'sm' ? 'h-6 text-xs' : 'h-7 text-[13px]',
            value === o.value ? 'bg-raised text-primary font-medium shadow-[0_0_0_1px_var(--color-hairline)]' : 'text-fg-3 hover:text-fg',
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
      <span className="text-[12.5px] text-fg-2">{label}</span>
      {children}
      {hint && <span className="text-[11px] text-fg-3">{hint}</span>}
    </label>
  );
}

export const inputCls =
  'h-9 rounded-[7px] bg-raised border border-hairline px-2.5 text-[13px] text-fg placeholder:text-fg-3 focus:border-teal focus:outline-none focus-visible:ring-2 focus-visible:ring-teal/30 min-w-0';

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

// Page header pattern: muted context line, serif headline, one metric
// sentence, then actions. Headlines are built only from engine values the
// page already has.
export function PageHeader({ context, title, metric, children, actions, className }: {
  context?: ReactNode; title: ReactNode; metric?: ReactNode; children?: ReactNode; actions?: ReactNode; className?: string;
}) {
  return (
    <header className={clsx('flex flex-wrap items-end justify-between gap-x-8 gap-y-4', className)}>
      <div className="min-w-0 max-w-[880px]">
        {context && <div className="text-[13px] text-fg-3">{context}</div>}
        <h1 className="headline mt-1.5">{title}</h1>
        {metric && <p className="mt-2.5 text-[16px] text-fg-2 leading-snug">{metric}</p>}
        {children && <div className="mt-2 text-[13.5px] text-fg-3 max-w-[78ch] leading-relaxed">{children}</div>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}

// Keeps identifiers such as WS-FIN-01 from breaking at their hyphens.
export function Nowrap({ children }: { children: ReactNode }) {
  return <span className="whitespace-nowrap">{children}</span>;
}

// Section heading used between panels.
export function SectionTitle({ children, aside }: { children: ReactNode; aside?: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-4">
      <h2 className="display text-[24px] leading-tight">{children}</h2>
      {aside && <div className="text-[12.5px] text-fg-3">{aside}</div>}
    </div>
  );
}
