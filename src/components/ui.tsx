import { useEffect, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from 'react'
import { AlertOctagon, AlertTriangle, CheckCircle2, CircleDashed, Info, Loader2, ShieldAlert, ShieldCheck, ShieldQuestion, X, ShieldHalf, ArrowDown } from 'lucide-react'
import type { QuantumStatus, Severity } from '../lib/types'
import { quantumLabel, severityLabel } from '../lib/labels'

export const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(' ')

// ---------------------------------------------------------------- Buttons
type Variant = 'primary' | 'secondary' | 'danger' | 'ghost'
export function Button({ variant = 'secondary', size = 'md', loading, className, children, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; size?: 'sm' | 'md'; loading?: boolean }) {
  const styles: Record<Variant, string> = {
    primary: 'bg-brand-600 text-white hover:bg-brand-700 border-transparent',
    secondary: 'bg-white text-ink-900 border-line hover:bg-surface-2',
    danger: 'bg-white text-critical border-line hover:bg-red-50',
    ghost: 'bg-transparent text-ink-700 border-transparent hover:bg-surface-2',
  }
  return (
    <button
      className={cx('inline-flex items-center justify-center gap-1.5 rounded-md border font-medium transition-colors disabled:opacity-50 disabled:cursor-not-allowed',
        size === 'sm' ? 'px-2.5 py-1 text-xs' : 'px-3.5 py-2 text-sm', styles[variant], className)}
      disabled={loading || rest.disabled}
      {...rest}
    >
      {loading && <Loader2 className="size-4 animate-spin" />}
      {children}
    </button>
  )
}

// ---------------------------------------------------------------- Layout
export function Card({ title, actions, children, className, pad = true }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; pad?: boolean }) {
  return (
    <section className={cx('rounded-lg border border-line bg-white', className)}>
      {(title || actions) && (
        <header className="flex items-center justify-between gap-3 border-b border-line px-4 py-3">
          <h2 className="text-sm font-semibold text-ink-900">{title}</h2>
          <div className="flex items-center gap-2">{actions}</div>
        </header>
      )}
      <div className={pad ? 'p-4' : ''}>{children}</div>
    </section>
  )
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-ink-900">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-ink-500">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}

export function Spinner({ label = 'Lädt …' }: { label?: string }) {
  return <div className="flex items-center gap-2 p-6 text-sm text-ink-500"><Loader2 className="size-4 animate-spin" />{label}</div>
}

export function ErrorBox({ error }: { error: string | null }) {
  if (!error) return null
  return <div role="alert" className="mb-4 flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800"><AlertOctagon className="mt-0.5 size-4 shrink-0" />{error}</div>
}

export function Notice({ children, tone = 'info' }: { children: ReactNode; tone?: 'info' | 'success' }) {
  return (
    <div className={cx('mb-4 flex items-start gap-2 rounded-md border px-3 py-2 text-sm',
      tone === 'success' ? 'border-green-200 bg-green-50 text-green-900' : 'border-brand-100 bg-brand-50 text-brand-900')}>
      {tone === 'success' ? <CheckCircle2 className="mt-0.5 size-4 shrink-0" /> : <Info className="mt-0.5 size-4 shrink-0" />}
      <div>{children}</div>
    </div>
  )
}

export function EmptyState({ icon, title, children }: { icon?: ReactNode; title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-6 py-14 text-center">
      <div className="text-ink-300">{icon ?? <CircleDashed className="size-10" />}</div>
      <p className="font-medium text-ink-900">{title}</p>
      {children && <div className="max-w-md text-sm text-ink-500">{children}</div>}
    </div>
  )
}

// ---------------------------------------------------------------- Form
export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-medium text-ink-700">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-ink-500">{hint}</span>}
    </label>
  )
}
const inputCls = 'w-full rounded-md border border-line bg-white px-3 py-2 text-sm text-ink-900 placeholder:text-ink-300 focus:border-brand-500 focus:outline-none focus:ring-2 focus:ring-brand-100 disabled:bg-surface-2'
export const Input = (p: InputHTMLAttributes<HTMLInputElement>) => <input {...p} className={cx(inputCls, p.className)} />
export const Textarea = (p: TextareaHTMLAttributes<HTMLTextAreaElement>) => <textarea {...p} className={cx(inputCls, p.className)} />
export function Select({ options, ...p }: SelectHTMLAttributes<HTMLSelectElement> & { options: { value: string; label: string }[] }) {
  return (
    <select {...p} className={cx(inputCls, 'pr-8', p.className)}>
      {options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
    </select>
  )
}

// ---------------------------------------------------------------- Modal
export function Modal({ open, onClose, title, children, footer, wide }: { open: boolean; onClose: () => void; title: string; children: ReactNode; footer?: ReactNode; wide?: boolean }) {
  useEffect(() => {
    if (!open) return
    const h = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', h)
    return () => window.removeEventListener('keydown', h)
  }, [open, onClose])
  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-ink-900/40 p-4 pt-[8vh]" onMouseDown={onClose}>
      <div role="dialog" aria-modal="true" aria-label={title} className={cx('w-full rounded-lg bg-white shadow-xl', wide ? 'max-w-3xl' : 'max-w-lg')} onMouseDown={(e) => e.stopPropagation()}>
        <header className="flex items-center justify-between border-b border-line px-5 py-3">
          <h2 className="font-semibold">{title}</h2>
          <button onClick={onClose} className="rounded p-1 text-ink-500 hover:bg-surface-2" aria-label="Schließen"><X className="size-4" /></button>
        </header>
        <div className="max-h-[70vh] overflow-y-auto p-5">{children}</div>
        {footer && <footer className="flex justify-end gap-2 border-t border-line px-5 py-3">{footer}</footer>}
      </div>
    </div>
  )
}

// ---------------------------------------------------------------- Status-Badges (Farbe + Icon + Text)
const sevStyle: Record<Severity, { cls: string; icon: ReactNode }> = {
  critical: { cls: 'bg-red-50 text-red-800 ring-red-200', icon: <AlertOctagon className="size-3.5 text-critical" /> },
  high: { cls: 'bg-orange-50 text-orange-900 ring-orange-200', icon: <AlertTriangle className="size-3.5 text-serious" /> },
  medium: { cls: 'bg-amber-50 text-amber-900 ring-amber-200', icon: <AlertTriangle className="size-3.5 text-warning" /> },
  low: { cls: 'bg-brand-50 text-brand-900 ring-brand-100', icon: <ArrowDown className="size-3.5 text-brand-600" /> },
  info: { cls: 'bg-surface-2 text-ink-700 ring-line', icon: <Info className="size-3.5 text-ink-500" /> },
}
export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = sevStyle[severity]
  return <span className={cx('inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset', s.cls)}>{s.icon}{severityLabel[severity]}</span>
}

const qStyle: Record<QuantumStatus, { cls: string; icon: ReactNode }> = {
  quantum_safe: { cls: 'bg-green-50 text-green-900 ring-green-200', icon: <ShieldCheck className="size-3.5 text-good" /> },
  hybrid: { cls: 'bg-teal-50 text-teal-900 ring-teal-200', icon: <ShieldHalf className="size-3.5 text-teal-600" /> },
  quantum_vulnerable: { cls: 'bg-red-50 text-red-800 ring-red-200', icon: <ShieldAlert className="size-3.5 text-critical" /> },
  not_applicable: { cls: 'bg-surface-2 text-ink-700 ring-line', icon: <ShieldAlert className="size-3.5 text-ink-500" /> },
  unknown: { cls: 'bg-surface-2 text-ink-500 ring-line', icon: <ShieldQuestion className="size-3.5 text-ink-300" /> },
}
export function QuantumBadge({ status }: { status: QuantumStatus }) {
  const s = qStyle[status]
  return <span className={cx('inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset', s.cls)}>{s.icon}{quantumLabel[status]}</span>
}

export function RiskScore({ score }: { score: number }) {
  const color = score >= 85 ? 'bg-critical' : score >= 65 ? 'bg-serious' : score >= 40 ? 'bg-warning' : score > 0 ? 'bg-brand-500' : 'bg-good'
  return (
    <span className="inline-flex items-center gap-2" title={`Risiko-Score ${score} von 100`}>
      <span className="relative h-1.5 w-12 overflow-hidden rounded-full bg-surface-3">
        <span className={cx('absolute inset-y-0 left-0 rounded-full', color)} style={{ width: `${Math.max(score, 4)}%` }} />
      </span>
      <span className="w-6 text-right text-xs tabular-nums text-ink-700">{score}</span>
    </span>
  )
}

export function Tag({ children }: { children: ReactNode }) {
  return <span className="inline-flex items-center rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-ink-700">{children}</span>
}

// ---------------------------------------------------------------- Tabellen
export function Table({ children }: { children: ReactNode }) {
  return <div className="overflow-x-auto"><table className="w-full border-collapse text-sm">{children}</table></div>
}
export const Th = ({ children, className }: { children?: ReactNode; className?: string }) => (
  <th className={cx('border-b border-line bg-surface-1 px-3 py-2 text-left text-xs font-medium uppercase tracking-wide text-ink-500', className)}>{children}</th>
)
export const Td = ({ children, className, colSpan }: { children?: ReactNode; className?: string; colSpan?: number }) => (
  <td colSpan={colSpan} className={cx('border-b border-line px-3 py-2 align-middle text-ink-900', className)}>{children}</td>
)

export function Pagination({ page, pageSize, total, onPage }: { page: number; pageSize: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / pageSize))
  return (
    <div className="flex items-center justify-between px-3 py-2 text-xs text-ink-500">
      <span>{total.toLocaleString('de-DE')} Einträge</span>
      <div className="flex items-center gap-2">
        <Button size="sm" variant="ghost" disabled={page <= 0} onClick={() => onPage(page - 1)}>Zurück</Button>
        <span className="tabular-nums">Seite {page + 1} / {pages}</span>
        <Button size="sm" variant="ghost" disabled={page + 1 >= pages} onClick={() => onPage(page + 1)}>Weiter</Button>
      </div>
    </div>
  )
}

export function StatTile({ label, value, hint, icon, tone }: { label: string; value: ReactNode; hint?: ReactNode; icon?: ReactNode; tone?: 'critical' | 'good' | 'warning' }) {
  return (
    <div className="rounded-lg border border-line bg-white p-4">
      <div className="flex items-center justify-between text-xs font-medium text-ink-500">{label}<span className={cx(tone === 'critical' ? 'text-critical' : tone === 'good' ? 'text-good' : tone === 'warning' ? 'text-serious' : 'text-ink-300')}>{icon}</span></div>
      <div className="mt-2 text-3xl font-semibold tabular-nums tracking-tight text-ink-900">{value}</div>
      {hint && <div className="mt-1 text-xs text-ink-500">{hint}</div>}
    </div>
  )
}

export function DefinitionList({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-1 gap-x-6 gap-y-3 sm:grid-cols-2">
      {items.filter(([, v]) => v !== null && v !== undefined && v !== '').map(([k, v]) => (
        <div key={k} className="min-w-0">
          <dt className="text-xs text-ink-500">{k}</dt>
          <dd className="mt-0.5 break-words text-sm text-ink-900">{v}</dd>
        </div>
      ))}
    </dl>
  )
}
