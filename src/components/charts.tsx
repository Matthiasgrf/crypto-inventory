import { useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { cx } from './ui'

/**
 * Schlanke, abhängigkeitsfreie Diagramme nach den Dataviz-Regeln:
 * dünne Marken, 2px-Abstände zwischen Segmenten, Werte als Text in Textfarbe,
 * Hover-Tooltip auf jeder Marke, Legende mit Text (Farbe nie allein).
 */

export interface Datum { key: string; label: string; value: number; color: string; icon?: ReactNode; href?: string }

function Tooltip({ children }: { children: ReactNode }) {
  return (
    <div className="pointer-events-none absolute -top-2 left-1/2 z-20 -translate-x-1/2 -translate-y-full whitespace-nowrap rounded-md bg-ink-900 px-2 py-1 text-xs text-white shadow">
      {children}
    </div>
  )
}

const pct = (v: number, total: number) => (total ? `${Math.round((v / total) * 100)} %` : '0 %')

/** Horizontale Balkenliste – für Rangfolgen (Algorithmen, Assets …). */
export function BarList({ data, emptyText = 'Keine Daten', valueSuffix }: { data: Datum[]; emptyText?: string; valueSuffix?: string }) {
  const [hover, setHover] = useState<string | null>(null)
  const max = Math.max(1, ...data.map((d) => d.value))
  const total = data.reduce((s, d) => s + d.value, 0)
  if (!data.length) return <p className="py-6 text-center text-sm text-ink-500">{emptyText}</p>
  return (
    <ul className="space-y-2" role="list">
      {data.map((d) => (
        <li key={d.key} className="relative" onMouseEnter={() => setHover(d.key)} onMouseLeave={() => setHover(null)}>
          <div className="mb-1 flex items-center justify-between gap-2 text-xs">
            <span className="flex min-w-0 items-center gap-1.5 truncate text-ink-700">{d.icon}{d.href ? <Link className="truncate hover:underline" to={d.href}>{d.label}</Link> : <span className="truncate">{d.label}</span>}</span>
            <span className="tabular-nums text-ink-900">{d.value.toLocaleString('de-DE')}{valueSuffix}</span>
          </div>
          <div className="h-2 w-full rounded-full bg-surface-2">
            <div className={cx('h-2 rounded-full transition-opacity', hover && hover !== d.key && 'opacity-50')} style={{ width: `${Math.max((d.value / max) * 100, 1.5)}%`, background: d.color }} />
          </div>
          {hover === d.key && <Tooltip>{d.label}: {d.value.toLocaleString('de-DE')}{valueSuffix} ({pct(d.value, total)})</Tooltip>}
        </li>
      ))}
    </ul>
  )
}

/** 100-%-Stapelbalken mit Legende – für Anteile (Quantenstatus, Schweregrade). */
export function StackedBar({ data, height = 14 }: { data: Datum[]; height?: number }) {
  const [hover, setHover] = useState<string | null>(null)
  const items = data.filter((d) => d.value > 0)
  const total = items.reduce((s, d) => s + d.value, 0)
  return (
    <div>
      <div className="relative flex w-full gap-[2px] overflow-visible" style={{ height }}>
        {total === 0 && <div className="h-full w-full rounded bg-surface-2" />}
        {items.map((d, i) => (
          <div
            key={d.key}
            className={cx('relative h-full transition-opacity', i === 0 && 'rounded-l', i === items.length - 1 && 'rounded-r', hover && hover !== d.key && 'opacity-50')}
            style={{ width: `${(d.value / total) * 100}%`, background: d.color, minWidth: 3 }}
            onMouseEnter={() => setHover(d.key)}
            onMouseLeave={() => setHover(null)}
          >
            {hover === d.key && <Tooltip>{d.label}: {d.value.toLocaleString('de-DE')} ({pct(d.value, total)})</Tooltip>}
          </div>
        ))}
      </div>
      <ul className="mt-3 grid grid-cols-1 gap-x-4 gap-y-1.5 text-xs sm:grid-cols-2">
        {data.map((d) => (
          <li key={d.key} className="flex items-center justify-between gap-2" onMouseEnter={() => setHover(d.key)} onMouseLeave={() => setHover(null)}>
            <span className="flex items-center gap-1.5 text-ink-700">
              <span className="inline-block size-2.5 rounded-sm" style={{ background: d.color }} aria-hidden />
              {d.icon}{d.href ? <Link to={d.href} className="hover:underline">{d.label}</Link> : d.label}
            </span>
            <span className="tabular-nums text-ink-900">{d.value.toLocaleString('de-DE')} <span className="text-ink-500">· {pct(d.value, total)}</span></span>
          </li>
        ))}
      </ul>
    </div>
  )
}

/** Säulen für geordnete Buckets (z. B. Zertifikatsablauf). */
export function Columns({ data, height = 140 }: { data: Datum[]; height?: number }) {
  const [hover, setHover] = useState<string | null>(null)
  const max = Math.max(1, ...data.map((d) => d.value))
  return (
    <div className="flex items-end gap-3" style={{ height: height + 40 }}>
      {data.map((d) => (
        <div key={d.key} className="relative flex flex-1 flex-col items-center justify-end" onMouseEnter={() => setHover(d.key)} onMouseLeave={() => setHover(null)}>
          <span className="mb-1 text-xs tabular-nums text-ink-900">{d.value}</span>
          <div className={cx('w-full max-w-14 rounded-t transition-opacity', hover && hover !== d.key && 'opacity-50')}
            style={{ height: Math.max((d.value / max) * height, d.value ? 4 : 2), background: d.value ? d.color : 'var(--color-surface-3)' }} />
          <span className="mt-1.5 flex h-8 items-start gap-1 text-center text-[11px] leading-tight text-ink-500">{d.icon}{d.label}</span>
          {hover === d.key && <Tooltip>{d.label}: {d.value}</Tooltip>}
        </div>
      ))}
    </div>
  )
}
