import { Link } from 'react-router-dom'
import { Atom, KeyRound, RefreshCw, Server, ShieldAlert, Gauge, Radar } from 'lucide-react'
import { useState } from 'react'
import { supabase } from '../lib/supabase'
import { useOrg } from '../lib/org'
import { unwrap, useAsync } from '../lib/useAsync'
import type { DashboardStats, QuantumStatus, Severity } from '../lib/types'
import { assetKindLabel, assetTypeLabel, categoryLabel, environmentLabel, errorMessage, quantumLabel, severityLabel, severityOrder } from '../lib/labels'
import { Button, Card, EmptyState, ErrorBox, PageHeader, RiskScore, Spinner, StatTile } from '../components/ui'
import { BarList, Columns, StackedBar, type Datum } from '../components/charts'

export const severityColor: Record<Severity, string> = {
  critical: 'var(--color-critical)', high: 'var(--color-serious)', medium: 'var(--color-warning)', low: 'var(--color-brand-500)', info: 'var(--color-surface-3)',
}
export const quantumColor: Record<QuantumStatus, string> = {
  quantum_safe: 'var(--color-good)', hybrid: 'var(--color-series-3)', quantum_vulnerable: 'var(--color-critical)', not_applicable: 'var(--color-ink-500)', unknown: 'var(--color-surface-3)',
}

export function DashboardPage() {
  const { org, canWrite } = useOrg()
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)
  const { data, error, loading, reload } = useAsync(
    async () => unwrap(await supabase.rpc('dashboard_stats', { p_org: org!.id })) as DashboardStats,
    [org?.id],
  )

  async function reevaluate() {
    setBusy(true); setActionError(null)
    const { error } = await supabase.rpc('reevaluate_org', { p_org: org!.id })
    if (error) setActionError(errorMessage(error))
    await reload(); setBusy(false)
  }

  if (loading && !data) return <Spinner />
  const s = data
  const q = s?.by_quantum ?? {}
  const asymTotal = (q.quantum_vulnerable ?? 0) + (q.hybrid ?? 0) + (q.quantum_safe ?? 0)
  const readiness = asymTotal ? Math.round((((q.quantum_safe ?? 0) + (q.hybrid ?? 0)) / asymTotal) * 100) : 0
  const sev = s?.findings_by_severity ?? {}

  return (
    <>
      <PageHeader
        title="Dashboard"
        subtitle={`Kryptografische Lage von ${org?.name}`}
        actions={canWrite && <Button onClick={reevaluate} loading={busy}><RefreshCw className="size-4" />Neu bewerten</Button>}
      />
      <ErrorBox error={error ?? actionError} />

      {s && s.total_crypto_assets === 0 ? (
        <Card>
          <EmptyState icon={<Radar className="size-10" />} title="Noch keine Krypto-Assets inventarisiert">
            Importiere ein CycloneDX-CBOM, lade Zertifikate hoch, nutze den CLI-Scanner oder lade Demo-Daten.
            <div className="mt-4"><Link to="/discovery"><Button variant="primary">Zu Discovery & Import</Button></Link></div>
          </EmptyState>
        </Card>
      ) : s && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <StatTile label="Krypto-Assets" value={s.total_crypto_assets.toLocaleString('de-DE')} icon={<KeyRound className="size-4" />}
              hint={<>in {s.total_assets} IT-Assets</>} />
            <StatTile label="Offene Findings" value={s.open_findings.toLocaleString('de-DE')} icon={<ShieldAlert className="size-4" />} tone={(sev.critical ?? 0) > 0 ? 'critical' : undefined}
              hint={<><Link to="/findings?severity=critical" className="hover:underline">{sev.critical ?? 0} kritisch</Link> · <Link to="/findings?severity=high" className="hover:underline">{sev.high ?? 0} hoch</Link></>} />
            <StatTile label="PQC-Readiness (asymmetrisch)" value={`${readiness} %`} icon={<Atom className="size-4" />} tone={readiness < 50 ? 'warning' : 'good'}
              hint={<>{q.quantum_vulnerable ?? 0} quantenanfällige Verfahren</>} />
            <StatTile label="Ø Risiko-Score" value={s.avg_risk} icon={<Gauge className="size-4" />}
              hint={<>{s.cert_expiry.expired} abgelaufene, {s.cert_expiry.d30} bald ablaufende Zertifikate</>} />
          </div>

          <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
            <Card title="Offene Findings nach Schweregrad">
              <StackedBar data={severityOrder.map((k) => ({ key: k, label: severityLabel[k], value: sev[k] ?? 0, color: severityColor[k], href: `/findings?severity=${k}` }))} />
            </Card>
            <Card title="Quantenstatus aller Krypto-Assets">
              <StackedBar data={(['quantum_vulnerable', 'hybrid', 'quantum_safe', 'not_applicable', 'unknown'] as QuantumStatus[])
                .map((k) => ({ key: k, label: quantumLabel[k], value: q[k] ?? 0, color: quantumColor[k], href: `/inventory?quantum=${k}` }))} />
            </Card>
            <Card title="Zertifikatsablauf">
              <Columns data={[
                { key: 'expired', label: 'abgelaufen', value: s.cert_expiry.expired, color: 'var(--color-critical)' },
                { key: 'd30', label: '< 30 Tage', value: s.cert_expiry.d30, color: 'var(--color-serious)' },
                { key: 'd90', label: '30–90 Tage', value: s.cert_expiry.d90, color: 'var(--color-warning)' },
                { key: 'd365', label: '90–365 Tage', value: s.cert_expiry.d365, color: 'var(--color-brand-300)' },
                { key: 'later', label: '> 1 Jahr', value: s.cert_expiry.later, color: 'var(--color-brand-600)' },
              ]} />
            </Card>
          </div>

          <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
            <Card title="Häufigste Algorithmen">
              <BarList data={s.top_algorithms.map((a) => ({ key: a.algorithm, label: a.algorithm, value: a.count, color: quantumColor[a.quantum_status] ?? 'var(--color-brand-500)', href: `/inventory?algorithm=${encodeURIComponent(a.algorithm)}` }))} />
              <p className="mt-3 text-xs text-ink-500">Balkenfarbe = Quantenstatus (siehe Karte oben).</p>
            </Card>
            <Card title="Inventar nach Typ">
              <BarList data={Object.entries(s.by_type).sort((a, b) => (b[1] ?? 0) - (a[1] ?? 0)).map(([k, v]) => ({ key: k, label: assetTypeLabel[k as keyof typeof assetTypeLabel], value: v ?? 0, color: 'var(--color-series-1)', href: `/inventory?type=${k}` }))} />
            </Card>
            <Card title="Findings nach Kategorie">
              <BarList data={Object.entries(s.findings_by_category).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ key: k, label: categoryLabel[k] ?? k, value: v, color: 'var(--color-series-1)' } satisfies Datum))} emptyText="Keine offenen Findings" />
            </Card>
          </div>

          <Card title="IT-Assets mit dem höchsten Risiko" actions={<Link to="/assets" className="text-xs text-brand-600 hover:underline">Alle IT-Assets</Link>} pad={false}>
            {s.riskiest_assets.length === 0 ? <EmptyState icon={<Server className="size-8" />} title="Noch keine IT-Assets verknüpft" /> : (
              <ul className="divide-y divide-line">
                {s.riskiest_assets.map((a) => (
                  <li key={a.id} className="flex items-center gap-4 px-4 py-2.5 text-sm">
                    <Link to={`/assets/${a.id}`} className="min-w-0 flex-1 truncate font-medium hover:underline">{a.name}</Link>
                    <span className="hidden w-32 text-xs text-ink-500 md:block">{assetKindLabel[a.kind]}</span>
                    <span className="hidden w-24 text-xs text-ink-500 md:block">{environmentLabel[a.environment]}</span>
                    <span className="w-28 text-xs text-ink-500">{a.crypto_count} Krypto-Assets</span>
                    <span className="w-24 text-xs text-ink-500">{a.findings} Findings</span>
                    <RiskScore score={a.max_risk} />
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </div>
      )}
    </>
  )
}
