import { useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Plus, Search, Server } from 'lucide-react'
import { supabase } from '../lib/supabase'
import { useOrg } from '../lib/org'
import { unwrap, useAsync } from '../lib/useAsync'
import type { Asset, QuantumStatus } from '../lib/types'
import { assetKindLabel, classificationLabel, environmentLabel } from '../lib/labels'
import { Button, Card, EmptyState, ErrorBox, Input, PageHeader, RiskScore, SeverityBadge, Spinner, Table, Td, Th } from '../components/ui'
import { AssetForm } from '../components/AssetForm'

type Row = Asset & { crypto_assets: { risk_score: number; quantum_status: QuantumStatus }[] }

export function AssetsPage() {
  const { org, canWrite } = useOrg()
  const navigate = useNavigate()
  const [q, setQ] = useState('')
  const [showForm, setShowForm] = useState(false)
  const { data, error, loading } = useAsync(async () =>
    unwrap(await supabase.from('assets').select('*, crypto_assets(risk_score,quantum_status)').eq('org_id', org!.id).order('name')) as Row[], [org?.id])

  const rows = useMemo(() => (data ?? [])
    .filter((a) => !q || `${a.name} ${a.owner ?? ''} ${a.hostname ?? ''} ${a.tags.join(' ')}`.toLowerCase().includes(q.toLowerCase()))
    .map((a) => ({
      ...a,
      count: a.crypto_assets.length,
      maxRisk: Math.max(0, ...a.crypto_assets.map((c) => c.risk_score)),
      vulnerable: a.crypto_assets.filter((c) => c.quantum_status === 'quantum_vulnerable').length,
    }))
    .sort((a, b) => b.maxRisk - a.maxRisk || a.name.localeCompare(b.name)), [data, q])

  return (
    <>
      <PageHeader title="IT-Assets" subtitle="Anwendungen, Systeme, Endpunkte und Schlüsselspeicher, in denen Kryptografie eingesetzt wird."
        actions={canWrite && <Button variant="primary" onClick={() => setShowForm(true)}><Plus className="size-4" />IT-Asset anlegen</Button>} />
      <ErrorBox error={error} />
      <Card pad={false}>
        <div className="border-b border-line p-3">
          <div className="relative max-w-md"><Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-ink-300" /><Input className="pl-8" placeholder="Suche nach Name, Owner, Host, Tag …" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        </div>
        {loading && !data ? <Spinner /> : rows.length === 0 ? <EmptyState icon={<Server className="size-10" />} title="Keine IT-Assets">IT-Assets werden beim Import automatisch angelegt oder können manuell erfasst werden.</EmptyState> : (
          <Table>
            <thead><tr><Th>Name</Th><Th>Art</Th><Th>Umgebung</Th><Th>Klassifizierung</Th><Th>Kritikalität</Th><Th>Owner</Th><Th>Krypto-Assets</Th><Th>Quantenanfällig</Th><Th>Max. Risiko</Th></tr></thead>
            <tbody>
              {rows.map((a) => (
                <tr key={a.id} className="cursor-pointer hover:bg-surface-1" onClick={() => navigate(`/assets/${a.id}`)}>
                  <Td><Link to={`/assets/${a.id}`} className="font-medium hover:underline" onClick={(e) => e.stopPropagation()}>{a.name}</Link>{a.hostname && <div className="font-mono text-xs text-ink-500">{a.hostname}</div>}</Td>
                  <Td className="text-ink-700">{assetKindLabel[a.kind]}</Td>
                  <Td className="text-ink-700">{environmentLabel[a.environment]}</Td>
                  <Td className="text-ink-700">{classificationLabel[a.data_classification]}</Td>
                  <Td><SeverityBadge severity={a.criticality} /></Td>
                  <Td className="text-ink-700">{a.owner ?? '–'}</Td>
                  <Td className="tabular-nums">{a.count}</Td>
                  <Td className="tabular-nums">{a.vulnerable}</Td>
                  <Td><RiskScore score={a.maxRisk} /></Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
      {showForm && <AssetForm orgId={org!.id} onClose={() => setShowForm(false)} onSaved={(id) => navigate(`/assets/${id}`)} />}
    </>
  )
}
