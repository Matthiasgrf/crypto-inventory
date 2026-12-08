import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { ArrowLeft, ExternalLink, Pencil, Trash2 } from 'lucide-react'
import { supabase } from '../lib/supabase'
import { useOrg } from '../lib/org'
import { unwrap, useAsync } from '../lib/useAsync'
import type { Asset, CryptoAsset, QuantumStatus } from '../lib/types'
import { assetKindLabel, assetTypeLabel, classificationLabel, environmentLabel, errorMessage, fmtDate, lifecycleLabel, quantumLabel } from '../lib/labels'
import { Button, Card, DefinitionList, EmptyState, ErrorBox, Notice, PageHeader, QuantumBadge, RiskScore, SeverityBadge, Spinner, Table, Tag, Td, Th } from '../components/ui'
import { StackedBar } from '../components/charts'
import { AssetForm } from '../components/AssetForm'
import { LeanixBadge } from '../components/LeanixBadge'
import { detailOf } from './Inventory'
import { quantumColor } from './Dashboard'

export function AssetDetailPage() {
  const { id } = useParams()
  const { org, canWrite, canAdmin } = useOrg()
  const navigate = useNavigate()
  const [editing, setEditing] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const { data, loading, error: loadError, reload } = useAsync(async () => {
    const [a, ca] = await Promise.all([
      supabase.from('assets').select('*').eq('id', id!).single(),
      supabase.from('crypto_assets').select('*').eq('asset_id', id!).order('risk_score', { ascending: false }),
    ])
    return { asset: unwrap(a) as Asset, crypto: unwrap(ca) as CryptoAsset[] }
  }, [id])

  async function remove() {
    if (!confirm('IT-Asset löschen? Zugeordnete Krypto-Assets bleiben erhalten, verlieren aber die Zuordnung.')) return
    const { error } = await supabase.from('assets').delete().eq('id', id!)
    if (error) setError(errorMessage(error)); else navigate('/assets')
  }

  if (loading && !data) return <Spinner />
  if (!data) return <ErrorBox error={loadError ?? 'Nicht gefunden'} />
  const { asset, crypto } = data
  const fromLeanix = asset.source === 'leanix'
  const qCount = crypto.reduce<Record<string, number>>((acc, c) => ((acc[c.quantum_status] = (acc[c.quantum_status] ?? 0) + 1), acc), {})

  return (
    <>
      <Link to="/assets" className="mb-3 inline-flex items-center gap-1 text-sm text-ink-500 hover:text-ink-900"><ArrowLeft className="size-4" />IT-Assets</Link>
      <PageHeader title={asset.name} subtitle={`${assetKindLabel[asset.kind]} · ${environmentLabel[asset.environment]}`}
        actions={<>
          {canWrite && <Button onClick={() => setEditing(true)}><Pencil className="size-4" />Bearbeiten</Button>}
          {canAdmin && !fromLeanix && <Button variant="danger" onClick={remove}><Trash2 className="size-4" />Löschen</Button>}
        </>} />
      <ErrorBox error={error} />
      {fromLeanix && (
        <Notice>
          <span className="mr-2 inline-block align-middle"><LeanixBadge asset={asset} /></span>
          Stammdaten (Name, Beschreibung, Owner, Lifecycle{asset.mastered_fields.includes('criticality') ? ', Kritikalität' : ''} …) werden in LeanIX gepflegt und nachts abgeglichen.
          Umgebung, Datenklassifizierung und Krypto-Daten pflegen Sie hier.
          {asset.external_url && <> <a href={asset.external_url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-medium underline">Factsheet öffnen<ExternalLink className="size-3" /></a></>}
          {asset.archived_at && <> Das Factsheet ist in LeanIX archiviert oder gelöscht ({fmtDate(asset.archived_at)}).</>}
        </Notice>
      )}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <Card title="Stammdaten" className="xl:col-span-2">
          <DefinitionList items={[
            ['Datenklassifizierung', classificationLabel[asset.data_classification]],
            ['Geschäftskritikalität', <SeverityBadge severity={asset.criticality} />],
            ['Owner', asset.owner], ['Geschäftsbereich', asset.business_unit],
            ['Lifecycle (LeanIX)', asset.lifecycle ? (lifecycleLabel[asset.lifecycle] ?? asset.lifecycle) : null],
            ['Hostname', asset.hostname ? <span className="font-mono text-xs">{asset.hostname}</span> : null],
            ['Tags', asset.tags.length ? <span className="flex flex-wrap gap-1">{asset.tags.map((t) => <Tag key={t}>{t}</Tag>)}</span> : null],
            ['Beschreibung', asset.description], ['Angelegt', fmtDate(asset.created_at)],
            ['Zuletzt aus LeanIX abgeglichen', asset.synced_at ? fmtDate(asset.synced_at, true) : null],
          ]} />
        </Card>
        <Card title="Quantenstatus">
          <StackedBar data={(['quantum_vulnerable', 'hybrid', 'quantum_safe', 'not_applicable', 'unknown'] as QuantumStatus[]).map((k) => ({ key: k, label: quantumLabel[k], value: qCount[k] ?? 0, color: quantumColor[k] }))} />
        </Card>
      </div>
      <div className="mt-6">
        <Card title={`Krypto-Assets (${crypto.length})`} pad={false}
          actions={<Link className="text-xs text-brand-600 hover:underline" to={`/inventory?asset=${asset.id}`}>Im Inventar filtern</Link>}>
          {crypto.length === 0 ? <EmptyState title="Diesem IT-Asset sind keine Krypto-Assets zugeordnet." /> : (
            <Table>
              <thead><tr><Th>Name</Th><Th>Typ</Th><Th>Details</Th><Th>Fundstelle</Th><Th>Quantenstatus</Th><Th>Risiko</Th></tr></thead>
              <tbody>
                {crypto.map((c) => (
                  <tr key={c.id} className="cursor-pointer hover:bg-surface-1" onClick={() => navigate(`/inventory/${c.id}`)}>
                    <Td className="font-medium">{c.name}</Td>
                    <Td className="text-ink-700">{assetTypeLabel[c.asset_type]}</Td>
                    <Td className="max-w-56 truncate text-xs text-ink-700">{detailOf(c)}</Td>
                    <Td className="max-w-64 truncate font-mono text-xs text-ink-500">{c.location ?? '–'}</Td>
                    <Td><QuantumBadge status={c.quantum_status} /></Td>
                    <Td><RiskScore score={c.risk_score} /></Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      </div>
      {editing && <AssetForm orgId={org!.id} initial={asset} onClose={() => setEditing(false)} onSaved={() => { setEditing(false); reload() }} />}
    </>
  )
}
