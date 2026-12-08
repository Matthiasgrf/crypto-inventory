import { useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { Download, FileJson, KeyRound, Plus, Search } from 'lucide-react'
import { supabase } from '../lib/supabase'
import { useOrg } from '../lib/org'
import { unwrap, useAsync } from '../lib/useAsync'
import type { CryptoAsset } from '../lib/types'
import { assetTypeLabel, daysUntil, errorMessage, fmtDate, quantumLabel } from '../lib/labels'
import { downloadFile, stamp, toCsv } from '../lib/download'
import { recordsToCbom } from '../shared/cbom.js'
import { Button, Card, EmptyState, ErrorBox, Input, PageHeader, Pagination, QuantumBadge, RiskScore, Select, Spinner, Table, Td, Th, Tag } from '../components/ui'
import { CryptoAssetForm } from '../components/CryptoAssetForm'

const PAGE = 50
const SELECT = '*, assets(id,name,environment,kind)'

export function detailOf(ca: CryptoAsset): string {
  switch (ca.asset_type) {
    case 'certificate': {
      const d = daysUntil(ca.not_after)
      return `${ca.algorithm ?? ''}${ca.key_size ? '-' + ca.key_size : ''} · ${d === null ? '' : d < 0 ? `abgelaufen seit ${-d} T.` : `läuft ab in ${d} T.`}`
    }
    case 'protocol': return `${ca.protocol_version ?? ''} · ${ca.cipher_suites.length} Suites`
    case 'library': return `${ca.library_name ?? ''} ${ca.library_version ?? ''}`
    default: return [ca.algorithm, ca.key_size ? `${ca.key_size} Bit` : null, ca.curve, ca.mode, ca.parameter_set && !ca.key_size ? ca.parameter_set : null].filter(Boolean).join(' · ')
  }
}

export function InventoryPage() {
  const { org, canWrite } = useOrg()
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const [page, setPage] = useState(0)
  const [showForm, setShowForm] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [exportError, setExportError] = useState<string | null>(null)

  const filters = useMemo(() => ({
    q: params.get('q') ?? '', type: params.get('type') ?? '', quantum: params.get('quantum') ?? '',
    algorithm: params.get('algorithm') ?? '', asset: params.get('asset') ?? '', risk: params.get('risk') ?? '',
  }), [params])
  const setFilter = (k: string, v: string) => { const p = new URLSearchParams(params); if (v) p.set(k, v); else p.delete(k); setParams(p, { replace: true }); setPage(0) }

  const { data: assets } = useAsync(async () => unwrap(await supabase.from('assets').select('id,name').eq('org_id', org!.id).order('name')) as { id: string; name: string }[], [org?.id])

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const applyFilters = (q: any) => {
    q = q.eq('org_id', org!.id)
    if (filters.type) q = q.eq('asset_type', filters.type)
    if (filters.quantum) q = q.eq('quantum_status', filters.quantum)
    if (filters.algorithm) q = q.eq('algorithm', filters.algorithm)
    if (filters.asset) q = filters.asset === 'none' ? q.is('asset_id', null) : q.eq('asset_id', filters.asset)
    if (filters.risk) q = q.gte('risk_score', Number(filters.risk))
    if (filters.q) {
      const s = filters.q.replace(/[%,()]/g, ' ')
      q = q.or(`name.ilike.%${s}%,algorithm.ilike.%${s}%,location.ilike.%${s}%,cert_subject.ilike.%${s}%,library_name.ilike.%${s}%`)
    }
    return q
  }

  const { data, error, loading } = useAsync(async () => {
    const res = await applyFilters(supabase.from('crypto_assets').select(SELECT, { count: 'exact' }))
      .order('risk_score', { ascending: false }).order('name').range(page * PAGE, page * PAGE + PAGE - 1)
    if (res.error) throw res.error
    return { rows: res.data as CryptoAsset[], count: res.count ?? 0 }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [org?.id, filters, page])

  async function exportAll(kind: 'cbom' | 'csv') {
    setExporting(true); setExportError(null)
    try {
      const rows: CryptoAsset[] = []
      for (let from = 0; ; from += 1000) {
        const res = await applyFilters(supabase.from('crypto_assets').select(SELECT)).order('name').range(from, from + 999)
        if (res.error) throw res.error
        rows.push(...(res.data as CryptoAsset[]))
        if (res.data.length < 1000) break
      }
      const withAsset = rows.map((r) => ({ ...r, asset_name: r.assets?.name ?? null }))
      if (kind === 'cbom') {
        downloadFile(`cbom-${stamp()}.json`, JSON.stringify(recordsToCbom(withAsset, { name: org!.name }), null, 2))
      } else {
        downloadFile(`krypto-inventar-${stamp()}.csv`, toCsv(withAsset, ['asset_type', 'name', 'asset_name', 'algorithm', 'primitive', 'key_size', 'curve', 'mode', 'protocol_version', 'cipher_suites', 'library_name', 'library_version', 'cert_subject', 'cert_issuer', 'not_after', 'quantum_status', 'risk_score', 'location', 'source', 'last_seen']), 'text/csv')
      }
    } catch (e) { setExportError(errorMessage(e)) } finally { setExporting(false) }
  }

  return (
    <>
      <PageHeader title="Krypto-Inventar" subtitle="Alle erkannten kryptografischen Assets (CBOM): Algorithmen, Zertifikate, Schlüssel, Protokolle, Bibliotheken."
        actions={<>
          <Button onClick={() => exportAll('csv')} loading={exporting}><Download className="size-4" />CSV</Button>
          <Button onClick={() => exportAll('cbom')} loading={exporting}><FileJson className="size-4" />CBOM exportieren</Button>
          {canWrite && <Button variant="primary" onClick={() => setShowForm(true)}><Plus className="size-4" />Erfassen</Button>}
        </>} />
      <ErrorBox error={error ?? exportError} />

      <Card pad={false}>
        <div className="grid grid-cols-1 gap-3 border-b border-line p-3 md:grid-cols-3 xl:grid-cols-6">
          <div className="relative md:col-span-3 xl:col-span-2">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-ink-300" />
            <Input className="pl-8" placeholder="Suche: Name, Algorithmus, Fundstelle, Subject …" defaultValue={filters.q}
              onKeyDown={(e) => e.key === 'Enter' && setFilter('q', (e.target as HTMLInputElement).value)} onBlur={(e) => setFilter('q', e.target.value)} />
          </div>
          <Select value={filters.type} onChange={(e) => setFilter('type', e.target.value)} options={[{ value: '', label: 'Alle Typen' }, ...Object.entries(assetTypeLabel).map(([value, label]) => ({ value, label }))]} />
          <Select value={filters.quantum} onChange={(e) => setFilter('quantum', e.target.value)} options={[{ value: '', label: 'Jeder Quantenstatus' }, ...Object.entries(quantumLabel).map(([value, label]) => ({ value, label }))]} />
          <Select value={filters.asset} onChange={(e) => setFilter('asset', e.target.value)} options={[{ value: '', label: 'Alle IT-Assets' }, { value: 'none', label: '– ohne Zuordnung –' }, ...(assets ?? []).map((a) => ({ value: a.id, label: a.name }))]} />
          <Select value={filters.risk} onChange={(e) => setFilter('risk', e.target.value)} options={[{ value: '', label: 'Jedes Risiko' }, { value: '85', label: 'Risiko ≥ 85 (kritisch)' }, { value: '65', label: 'Risiko ≥ 65 (hoch)' }, { value: '40', label: 'Risiko ≥ 40' }, { value: '1', label: 'Risiko > 0' }]} />
        </div>
        {filters.algorithm && <div className="border-b border-line px-3 py-2 text-xs">Algorithmus: <Tag>{filters.algorithm}</Tag> <button className="ml-2 text-brand-600 hover:underline" onClick={() => setFilter('algorithm', '')}>Filter entfernen</button></div>}

        {loading && !data ? <Spinner /> : data && data.rows.length === 0 ? (
          <EmptyState icon={<KeyRound className="size-10" />} title="Keine Krypto-Assets gefunden">
            Passe die Filter an oder <Link to="/discovery" className="text-brand-600 hover:underline">importiere Daten</Link>.
          </EmptyState>
        ) : data && (
          <>
            <Table>
              <thead><tr><Th>Name</Th><Th>Typ</Th><Th>Details</Th><Th>IT-Asset</Th><Th>Fundstelle</Th><Th>Quantenstatus</Th><Th>Risiko</Th><Th>Zuletzt gesehen</Th></tr></thead>
              <tbody>
                {data.rows.map((ca) => (
                  <tr key={ca.id} className="cursor-pointer hover:bg-surface-1" onClick={() => navigate(`/inventory/${ca.id}`)}>
                    <Td className="max-w-64"><Link to={`/inventory/${ca.id}`} className="block truncate font-medium hover:underline" onClick={(e) => e.stopPropagation()}>{ca.name}</Link></Td>
                    <Td className="whitespace-nowrap text-ink-700">{assetTypeLabel[ca.asset_type]}</Td>
                    <Td className="max-w-56 truncate text-xs text-ink-700">{detailOf(ca)}</Td>
                    <Td className="max-w-44 truncate text-ink-700">{ca.assets?.name ?? <span className="text-ink-300">–</span>}</Td>
                    <Td className="max-w-56 truncate font-mono text-xs text-ink-500" >{ca.location ?? '–'}</Td>
                    <Td><QuantumBadge status={ca.quantum_status} /></Td>
                    <Td><RiskScore score={ca.risk_score} /></Td>
                    <Td className="whitespace-nowrap text-xs text-ink-500">{fmtDate(ca.last_seen)}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <Pagination page={page} pageSize={PAGE} total={data.count} onPage={setPage} />
          </>
        )}
      </Card>

      {showForm && <CryptoAssetForm orgId={org!.id} open onClose={() => setShowForm(false)} onSaved={(id) => navigate(`/inventory/${id}`)} />}
    </>
  )
}
