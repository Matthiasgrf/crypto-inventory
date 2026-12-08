import { useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Download, ShieldCheck } from 'lucide-react'
import { supabase } from '../lib/supabase'
import { useOrg } from '../lib/org'
import { useAsync } from '../lib/useAsync'
import type { Finding } from '../lib/types'
import { categoryLabel, errorMessage, findingStatusLabel, fmtDate, severityLabel, severityOrder } from '../lib/labels'
import { downloadFile, stamp, toCsv } from '../lib/download'
import { Button, Card, EmptyState, ErrorBox, PageHeader, Pagination, Select, SeverityBadge, Spinner, Table, Tag, Td, Th } from '../components/ui'
import { FindingEditor, useMembers } from '../components/FindingEditor'

const PAGE = 50
const SELECT = '*, crypto_assets!inner(id,name,asset_type,algorithm,location,quantum_status, assets(id,name,environment)), policy_rules!inner(code,category,reference,description)'

export function FindingsPage() {
  const { org } = useOrg()
  const [params, setParams] = useSearchParams()
  const [page, setPage] = useState(0)
  const [editing, setEditing] = useState<Finding | null>(null)
  const [exportError, setExportError] = useState<string | null>(null)
  const { data: members } = useMembers()
  const memberName = useMemo(() => new Map((members ?? []).map((m) => [m.user_id, m.full_name || m.email || ''])), [members])

  const filters = { severity: params.get('severity') ?? '', status: params.get('status') ?? 'active', category: params.get('category') ?? '', assignee: params.get('assignee') ?? '' }
  const setFilter = (k: string, v: string) => { const p = new URLSearchParams(params); if (v) p.set(k, v); else p.delete(k); setParams(p, { replace: true }); setPage(0) }

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const apply = (q: any) => {
    q = q.eq('org_id', org!.id)
    if (filters.severity) q = q.eq('severity', filters.severity)
    if (filters.status === 'active') q = q.in('status', ['open', 'in_progress'])
    else if (filters.status && filters.status !== 'all') q = q.eq('status', filters.status)
    if (filters.category) q = q.eq('policy_rules.category', filters.category)
    if (params.get('rule')) q = q.eq('rule_id', params.get('rule'))
    if (filters.assignee === 'none') q = q.is('assignee', null)
    else if (filters.assignee) q = q.eq('assignee', filters.assignee)
    return q
  }

  const { data, error, loading, reload } = useAsync(async () => {
    const res = await apply(supabase.from('findings').select(SELECT, { count: 'exact' }))
      .order('severity', { ascending: false }).order('first_detected', { ascending: false }).range(page * PAGE, page * PAGE + PAGE - 1)
    if (res.error) throw res.error
    return { rows: res.data as Finding[], count: res.count ?? 0 }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [org?.id, params.toString(), page])

  async function exportCsv() {
    setExportError(null)
    const res = await apply(supabase.from('findings').select(SELECT)).order('severity', { ascending: false }).limit(10000)
    if (res.error) { setExportError(errorMessage(res.error)); return }
    const rows = (res.data as Finding[]).map((f) => ({
      severity: severityLabel[f.severity], status: findingStatusLabel[f.status], title: f.title, rule: f.policy_rules?.code,
      category: categoryLabel[f.policy_rules?.category ?? ''] ?? '', crypto_asset: f.crypto_assets?.name, it_asset: f.crypto_assets?.assets?.name,
      location: f.crypto_assets?.location, remediation: f.remediation, assignee: f.assignee ? memberName.get(f.assignee) : '',
      due_date: f.due_date, first_detected: f.first_detected, notes: f.notes,
    }))
    downloadFile(`findings-${stamp()}.csv`, toCsv(rows, Object.keys(rows[0] ?? { severity: '' })), 'text/csv')
  }

  return (
    <>
      <PageHeader title="Findings" subtitle="Richtlinienverstöße aus der automatischen Bewertung – mit Remediation-Workflow."
        actions={<Button onClick={exportCsv}><Download className="size-4" />CSV</Button>} />
      <ErrorBox error={error ?? exportError} />
      <Card pad={false}>
        <div className="grid grid-cols-2 gap-3 border-b border-line p-3 lg:grid-cols-4">
          <Select value={filters.status} onChange={(e) => setFilter('status', e.target.value)} options={[{ value: 'active', label: 'Offen + in Bearbeitung' }, { value: 'all', label: 'Alle Status' }, ...Object.entries(findingStatusLabel).map(([value, label]) => ({ value, label }))]} />
          <Select value={filters.severity} onChange={(e) => setFilter('severity', e.target.value)} options={[{ value: '', label: 'Alle Schweregrade' }, ...severityOrder.map((s) => ({ value: s, label: severityLabel[s] }))]} />
          <Select value={filters.category} onChange={(e) => setFilter('category', e.target.value)} options={[{ value: '', label: 'Alle Kategorien' }, ...Object.entries(categoryLabel).map(([value, label]) => ({ value, label }))]} />
          <Select value={filters.assignee} onChange={(e) => setFilter('assignee', e.target.value)} options={[{ value: '', label: 'Alle Verantwortlichen' }, { value: 'none', label: '– nicht zugewiesen –' }, ...(members ?? []).map((m) => ({ value: m.user_id, label: m.full_name || m.email || '' }))]} />
        </div>
        {loading && !data ? <Spinner /> : data && data.rows.length === 0 ? (
          <EmptyState icon={<ShieldCheck className="size-10 text-good" />} title="Keine Findings für diese Filter" />
        ) : data && (
          <>
            <Table>
              <thead><tr><Th>Schwere</Th><Th>Finding</Th><Th>Krypto-Asset</Th><Th>IT-Asset</Th><Th>Kategorie</Th><Th>Status</Th><Th>Verantwortlich</Th><Th>Fällig</Th></tr></thead>
              <tbody>
                {data.rows.map((f) => (
                  <tr key={f.id} className="cursor-pointer hover:bg-surface-1" onClick={() => setEditing(f)}>
                    <Td><SeverityBadge severity={f.severity} /></Td>
                    <Td className="max-w-80"><div className="font-medium">{f.title}</div><Tag>{f.policy_rules?.code}</Tag></Td>
                    <Td className="max-w-56"><Link to={`/inventory/${f.crypto_asset_id}`} onClick={(e) => e.stopPropagation()} className="block truncate hover:underline">{f.crypto_assets?.name}</Link>
                      <div className="truncate font-mono text-[11px] text-ink-500">{f.crypto_assets?.location}</div></Td>
                    <Td className="max-w-44 truncate text-ink-700">{f.crypto_assets?.assets?.name ?? '–'}</Td>
                    <Td className="whitespace-nowrap text-ink-700">{categoryLabel[f.policy_rules?.category ?? ''] ?? '–'}</Td>
                    <Td className="whitespace-nowrap">{findingStatusLabel[f.status]}</Td>
                    <Td className="max-w-36 truncate text-ink-700">{f.assignee ? memberName.get(f.assignee) ?? '…' : '–'}</Td>
                    <Td className="whitespace-nowrap text-xs text-ink-500">{f.due_date ? fmtDate(f.due_date) : '–'}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <Pagination page={page} pageSize={PAGE} total={data.count} onPage={setPage} />
          </>
        )}
      </Card>
      {editing && <FindingEditor finding={editing} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); reload() }} />}
    </>
  )
}
