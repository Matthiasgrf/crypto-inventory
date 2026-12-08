import { useMemo, useState } from 'react'
import { supabase } from '../lib/supabase'
import { useOrg } from '../lib/org'
import { useAsync } from '../lib/useAsync'
import type { AuditEntry } from '../lib/types'
import { fmtDate } from '../lib/labels'
import { Card, EmptyState, ErrorBox, PageHeader, Pagination, Select, Spinner, Table, Td, Th, Tag } from '../components/ui'
import { useMembers } from '../components/FindingEditor'

const PAGE = 50
const entityLabel: Record<string, string> = {
  crypto_assets: 'Krypto-Asset', assets: 'IT-Asset', findings: 'Finding', policy_rules: 'Richtlinie', org_members: 'Mitglied', scans: 'Scan/Import',
}
const actionLabel: Record<string, string> = { insert: 'angelegt', update: 'geändert', delete: 'gelöscht' }

function short(v: unknown) {
  if (v === null || v === undefined) return '∅'
  const s = typeof v === 'object' ? JSON.stringify(v) : String(v)
  return s.length > 40 ? s.slice(0, 40) + '…' : s
}

export function AuditPage() {
  const { org } = useOrg()
  const [entity, setEntity] = useState('')
  const [page, setPage] = useState(0)
  const { data: members } = useMembers()
  const names = useMemo(() => new Map((members ?? []).map((m) => [m.user_id, m.full_name || m.email || ''])), [members])

  const { data, error, loading } = useAsync(async () => {
    let q = supabase.from('audit_log').select('*', { count: 'exact' }).eq('org_id', org!.id)
    if (entity) q = q.eq('entity', entity)
    const res = await q.order('created_at', { ascending: false }).range(page * PAGE, page * PAGE + PAGE - 1)
    if (res.error) throw res.error
    return { rows: res.data as AuditEntry[], count: res.count ?? 0 }
  }, [org?.id, entity, page])

  return (
    <>
      <PageHeader title="Audit-Log" subtitle="Revisionssichere Protokollierung aller Änderungen an Inventar, Findings, Richtlinien und Berechtigungen." />
      <ErrorBox error={error} />
      <Card pad={false}>
        <div className="border-b border-line p-3">
          <Select className="max-w-xs" value={entity} onChange={(e) => { setEntity(e.target.value); setPage(0) }} options={[{ value: '', label: 'Alle Objekte' }, ...Object.entries(entityLabel).map(([value, label]) => ({ value, label }))]} />
        </div>
        {loading && !data ? <Spinner /> : !data?.rows.length ? <EmptyState title="Keine Einträge" /> : (
          <>
            <Table>
              <thead><tr><Th>Zeitpunkt</Th><Th>Benutzer</Th><Th>Objekt</Th><Th>Aktion</Th><Th>Bezeichnung</Th><Th>Änderungen</Th></tr></thead>
              <tbody>
                {data.rows.map((a) => (
                  <tr key={a.id}>
                    <Td className="whitespace-nowrap text-xs text-ink-500">{fmtDate(a.created_at, true)}</Td>
                    <Td className="max-w-40 truncate text-ink-700">{a.actor ? names.get(a.actor) ?? a.actor.slice(0, 8) : 'System'}</Td>
                    <Td className="whitespace-nowrap">{entityLabel[a.entity] ?? a.entity}</Td>
                    <Td className="whitespace-nowrap">{actionLabel[a.action] ?? a.action}</Td>
                    <Td className="max-w-64 truncate">{a.summary ?? '–'}</Td>
                    <Td className="max-w-md">
                      <div className="flex flex-wrap gap-1">
                        {a.changes && Object.entries(a.changes).slice(0, 6).map(([k, v]) => <Tag key={k}>{k}: {short(v.from)} → {short(v.to)}</Tag>)}
                      </div>
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <Pagination page={page} pageSize={PAGE} total={data.count} onPage={setPage} />
          </>
        )}
      </Card>
    </>
  )
}
