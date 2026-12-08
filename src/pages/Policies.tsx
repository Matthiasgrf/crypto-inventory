import { useMemo, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { Plus, Pencil, Trash2, X } from 'lucide-react'
import { supabase } from '../lib/supabase'
import { useOrg } from '../lib/org'
import { unwrap, useAsync } from '../lib/useAsync'
import type { PolicyCondition, PolicyRule, Severity } from '../lib/types'
import { categoryLabel, errorMessage, severityLabel, severityOrder } from '../lib/labels'
import { Button, Card, ErrorBox, Field, Input, Modal, Notice, PageHeader, Select, SeverityBadge, Spinner, Tag, Textarea, cx } from '../components/ui'

const FIELDS: { value: string; label: string }[] = [
  { value: 'asset_type', label: 'Typ (algorithm, certificate, key, secret, protocol, library)' },
  { value: 'algorithm', label: 'Algorithmus' }, { value: 'primitive', label: 'Primitiv' }, { value: 'key_size', label: 'Schlüssellänge (Bit)' },
  { value: 'mode', label: 'Modus' }, { value: 'padding', label: 'Padding' }, { value: 'curve', label: 'Kurve' }, { value: 'parameter_set', label: 'Parameter-Set' },
  { value: 'protocol_version', label: 'Protokollversion' }, { value: 'cipher_suites', label: 'Cipher-Suites (Liste)' },
  { value: 'library_name', label: 'Bibliothek' }, { value: 'library_version', label: 'Bibliotheksversion' },
  { value: 'signature_algorithm', label: 'Signaturalgorithmus (Zertifikat)' }, { value: 'cert_issuer', label: 'Zertifikats-Issuer' },
  { value: 'key_state', label: 'Schlüsselstatus' }, { value: 'quantum_status', label: 'Quantenstatus' },
  { value: 'source', label: 'Quelle' }, { value: 'location', label: 'Fundstelle' },
  { value: 'days_to_expiry', label: 'Tage bis Ablauf (virtuell)' }, { value: 'validity_days', label: 'Laufzeit in Tagen (virtuell)' },
  { value: 'key_age_days', label: 'Schlüsselalter in Tagen (virtuell)' }, { value: 'days_since_seen', label: 'Tage seit letzter Sichtung (virtuell)' },
  { value: 'asset_environment', label: 'IT-Asset: Umgebung' }, { value: 'asset_kind', label: 'IT-Asset: Art' },
  { value: 'data_classification', label: 'IT-Asset: Datenklassifizierung' }, { value: 'asset_criticality', label: 'IT-Asset: Kritikalität' },
  { value: 'properties.self_signed', label: 'Attribut: selbstsigniert' }, { value: 'properties.hardcoded', label: 'Attribut: hartcodiert' },
  { value: 'properties.is_ca', label: 'Attribut: CA-Zertifikat' },
]
const OPS = [
  { value: 'eq', label: '= gleich' }, { value: 'neq', label: '≠ ungleich' }, { value: 'in', label: 'ist eines von' }, { value: 'not_in', label: 'ist keines von' },
  { value: 'lt', label: '<' }, { value: 'lte', label: '≤' }, { value: 'gt', label: '>' }, { value: 'gte', label: '≥' },
  { value: 'matches', label: 'passt auf Regex' }, { value: 'not_matches', label: 'passt nicht auf Regex' },
  { value: 'exists', label: 'ist gesetzt' }, { value: 'not_exists', label: 'ist leer' },
]
const opLabel = Object.fromEntries(OPS.map((o) => [o.value, o.label]))

function fmtValue(c: PolicyCondition) {
  if (c.op === 'exists' || c.op === 'not_exists') return ''
  return Array.isArray(c.value) ? c.value.join(', ') : String(c.value ?? '')
}

export function PoliciesPage() {
  const { org, canAdmin } = useOrg()
  const [editing, setEditing] = useState<PolicyRule | 'new' | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busyId, setBusyId] = useState<string | null>(null)

  const { data, loading, reload } = useAsync(async () => {
    const [rules, counts] = await Promise.all([
      supabase.from('policy_rules').select('*').eq('org_id', org!.id).order('category').order('severity', { ascending: false }),
      supabase.from('findings').select('rule_id').eq('org_id', org!.id).in('status', ['open', 'in_progress']).limit(20000),
    ])
    const c = new Map<string, number>()
    for (const f of unwrap(counts) as { rule_id: string }[]) c.set(f.rule_id, (c.get(f.rule_id) ?? 0) + 1)
    return { rules: unwrap(rules) as PolicyRule[], counts: c }
  }, [org?.id])

  const grouped = useMemo(() => {
    const g = new Map<string, PolicyRule[]>()
    for (const r of data?.rules ?? []) g.set(r.category, [...(g.get(r.category) ?? []), r])
    return [...g.entries()]
  }, [data])

  async function toggle(r: PolicyRule) {
    setBusyId(r.id); setError(null)
    const { error } = await supabase.from('policy_rules').update({ enabled: !r.enabled }).eq('id', r.id)
    if (error) setError(errorMessage(error))
    await reload(); setBusyId(null)
  }

  async function remove(r: PolicyRule) {
    if (!confirm(`Regel „${r.name}“ und ihre Findings löschen?`)) return
    const { error } = await supabase.from('policy_rules').delete().eq('id', r.id)
    if (error) setError(errorMessage(error)); else reload()
  }

  return (
    <>
      <PageHeader title="Richtlinien" subtitle="Regeln der Policy-Engine. Jede Änderung bewertet das gesamte Inventar sofort neu."
        actions={canAdmin && <Button variant="primary" onClick={() => setEditing('new')}><Plus className="size-4" />Eigene Regel</Button>} />
      {!canAdmin && <Notice>Nur Administratoren können Richtlinien ändern.</Notice>}
      <ErrorBox error={error} />
      {loading && !data ? <Spinner /> : (
        <div className="space-y-6">
          {grouped.map(([cat, rules]) => (
            <Card key={cat} title={categoryLabel[cat] ?? cat} pad={false}>
              <ul className="divide-y divide-line">
                {rules.map((r) => (
                  <li key={r.id} className={cx('flex flex-wrap items-start gap-4 px-4 py-3', !r.enabled && 'opacity-60')}>
                    <div className="w-24 pt-0.5"><SeverityBadge severity={r.severity} /></div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2"><span className="font-medium">{r.name}</span><Tag>{r.code}</Tag>{!r.is_builtin && <span className="text-xs text-brand-600">eigene Regel</span>}</div>
                      {r.description && <p className="mt-0.5 text-sm text-ink-500">{r.description}</p>}
                      <div className="mt-1.5 flex flex-wrap gap-1">
                        {r.conditions.map((c, i) => <Tag key={i}>{c.field} {opLabel[c.op] ?? c.op} {fmtValue(c)}</Tag>)}
                      </div>
                      {r.reference && <p className="mt-1 text-xs text-ink-500">Referenz: {r.reference}</p>}
                    </div>
                    <div className="flex items-center gap-3">
                      <Link to={`/findings?rule=${r.id}`} className="text-xs tabular-nums text-ink-700 hover:underline">{data?.counts.get(r.id) ?? 0} offen</Link>
                      <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs">
                        <input type="checkbox" checked={r.enabled} disabled={!canAdmin || busyId === r.id} onChange={() => toggle(r)} />aktiv
                      </label>
                      {canAdmin && <button aria-label="Bearbeiten" title="Bearbeiten" className="rounded p-1 text-ink-500 hover:bg-surface-2" onClick={() => setEditing(r)}><Pencil className="size-4" /></button>}
                      {canAdmin && !r.is_builtin && <button aria-label="Löschen" title="Löschen" className="rounded p-1 text-ink-500 hover:bg-red-50 hover:text-critical" onClick={() => remove(r)}><Trash2 className="size-4" /></button>}
                    </div>
                  </li>
                ))}
              </ul>
            </Card>
          ))}
        </div>
      )}
      {editing && <RuleEditor orgId={org!.id} rule={editing === 'new' ? null : editing} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); reload() }} />}
    </>
  )
}

function RuleEditor({ orgId, rule, onClose, onSaved }: { orgId: string; rule: PolicyRule | null; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(rule?.name ?? '')
  const [code, setCode] = useState(rule?.code ?? 'CUSTOM-')
  const [description, setDescription] = useState(rule?.description ?? '')
  const [category, setCategory] = useState<string>(rule?.category ?? 'compliance')
  const [severity, setSeverity] = useState<Severity>(rule?.severity ?? 'medium')
  const [remediation, setRemediation] = useState(rule?.remediation ?? '')
  const [reference, setReference] = useState(rule?.reference ?? '')
  const [conds, setConds] = useState<{ field: string; op: string; value: string }[]>(
    rule?.conditions.map((c) => ({ field: c.field, op: c.op, value: fmtValue(c) })) ?? [{ field: 'algorithm', op: 'eq', value: '' }])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const update = (i: number, k: 'field' | 'op' | 'value', v: string) => setConds((cs) => cs.map((c, j) => (j === i ? { ...c, [k]: v } : c)))

  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError(null)
    try {
      const conditions = conds.filter((c) => c.field).map((c) => {
        if (c.op === 'exists' || c.op === 'not_exists') return { field: c.field, op: c.op }
        if (c.op === 'in' || c.op === 'not_in') return { field: c.field, op: c.op, value: c.value.split(',').map((s) => s.trim()).filter(Boolean) }
        if (['lt', 'lte', 'gt', 'gte'].includes(c.op)) {
          if (isNaN(Number(c.value))) throw new Error(`„${c.value}“ ist keine Zahl.`)
          return { field: c.field, op: c.op, value: Number(c.value) }
        }
        if (c.op === 'matches' || c.op === 'not_matches') { new RegExp(c.value) }
        return { field: c.field, op: c.op, value: c.value }
      })
      if (!conditions.length) throw new Error('Mindestens eine Bedingung angeben.')
      const row = { org_id: orgId, name, code: code.trim().toUpperCase(), description: description || null, category, severity, remediation: remediation || null, reference: reference || null, conditions }
      const res = rule ? await supabase.from('policy_rules').update(row).eq('id', rule.id) : await supabase.from('policy_rules').insert(row)
      if (res.error) throw res.error.code === '23505' ? new Error('Dieser Regel-Code ist bereits vergeben.') : res.error
      onSaved()
    } catch (err) { setError(errorMessage(err)) } finally { setBusy(false) }
  }

  return (
    <Modal open onClose={onClose} title={rule ? 'Regel bearbeiten' : 'Eigene Regel anlegen'} wide
      footer={<><Button variant="ghost" onClick={onClose}>Abbrechen</Button><Button variant="primary" type="submit" form="rule-form" loading={busy}>Speichern & neu bewerten</Button></>}>
      <form id="rule-form" onSubmit={submit} className="space-y-4">
        <ErrorBox error={error} />
        {rule?.is_builtin && <Notice>Mitgelieferte Regel: Änderungen gelten nur für diese Organisation.</Notice>}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field label="Name"><Input required value={name} onChange={(e) => setName(e.target.value)} /></Field>
          <Field label="Code"><Input required value={code} disabled={rule?.is_builtin} onChange={(e) => setCode(e.target.value)} className="font-mono" /></Field>
          <Field label="Kategorie"><Select value={category} onChange={(e) => setCategory(e.target.value)} options={Object.entries(categoryLabel).map(([value, label]) => ({ value, label }))} /></Field>
          <Field label="Schweregrad"><Select value={severity} onChange={(e) => setSeverity(e.target.value as Severity)} options={severityOrder.map((s) => ({ value: s, label: severityLabel[s] }))} /></Field>
        </div>
        <Field label="Beschreibung"><Textarea rows={2} value={description} onChange={(e) => setDescription(e.target.value)} /></Field>
        <div>
          <div className="mb-1 text-xs font-medium text-ink-700">Bedingungen (alle müssen zutreffen)</div>
          <div className="space-y-2">
            {conds.map((c, i) => (
              <div key={i} className="flex flex-wrap items-center gap-2">
                <Select className="w-64" value={FIELDS.some((f) => f.value === c.field) ? c.field : '__custom'} onChange={(e) => update(i, 'field', e.target.value === '__custom' ? 'properties.' : e.target.value)}
                  options={[...FIELDS, { value: '__custom', label: 'Eigenes Feld / properties.…' }]} />
                {!FIELDS.some((f) => f.value === c.field) && <Input className="w-44 font-mono text-xs" value={c.field} onChange={(e) => update(i, 'field', e.target.value)} />}
                <Select className="w-44" value={c.op} onChange={(e) => update(i, 'op', e.target.value)} options={OPS} />
                {c.op !== 'exists' && c.op !== 'not_exists' && <Input className="min-w-40 flex-1" value={c.value} onChange={(e) => update(i, 'value', e.target.value)} placeholder={c.op.includes('in') ? 'Wert1, Wert2' : 'Wert'} />}
                <button type="button" aria-label="Bedingung entfernen" className="rounded p-1 text-ink-500 hover:bg-surface-2" onClick={() => setConds((cs) => cs.filter((_, j) => j !== i))}><X className="size-4" /></button>
              </div>
            ))}
          </div>
          <Button type="button" size="sm" variant="ghost" className="mt-2" onClick={() => setConds((cs) => [...cs, { field: 'asset_type', op: 'eq', value: '' }])}><Plus className="size-3.5" />Bedingung</Button>
          <p className="mt-1 text-xs text-ink-500">Vergleiche sind unabhängig von Groß-/Kleinschreibung. Regex nach PostgreSQL-Syntax (case-insensitive). Bei Listenfeldern genügt ein passendes Element.</p>
        </div>
        <Field label="Empfohlene Maßnahme"><Textarea rows={2} value={remediation} onChange={(e) => setRemediation(e.target.value)} /></Field>
        <Field label="Referenz (Standard/Norm)"><Input value={reference} onChange={(e) => setReference(e.target.value)} placeholder="z. B. BSI TR-02102-1, Kap. 3" /></Field>
      </form>
    </Modal>
  )
}
