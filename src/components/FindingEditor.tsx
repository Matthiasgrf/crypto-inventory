import { useState, type FormEvent } from 'react'
import { supabase } from '../lib/supabase'
import { useOrg } from '../lib/org'
import { unwrap, useAsync } from '../lib/useAsync'
import type { Finding, FindingStatus, Member } from '../lib/types'
import { errorMessage, findingStatusLabel } from '../lib/labels'
import { Button, ErrorBox, Field, Input, Modal, Select, SeverityBadge, Textarea } from './ui'

export function useMembers() {
  const { org } = useOrg()
  return useAsync(async () => unwrap(await supabase.rpc('list_org_members', { p_org: org!.id })) as Member[], [org?.id])
}

export function FindingEditor({ finding, onClose, onSaved }: { finding: Finding; onClose: () => void; onSaved: () => void }) {
  const { canWrite } = useOrg()
  const { data: members } = useMembers()
  const [status, setStatus] = useState<FindingStatus>(finding.status)
  const [assignee, setAssignee] = useState(finding.assignee ?? '')
  const [due, setDue] = useState(finding.due_date ?? '')
  const [notes, setNotes] = useState(finding.notes ?? '')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError(null)
    if ((status === 'accepted_risk' || status === 'false_positive') && !notes.trim()) {
      setError('Bitte eine Begründung in den Notizen hinterlegen.'); setBusy(false); return
    }
    const { error } = await supabase.from('findings').update({
      status, assignee: assignee || null, due_date: due || null, notes: notes || null,
      resolved_at: status === 'resolved' ? new Date().toISOString() : null,
    }).eq('id', finding.id)
    setBusy(false)
    if (error) setError(errorMessage(error)); else onSaved()
  }

  return (
    <Modal open onClose={onClose} title="Finding bearbeiten"
      footer={canWrite ? <><Button variant="ghost" onClick={onClose}>Abbrechen</Button><Button variant="primary" type="submit" form="finding-form" loading={busy}>Speichern</Button></> : <Button onClick={onClose}>Schließen</Button>}>
      <form id="finding-form" onSubmit={submit} className="space-y-4">
        <div className="flex items-start gap-3">
          <SeverityBadge severity={finding.severity} />
          <div>
            <div className="font-medium">{finding.title}</div>
            {finding.crypto_assets && <div className="text-sm text-ink-500">{finding.crypto_assets.name}{finding.crypto_assets.assets ? ` · ${finding.crypto_assets.assets.name}` : ''}</div>}
          </div>
        </div>
        {finding.remediation && <div className="rounded-md bg-surface-1 p-3 text-sm"><span className="font-medium">Empfehlung: </span>{finding.remediation}</div>}
        <ErrorBox error={error} />
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field label="Status"><Select disabled={!canWrite} value={status} onChange={(e) => setStatus(e.target.value as FindingStatus)} options={Object.entries(findingStatusLabel).map(([value, label]) => ({ value, label }))} /></Field>
          <Field label="Verantwortlich"><Select disabled={!canWrite} value={assignee} onChange={(e) => setAssignee(e.target.value)} options={[{ value: '', label: '– niemand –' }, ...(members ?? []).map((m) => ({ value: m.user_id, label: m.full_name || m.email || m.user_id }))]} /></Field>
          <Field label="Fällig am"><Input disabled={!canWrite} type="date" value={due} onChange={(e) => setDue(e.target.value)} /></Field>
        </div>
        <Field label="Notizen / Begründung" hint="Pflicht bei „Risiko akzeptiert“ und „False Positive“."><Textarea disabled={!canWrite} rows={4} value={notes} onChange={(e) => setNotes(e.target.value)} /></Field>
        <p className="text-xs text-ink-500">Hinweis: Trifft die Regel bei der nächsten Bewertung nicht mehr zu, wird das Finding automatisch geschlossen; ein als „behoben“ markiertes Finding wird wieder geöffnet, falls das Problem weiterhin besteht.</p>
      </form>
    </Modal>
  )
}
