import { useState, type FormEvent } from 'react'
import { supabase } from '../lib/supabase'
import type { Asset } from '../lib/types'
import { assetKindLabel, classificationLabel, environmentLabel, errorMessage, severityLabel, severityOrder } from '../lib/labels'
import { Button, ErrorBox, Field, Input, Modal, Select, Textarea } from './ui'

export function AssetForm({ orgId, initial, onClose, onSaved }: { orgId: string; initial?: Asset | null; onClose: () => void; onSaved: (id: string) => void }) {
  const [f, setF] = useState({
    name: initial?.name ?? '', kind: initial?.kind ?? 'application', environment: initial?.environment ?? 'production',
    owner: initial?.owner ?? '', business_unit: initial?.business_unit ?? '', criticality: initial?.criticality ?? 'medium',
    data_classification: initial?.data_classification ?? 'internal', hostname: initial?.hostname ?? '',
    description: initial?.description ?? '', tags: initial?.tags?.join(', ') ?? '',
  })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF((s) => ({ ...s, [k]: e.target.value }))

  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError(null)
    const row = {
      ...f, org_id: orgId, owner: f.owner || null, business_unit: f.business_unit || null, hostname: f.hostname || null,
      description: f.description || null, tags: f.tags.split(',').map((t) => t.trim()).filter(Boolean),
    }
    const res = initial
      ? await supabase.from('assets').update(row).eq('id', initial.id).select('id').single()
      : await supabase.from('assets').insert(row).select('id').single()
    setBusy(false)
    if (res.error) setError(res.error.code === '23505' ? 'Ein IT-Asset mit diesem Namen existiert bereits.' : errorMessage(res.error))
    else onSaved(res.data.id)
  }

  const opts = (o: Record<string, string>) => Object.entries(o).map(([value, label]) => ({ value, label }))
  return (
    <Modal open onClose={onClose} title={initial ? 'IT-Asset bearbeiten' : 'IT-Asset anlegen'} wide
      footer={<><Button variant="ghost" onClick={onClose}>Abbrechen</Button><Button variant="primary" type="submit" form="asset-form" loading={busy}>Speichern</Button></>}>
      <form id="asset-form" onSubmit={submit} className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div className="sm:col-span-2"><ErrorBox error={error} /></div>
        <Field label="Name"><Input required value={f.name} onChange={set('name')} /></Field>
        <Field label="Art"><Select value={f.kind} onChange={set('kind')} options={opts(assetKindLabel)} /></Field>
        <Field label="Umgebung"><Select value={f.environment} onChange={set('environment')} options={opts(environmentLabel)} /></Field>
        <Field label="Datenklassifizierung" hint="Beeinflusst die Bewertung des Harvest-now-decrypt-later-Risikos."><Select value={f.data_classification} onChange={set('data_classification')} options={opts(classificationLabel)} /></Field>
        <Field label="Geschäftskritikalität"><Select value={f.criticality} onChange={set('criticality')} options={severityOrder.map((s) => ({ value: s, label: severityLabel[s] }))} /></Field>
        <Field label="Hostname / Endpunkt"><Input value={f.hostname} onChange={set('hostname')} /></Field>
        <Field label="Verantwortlich (Owner)"><Input value={f.owner} onChange={set('owner')} /></Field>
        <Field label="Geschäftsbereich"><Input value={f.business_unit} onChange={set('business_unit')} /></Field>
        <div className="sm:col-span-2"><Field label="Tags" hint="Kommagetrennt"><Input value={f.tags} onChange={set('tags')} /></Field></div>
        <div className="sm:col-span-2"><Field label="Beschreibung"><Textarea rows={3} value={f.description} onChange={set('description')} /></Field></div>
      </form>
    </Modal>
  )
}
