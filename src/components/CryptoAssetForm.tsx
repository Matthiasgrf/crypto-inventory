import { useState, type FormEvent } from 'react'
import { supabase } from '../lib/supabase'
import { useAsync, unwrap } from '../lib/useAsync'
import type { CryptoAsset, CryptoAssetType } from '../lib/types'
import { assetTypeLabel, errorMessage, primitiveLabel } from '../lib/labels'
import { parseAlgorithmName } from '../shared/algorithms.js'
import { Button, ErrorBox, Field, Input, Modal, Select, Textarea } from './ui'

type FormState = Record<string, string>

const toLocalDate = (iso: string | null) => (iso ? iso.slice(0, 10) : '')

export function CryptoAssetForm({ orgId, initial, open, onClose, onSaved }: {
  orgId: string; initial?: CryptoAsset | null; open: boolean; onClose: () => void; onSaved: (id: string) => void
}) {
  const [f, setF] = useState<FormState>(() => ({
    asset_type: initial?.asset_type ?? 'algorithm',
    name: initial?.name ?? '',
    asset_id: initial?.asset_id ?? '',
    algorithm: initial?.algorithm ?? '',
    primitive: initial?.primitive ?? '',
    key_size: initial?.key_size?.toString() ?? '',
    mode: initial?.mode ?? '',
    padding: initial?.padding ?? '',
    curve: initial?.curve ?? '',
    parameter_set: initial?.parameter_set ?? '',
    protocol_version: initial?.protocol_version ?? '',
    cipher_suites: initial?.cipher_suites?.join('\n') ?? '',
    library_name: initial?.library_name ?? '',
    library_version: initial?.library_version ?? '',
    cert_subject: initial?.cert_subject ?? '',
    cert_issuer: initial?.cert_issuer ?? '',
    signature_algorithm: initial?.signature_algorithm ?? '',
    not_before: toLocalDate(initial?.not_before ?? null),
    not_after: toLocalDate(initial?.not_after ?? null),
    key_state: initial?.key_state ?? '',
    location: initial?.location ?? '',
    self_signed: String(initial?.properties?.self_signed ?? 'false'),
    hardcoded: String(initial?.properties?.hardcoded ?? 'false'),
  }))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const { data: assets } = useAsync(async () => unwrap(await supabase.from('assets').select('id,name').eq('org_id', orgId).order('name')) as { id: string; name: string }[], [orgId])

  const set = (k: string) => (e: { target: { value: string } }) => setF((s) => ({ ...s, [k]: e.target.value }))
  const t = f.asset_type as CryptoAssetType

  function autofill() {
    const p = parseAlgorithmName(f.name || f.algorithm)
    setF((s) => ({
      ...s,
      algorithm: s.algorithm || p.algorithm || '', primitive: s.primitive || p.primitive || '',
      key_size: s.key_size || (p.key_size?.toString() ?? ''), mode: s.mode || p.mode || '',
      padding: s.padding || p.padding || '', curve: s.curve || p.curve || '', parameter_set: s.parameter_set || p.parameter_set || '',
    }))
  }

  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError(null)
    const n = (v: string) => (v.trim() === '' ? null : v.trim())
    const props = { ...(initial?.properties ?? {}) } as Record<string, unknown>
    if (t === 'certificate') props.self_signed = f.self_signed === 'true'
    if (t === 'key' || t === 'secret') props.hardcoded = f.hardcoded === 'true'
    const row = {
      org_id: orgId, asset_type: t, name: f.name.trim(), asset_id: n(f.asset_id),
      algorithm: n(f.algorithm), primitive: n(f.primitive), key_size: f.key_size ? Number(f.key_size) : null,
      mode: n(f.mode), padding: n(f.padding), curve: n(f.curve), parameter_set: n(f.parameter_set),
      protocol_version: n(f.protocol_version), cipher_suites: f.cipher_suites.split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
      library_name: n(f.library_name), library_version: n(f.library_version),
      cert_subject: n(f.cert_subject), cert_issuer: n(f.cert_issuer), signature_algorithm: n(f.signature_algorithm),
      not_before: f.not_before ? new Date(f.not_before).toISOString() : null, not_after: f.not_after ? new Date(f.not_after).toISOString() : null,
      key_state: n(f.key_state), location: n(f.location), properties: props,
      ...(initial ? {} : { source: 'manual' }),
    }
    const res = initial
      ? await supabase.from('crypto_assets').update(row).eq('id', initial.id).select('id').single()
      : await supabase.from('crypto_assets').insert(row).select('id').single()
    setBusy(false)
    if (res.error) setError(res.error.code === '23505' ? 'Ein identischer Eintrag (Typ, Name, Fundstelle, IT-Asset) existiert bereits.' : errorMessage(res.error))
    else onSaved(res.data.id)
  }

  const primitiveOptions = [{ value: '', label: '–' }, ...Object.entries(primitiveLabel).map(([value, label]) => ({ value, label }))]

  return (
    <Modal open={open} onClose={onClose} title={initial ? 'Krypto-Asset bearbeiten' : 'Krypto-Asset erfassen'} wide
      footer={<><Button variant="ghost" onClick={onClose}>Abbrechen</Button><Button variant="primary" type="submit" form="ca-form" loading={busy}>Speichern</Button></>}>
      <form id="ca-form" onSubmit={submit} className="space-y-4">
        <ErrorBox error={error} />
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field label="Typ"><Select value={f.asset_type} onChange={set('asset_type')} disabled={!!initial} options={Object.entries(assetTypeLabel).map(([value, label]) => ({ value, label }))} /></Field>
          <Field label="IT-Asset"><Select value={f.asset_id} onChange={set('asset_id')} options={[{ value: '', label: '– keinem zugeordnet –' }, ...(assets ?? []).map((a) => ({ value: a.id, label: a.name }))]} /></Field>
          <Field label="Name" hint={t === 'algorithm' ? 'z. B. AES-256-GCM, RSA-2048, SHA256withRSA – Felder lassen sich daraus ableiten.' : undefined}>
            <div className="flex gap-2"><Input required value={f.name} onChange={set('name')} />{t === 'algorithm' && <Button type="button" onClick={autofill}>Ableiten</Button>}</div>
          </Field>
          <Field label="Fundstelle" hint="Host:Port, Dateipfad:Zeile, HSM-Slot, ARN …"><Input value={f.location} onChange={set('location')} /></Field>
        </div>

        {t !== 'protocol' && t !== 'library' && (
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            <Field label="Algorithmus"><Input value={f.algorithm} onChange={set('algorithm')} placeholder="RSA, AES, ML-KEM …" /></Field>
            <Field label="Primitiv"><Select value={f.primitive} onChange={set('primitive')} options={primitiveOptions} /></Field>
            <Field label="Schlüssellänge (Bit)"><Input type="number" min={1} value={f.key_size} onChange={set('key_size')} /></Field>
            <Field label="Kurve"><Input value={f.curve} onChange={set('curve')} placeholder="P-256, Ed25519" /></Field>
            {t === 'algorithm' && <>
              <Field label="Modus"><Input value={f.mode} onChange={set('mode')} placeholder="GCM, CBC, ECB" /></Field>
              <Field label="Padding"><Input value={f.padding} onChange={set('padding')} placeholder="OAEP, PKCS1v15" /></Field>
              <Field label="Parameter-Set"><Input value={f.parameter_set} onChange={set('parameter_set')} placeholder="768, 65" /></Field>
            </>}
          </div>
        )}

        {t === 'certificate' && (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label="Subject"><Input value={f.cert_subject} onChange={set('cert_subject')} /></Field>
            <Field label="Issuer"><Input value={f.cert_issuer} onChange={set('cert_issuer')} /></Field>
            <Field label="Signaturalgorithmus"><Input value={f.signature_algorithm} onChange={set('signature_algorithm')} placeholder="sha256WithRSAEncryption" /></Field>
            <Field label="Selbstsigniert"><Select value={f.self_signed} onChange={set('self_signed')} options={[{ value: 'false', label: 'Nein' }, { value: 'true', label: 'Ja' }]} /></Field>
            <Field label="Gültig ab"><Input type="date" value={f.not_before} onChange={set('not_before')} /></Field>
            <Field label="Gültig bis"><Input type="date" value={f.not_after} onChange={set('not_after')} /></Field>
          </div>
        )}

        {(t === 'key' || t === 'secret') && (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <Field label="Status"><Select value={f.key_state} onChange={set('key_state')} options={[{ value: '', label: '–' }, ...['pre-activation', 'active', 'suspended', 'deactivated', 'compromised', 'destroyed'].map((v) => ({ value: v, label: v }))]} /></Field>
            <Field label="Aktiv seit"><Input type="date" value={f.not_before} onChange={set('not_before')} /></Field>
            <Field label="Läuft ab"><Input type="date" value={f.not_after} onChange={set('not_after')} /></Field>
            <Field label="Im Code/Dateisystem hartcodiert"><Select value={f.hardcoded} onChange={set('hardcoded')} options={[{ value: 'false', label: 'Nein' }, { value: 'true', label: 'Ja' }]} /></Field>
          </div>
        )}

        {t === 'protocol' && (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label="Protokoll & Version"><Input value={f.protocol_version} onChange={set('protocol_version')} placeholder="TLS 1.2, SSH 2.0, IKEv2" /></Field>
            <Field label="Cipher-Suites / Algorithmen" hint="Eine pro Zeile"><Textarea rows={4} value={f.cipher_suites} onChange={set('cipher_suites')} className="font-mono text-xs" /></Field>
          </div>
        )}

        {t === 'library' && (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label="Bibliothek"><Input value={f.library_name} onChange={set('library_name')} placeholder="openssl" /></Field>
            <Field label="Version"><Input value={f.library_version} onChange={set('library_version')} placeholder="3.0.13" /></Field>
          </div>
        )}
        <p className="text-xs text-ink-500">Quantenstatus, Findings und Risiko-Score werden nach dem Speichern automatisch von der Policy-Engine berechnet.</p>
      </form>
    </Modal>
  )
}
