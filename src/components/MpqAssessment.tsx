import { ShieldCheck } from 'lucide-react'
import { MPQ_APPROACH_LABEL } from '../shared/mpq.js'
import { Card, DefinitionList, SeverityBadge, Tag } from './ui'
import type { Severity } from '../lib/types'

/** Bewertung eines Befunds aus migrate-post-quantum (properties.mpq). */
export interface MpqData {
  fingerprint: string
  verdict: 'confirmed' | 'needs_validation'
  title: string
  description?: string | null
  scope?: { kind: string; name: string; unit?: string | null }
  algorithm?: string | null
  family?: string | null
  function?: string | null
  quantum_status?: string | null
  severity?: Severity | null
  severity_rationale?: string | null
  raised_by_blast_radius?: boolean
  confidence?: string | null
  evidence_level?: string | null
  on_by_default?: boolean
  control?: string | null
  evidence?: { kind: string | null; ref: string | null; repository?: string | null; line?: number; description: string | null; live?: boolean }[]
  blast_radius?: { reach: string | null; what_falls_next: string[]; stays_isolated: string[]; rationale: string | null }
  exposure?: { harvest_now_decrypt_later: string | null; data_lifetime: string | null; key_lifetime: string | null; reachability: string | null; rationale: string | null }
  migration?: { target: string[]; approach: string | null; steps: string[]; blockers: string[]; effort: string | null; references: string[]; stopgap?: { change: string; reason: string | null } }
  blockers?: string[]
  remediation_status?: string | null
  remediation_evidence?: string | null
}

const L: Record<string, string> = {
  confirmed: 'bestätigt', needs_validation: 'ungeprüft',
  yes: 'ja', no: 'nein', unknown: 'unbekannt', not_applicable: 'nicht relevant',
  ephemeral: 'flüchtig', short: 'kurz', medium: 'mittel', long: 'lang', small: 'klein', large: 'groß',
  public: 'öffentlich', partner: 'Partner', internal: 'intern', local: 'lokal',
  single_system: 'ein System', multiple_systems: 'mehrere Systeme', organization_wide: 'organisationsweit',
  high: 'hoch', low: 'niedrig',
  first_party: 'eigener Code', configuration: 'Konfiguration', dependency: 'Abhängigkeit', vendor: 'Hersteller',
  live: 'live beobachtet', code: 'im Code', stated: 'dokumentiert',
  open: 'offen', planned: 'geplant', approved: 'freigegeben', in_progress: 'in Arbeit', remediated: 'behoben',
  accepted_risk: 'Risiko akzeptiert', blocked: 'blockiert',
  vulnerable: 'quantenanfällig', hybrid: 'hybrid', post_quantum: 'post-quanten', symmetric_review: 'symmetrisch prüfen', not_affected: 'nicht betroffen',
  source: 'Quellcode', config: 'Konfiguration', observation: 'Beobachtung', document: 'Dokument', internal_document: 'internes Dokument', attestation: 'Bestätigung',
}
const l = (v: string | null | undefined) => (v ? L[v] ?? v : null)

function List({ items }: { items: string[] }) {
  return <ul className="list-inside list-disc space-y-0.5">{items.map((s) => <li key={s}>{s}</li>)}</ul>
}

export function MpqAssessment({ data: m }: { data: MpqData }) {
  const mig = m.migration
  const evidence = m.evidence ?? []
  return (
    <Card title={<span className="flex items-center gap-1.5"><ShieldCheck className="size-4 text-brand-600" />Bewertung aus migrate-post-quantum</span>}>
      <div className="space-y-5 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          {m.severity && <SeverityBadge severity={m.severity} />}
          <Tag>{l(m.verdict)}</Tag>
          {m.remediation_status && <Tag>Status: {l(m.remediation_status)}</Tag>}
          {m.confidence && <Tag>Konfidenz: {l(m.confidence)}</Tag>}
          {m.evidence_level && <Tag>Nachweis: {l(m.evidence_level)}</Tag>}
        </div>
        {m.description && <p className="text-ink-700">{m.description}</p>}
        {m.severity_rationale && (
          <div>
            <div className="mb-1 text-xs text-ink-500">Begründung der Schwere{m.raised_by_blast_radius ? ' (wegen Blast Radius angehoben)' : ''}</div>
            <p className="text-ink-700">{m.severity_rationale}</p>
          </div>
        )}

        <DefinitionList items={[
          ['Scope', m.scope ? `${m.scope.name} (${m.scope.kind})` : null],
          ['Algorithmus laut Befund', m.algorithm ?? null],
          ['Einstufung laut Befund', l(m.quantum_status)],
          ['Zuständigkeit', l(m.control)],
          ['Standardmäßig aktiv', m.on_by_default === undefined ? null : m.on_by_default ? 'ja' : 'nein'],
          ['Harvest now, decrypt later', l(m.exposure?.harvest_now_decrypt_later)],
          ['Lebensdauer Daten / Schlüssel', m.exposure ? `${l(m.exposure.data_lifetime) ?? '–'} / ${l(m.exposure.key_lifetime) ?? '–'}` : null],
          ['Erreichbarkeit', l(m.exposure?.reachability)],
          ['Blast Radius', l(m.blast_radius?.reach)],
          ['Fingerprint', <span className="font-mono text-xs">{m.fingerprint}</span>],
        ]} />
        {m.exposure?.rationale && <p className="text-xs text-ink-500">Exposition: {m.exposure.rationale}</p>}

        {m.blast_radius && (m.blast_radius.what_falls_next.length > 0 || m.blast_radius.stays_isolated.length > 0) && (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            {m.blast_radius.what_falls_next.length > 0 && <div><div className="mb-1 text-xs text-ink-500">Fällt mit</div><List items={m.blast_radius.what_falls_next} /></div>}
            {m.blast_radius.stays_isolated.length > 0 && <div><div className="mb-1 text-xs text-ink-500">Bleibt unberührt</div><List items={m.blast_radius.stays_isolated} /></div>}
          </div>
        )}

        {mig && (
          <div className="space-y-3 rounded-md bg-surface-1 p-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-ink-900">Ziel: {mig.target.join(', ')}</span>
              {mig.approach && <Tag>{MPQ_APPROACH_LABEL[mig.approach] ?? mig.approach}</Tag>}
              {mig.effort && <Tag>Aufwand: {l(mig.effort)}</Tag>}
            </div>
            {mig.steps.length > 0 && <ol className="list-inside list-decimal space-y-0.5 text-ink-700">{mig.steps.map((s) => <li key={s}>{s}</li>)}</ol>}
            {mig.blockers.length > 0 && <div><div className="mb-1 text-xs text-ink-500">Blocker</div><List items={mig.blockers} /></div>}
            {mig.stopgap && <p className="text-ink-700"><span className="font-medium">Übergangslösung:</span> {mig.stopgap.change}{mig.stopgap.reason ? ` – ${mig.stopgap.reason}` : ''}</p>}
            {mig.references.length > 0 && <div className="text-xs text-ink-500">Referenzen: {mig.references.join(' · ')}</div>}
          </div>
        )}
        {!mig && (m.blockers?.length ?? 0) > 0 && <div><div className="mb-1 text-xs text-ink-500">Blocker</div><List items={m.blockers!} /></div>}
        {m.remediation_evidence && <p className="text-ink-700"><span className="font-medium">Nachweis der Behebung:</span> {m.remediation_evidence}</p>}

        {evidence.length > 0 && (
          <div>
            <div className="mb-1 text-xs text-ink-500">Nachweise ({evidence.length})</div>
            <ul className="space-y-2">
              {evidence.map((e, i) => (
                <li key={i} className="rounded-md border border-line p-2">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <Tag>{l(e.kind)}</Tag>
                    <span className="font-mono">{e.repository ? `${e.repository}:` : ''}{e.ref}{e.line ? `:${e.line}` : ''}</span>
                    {e.live && <span className="text-good">live</span>}
                  </div>
                  {e.description && <div className="mt-1 text-ink-700">{e.description}</div>}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </Card>
  )
}
