import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { ArrowLeft, Lightbulb, Pencil, Trash2 } from 'lucide-react'
import { supabase } from '../lib/supabase'
import { useOrg } from '../lib/org'
import { unwrap, useAsync } from '../lib/useAsync'
import type { AuditEntry, CryptoAsset, Finding } from '../lib/types'
import { assetTypeLabel, daysUntil, environmentLabel, errorMessage, findingStatusLabel, fmtDate, primitiveLabel, relTime } from '../lib/labels'
import { migrationRecommendation } from '../shared/algorithms.js'
import { Button, Card, DefinitionList, EmptyState, ErrorBox, PageHeader, QuantumBadge, RiskScore, SeverityBadge, Spinner, Table, Tag, Td, Th } from '../components/ui'
import { CryptoAssetForm } from '../components/CryptoAssetForm'
import { FindingEditor } from '../components/FindingEditor'
import { MpqAssessment, type MpqData } from '../components/MpqAssessment'

export function CryptoAssetDetailPage() {
  const { id } = useParams()
  const { org, canWrite, canAdmin } = useOrg()
  const navigate = useNavigate()
  const [editing, setEditing] = useState(false)
  const [finding, setFinding] = useState<Finding | null>(null)
  const [error, setError] = useState<string | null>(null)

  const { data, loading, error: loadError, reload } = useAsync(async () => {
    const [ca, findings, audit] = await Promise.all([
      supabase.from('crypto_assets').select('*, assets(id,name,environment,kind)').eq('id', id!).single(),
      supabase.from('findings').select('*, policy_rules(code,category,reference,description)').eq('crypto_asset_id', id!).order('status').order('severity', { ascending: false }),
      supabase.from('audit_log').select('*').eq('entity', 'crypto_assets').eq('entity_id', id!).order('created_at', { ascending: false }).limit(20),
    ])
    return { ca: unwrap(ca) as CryptoAsset, findings: unwrap(findings) as Finding[], audit: unwrap(audit) as AuditEntry[] }
  }, [id])

  async function remove() {
    if (!confirm('Dieses Krypto-Asset inkl. Findings endgültig löschen?')) return
    const { error } = await supabase.from('crypto_assets').delete().eq('id', id!)
    if (error) setError(errorMessage(error)); else navigate('/inventory')
  }

  if (loading && !data) return <Spinner />
  if (!data) return <ErrorBox error={loadError ?? 'Nicht gefunden'} />
  const { ca, findings, audit } = data
  const mpq = ca.properties?.mpq && typeof ca.properties.mpq === 'object' ? (ca.properties.mpq as MpqData) : null
  const rec = mpq?.migration ? null : migrationRecommendation(ca)
  const d = daysUntil(ca.not_after)
  const open = findings.filter((f) => f.status === 'open' || f.status === 'in_progress')

  const props = Object.entries(ca.properties ?? {}).filter(([k, v]) => k !== 'mpq' && v !== null && v !== undefined && v !== '')

  return (
    <>
      <Link to="/inventory" className="mb-3 inline-flex items-center gap-1 text-sm text-ink-500 hover:text-ink-900"><ArrowLeft className="size-4" />Krypto-Inventar</Link>
      <PageHeader title={ca.name}
        subtitle={<span className="flex flex-wrap items-center gap-2">{assetTypeLabel[ca.asset_type]} <QuantumBadge status={ca.quantum_status} /> <RiskScore score={ca.risk_score} /></span>}
        actions={<>
          {canWrite && <Button onClick={() => setEditing(true)}><Pencil className="size-4" />Bearbeiten</Button>}
          {canAdmin && <Button variant="danger" onClick={remove}><Trash2 className="size-4" />Löschen</Button>}
        </>} />
      <ErrorBox error={error} />

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="space-y-6 xl:col-span-2">
          <Card title="Eigenschaften">
            <DefinitionList items={[
              ['IT-Asset', ca.assets ? <Link className="text-brand-600 hover:underline" to={`/assets/${ca.assets.id}`}>{ca.assets.name}</Link> : '–'],
              ['Umgebung', ca.assets ? environmentLabel[ca.assets.environment] : null],
              ['Algorithmus', ca.algorithm],
              ['Primitiv', ca.primitive ? primitiveLabel[ca.primitive] ?? ca.primitive : null],
              ['Schlüssellänge', ca.key_size ? `${ca.key_size} Bit` : null],
              ['Kurve', ca.curve], ['Modus', ca.mode], ['Padding', ca.padding], ['Parameter-Set', ca.parameter_set], ['OID', ca.oid],
              ['Krypto-Funktionen', ca.crypto_functions.length ? ca.crypto_functions.join(', ') : null],
              ['NIST-Quanten-Sicherheitsstufe', ca.nist_quantum_level ?? null],
              ['Protokoll', ca.protocol_version],
              ['Bibliothek', ca.library_name ? `${ca.library_name} ${ca.library_version ?? ''}` : null],
              ['Subject', ca.cert_subject], ['Issuer', ca.cert_issuer], ['Seriennummer', ca.cert_serial ? <Tag>{ca.cert_serial}</Tag> : null],
              ['Signaturalgorithmus', ca.signature_algorithm],
              ['SHA-256-Fingerprint', ca.fingerprint_sha256 ? <span className="font-mono text-xs">{ca.fingerprint_sha256}</span> : null],
              [ca.asset_type === 'certificate' ? 'Gültig ab' : 'Aktiv seit', ca.not_before ? fmtDate(ca.not_before) : null],
              [ca.asset_type === 'certificate' ? 'Gültig bis' : 'Ablauf', ca.not_after ? <>{fmtDate(ca.not_after)} <span className={d !== null && d < 30 ? 'text-critical' : 'text-ink-500'}>({d !== null && d < 0 ? `seit ${-d} Tagen abgelaufen` : `in ${d} Tagen`})</span></> : null],
              ['Schlüsselstatus', ca.key_state],
              ['Fundstelle', ca.location ? <span className="font-mono text-xs">{ca.location}</span> : null],
              ['Quelle', ca.source],
              ['Erstmals gesehen', fmtDate(ca.first_seen, true)], ['Zuletzt gesehen', fmtDate(ca.last_seen, true)],
            ]} />
            {ca.cipher_suites.length > 0 && (
              <div className="mt-4">
                <div className="mb-1 text-xs text-ink-500">Cipher-Suites / Algorithmen</div>
                <div className="flex flex-wrap gap-1">{ca.cipher_suites.map((s) => <Tag key={s}>{s}</Tag>)}</div>
              </div>
            )}
            {props.length > 0 && (
              <div className="mt-4">
                <div className="mb-1 text-xs text-ink-500">Weitere Attribute</div>
                <div className="flex flex-wrap gap-1">{props.map(([k, v]) => <Tag key={k}>{k}: {typeof v === 'object' ? JSON.stringify(v) : String(v)}</Tag>)}</div>
              </div>
            )}
          </Card>

          {mpq && <MpqAssessment data={mpq} />}

          <Card title={`Findings (${open.length} offen)`} pad={false}>
            {findings.length === 0 ? <EmptyState title="Keine Findings – dieses Asset verletzt keine aktive Richtlinie." /> : (
              <Table>
                <thead><tr><Th>Schwere</Th><Th>Finding</Th><Th>Regel</Th><Th>Status</Th><Th>Erkannt</Th></tr></thead>
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.id} className="cursor-pointer hover:bg-surface-1" onClick={() => setFinding({ ...f, crypto_assets: { ...ca, assets: ca.assets ?? null } })}>
                      <Td><SeverityBadge severity={f.severity} /></Td>
                      <Td><div className="font-medium">{f.title}</div>{f.remediation && <div className="text-xs text-ink-500">{f.remediation}</div>}</Td>
                      <Td><Tag>{f.policy_rules?.code}</Tag></Td>
                      <Td className="whitespace-nowrap">{findingStatusLabel[f.status]}</Td>
                      <Td className="whitespace-nowrap text-xs text-ink-500">{fmtDate(f.first_detected)}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </Card>
        </div>

        <div className="space-y-6">
          {rec && (
            <Card title={<span className="flex items-center gap-1.5"><Lightbulb className="size-4 text-warning" />Migrationsempfehlung</span>}>
              <div className="text-sm font-semibold text-ink-900">{rec.target}</div>
              <p className="mt-1 text-sm text-ink-700">{rec.note}</p>
            </Card>
          )}
          <Card title="Änderungsverlauf">
            {audit.length === 0 ? <p className="text-sm text-ink-500">Keine Einträge.</p> : (
              <ol className="space-y-3 text-sm">
                {audit.map((a) => (
                  <li key={a.id}>
                    <div className="text-xs text-ink-500">{relTime(a.created_at)} · {a.action === 'insert' ? 'angelegt' : a.action === 'update' ? 'geändert' : 'gelöscht'}</div>
                    {a.changes && <div className="mt-0.5 text-xs text-ink-700">{Object.keys(a.changes).join(', ')}</div>}
                  </li>
                ))}
              </ol>
            )}
          </Card>
        </div>
      </div>

      {editing && <CryptoAssetForm orgId={org!.id} initial={ca} open onClose={() => setEditing(false)} onSaved={() => { setEditing(false); reload() }} />}
      {finding && <FindingEditor finding={finding} onClose={() => setFinding(null)} onSaved={() => { setFinding(null); reload() }} />}
    </>
  )
}
