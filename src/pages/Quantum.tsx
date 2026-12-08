import { useMemo } from 'react'
import { Link } from 'react-router-dom'
import { Atom, CalendarClock, ShieldAlert, ShieldCheck, Waves } from 'lucide-react'
import { supabase } from '../lib/supabase'
import { useOrg } from '../lib/org'
import { useAsync } from '../lib/useAsync'
import type { CryptoAsset, DataClassification, Environment } from '../lib/types'
import { assetTypeLabel, classificationLabel, environmentLabel, primitiveLabel } from '../lib/labels'
import { migrationRecommendation } from '../shared/algorithms.js'
import { Card, EmptyState, ErrorBox, PageHeader, Spinner, StatTile, Table, Tag, Td, Th, cx } from '../components/ui'

type Row = Pick<CryptoAsset, 'id' | 'name' | 'asset_type' | 'algorithm' | 'primitive' | 'key_size' | 'curve' | 'protocol_version' | 'library_name' | 'quantum_status' | 'asset_id' | 'not_after'>
  & { assets: { id: string; name: string; data_classification: DataClassification; environment: Environment } | null }

/** Priorität der Migration: 1 = sofort (HNDL), 2 = hoch, 3 = planen */
function priority(r: Row): 1 | 2 | 3 {
  const confidential = r.assets && ['confidential', 'strictly_confidential'].includes(r.assets.data_classification)
  const keyEstablishment = r.asset_type === 'protocol' || ['kem', 'key-agree', 'pke'].includes(r.primitive ?? '') || (r.algorithm === 'RSA' && r.primitive !== 'signature' && r.asset_type !== 'certificate')
  if (keyEstablishment && confidential) return 1
  if (keyEstablishment || (r.asset_type === 'certificate' && r.not_after && new Date(r.not_after).getFullYear() >= 2030)) return 2
  return 3
}

const prioLabel = { 1: 'P1 – sofort (Harvest-now-decrypt-later)', 2: 'P2 – hoch', 3: 'P3 – planen' } as const
const prioCls = { 1: 'bg-red-50 text-red-800 ring-red-200', 2: 'bg-orange-50 text-orange-900 ring-orange-200', 3: 'bg-surface-2 text-ink-700 ring-line' } as const

export function QuantumPage() {
  const { org } = useOrg()
  const { data, error, loading } = useAsync(async () => {
    const rows: Row[] = []
    for (let from = 0; ; from += 1000) {
      const res = await supabase.from('crypto_assets')
        .select('id,name,asset_type,algorithm,primitive,key_size,curve,protocol_version,library_name,quantum_status,asset_id,not_after, assets(id,name,data_classification,environment)')
        .eq('org_id', org!.id).range(from, from + 999)
      if (res.error) throw res.error
      rows.push(...(res.data as unknown as Row[]))
      if (res.data.length < 1000) break
    }
    return rows
  }, [org?.id])

  const view = useMemo(() => {
    const rows = data ?? []
    const relevant = rows.filter((r) => ['quantum_vulnerable', 'hybrid', 'quantum_safe'].includes(r.quantum_status))
    const vulnerable = rows.filter((r) => r.quantum_status === 'quantum_vulnerable')
    const safe = relevant.filter((r) => r.quantum_status !== 'quantum_vulnerable').length

    // Migrations-Backlog nach (Typ, Algorithmus)
    const groups = new Map<string, { key: string; type: Row['asset_type']; algorithm: string; primitive: string | null; count: number; assets: Set<string>; prio: 1 | 2 | 3; sample: Row }>()
    for (const r of vulnerable) {
      const alg = r.asset_type === 'protocol' ? (r.protocol_version ?? 'Protokoll') : (r.algorithm ?? r.name)
      const key = `${r.asset_type}|${alg}|${r.asset_type === 'certificate' ? '' : r.primitive ?? ''}`
      const g = groups.get(key) ?? { key, type: r.asset_type, algorithm: alg, primitive: r.primitive, count: 0, assets: new Set<string>(), prio: 3 as 1 | 2 | 3, sample: r }
      g.count++
      if (r.assets) g.assets.add(r.assets.name)
      g.prio = Math.min(g.prio, priority(r)) as 1 | 2 | 3
      groups.set(key, g)
    }
    const backlog = [...groups.values()].sort((a, b) => a.prio - b.prio || b.count - a.count)

    // Readiness je IT-Asset
    const perAsset = new Map<string, { id: string; name: string; cls: DataClassification; env: Environment; vuln: number; ok: number; p1: number }>()
    for (const r of relevant) {
      if (!r.assets) continue
      const a = perAsset.get(r.assets.id) ?? { id: r.assets.id, name: r.assets.name, cls: r.assets.data_classification, env: r.assets.environment, vuln: 0, ok: 0, p1: 0 }
      if (r.quantum_status === 'quantum_vulnerable') { a.vuln++; if (priority(r) === 1) a.p1++ } else a.ok++
      perAsset.set(r.assets.id, a)
    }
    const assets = [...perAsset.values()].sort((a, b) => b.p1 - a.p1 || b.vuln - a.vuln)
    return { relevant: relevant.length, vulnerable: vulnerable.length, safe, readiness: relevant.length ? Math.round((safe / relevant.length) * 100) : 0, p1: vulnerable.filter((r) => priority(r) === 1).length, backlog, assets }
  }, [data])

  if (loading && !data) return <Spinner />

  return (
    <>
      <PageHeader title="PQC-Readiness" subtitle="Bestandsaufnahme quantenanfälliger Kryptografie und priorisierter Migrationsplan auf ML-KEM (FIPS 203), ML-DSA (FIPS 204) und SLH-DSA (FIPS 205)." />
      <ErrorBox error={error} />
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatTile label="PQC-Readiness" value={`${view.readiness} %`} icon={<Atom className="size-4" />} tone={view.readiness >= 50 ? 'good' : 'warning'} hint={`${view.safe} von ${view.relevant} relevanten Verfahren quantensicher oder hybrid`} />
        <StatTile label="Quantenanfällig" value={view.vulnerable} icon={<ShieldAlert className="size-4" />} tone={view.vulnerable ? 'critical' : 'good'} hint="RSA, ECC, DH, DSA …" />
        <StatTile label="Priorität 1 (HNDL)" value={view.p1} icon={<Waves className="size-4" />} tone={view.p1 ? 'critical' : 'good'} hint="Schlüsseltausch für vertrauliche Daten" />
        <StatTile label="Quantensicher / hybrid" value={view.safe} icon={<ShieldCheck className="size-4" />} tone="good" hint="ML-KEM, ML-DSA, AES-256, SHA-384 …" />
      </div>

      <div className="mt-6 grid grid-cols-1 gap-6 xl:grid-cols-3">
        <Card title="Migrations-Backlog" className="xl:col-span-2" pad={false}>
          {view.backlog.length === 0 ? <EmptyState icon={<ShieldCheck className="size-10 text-good" />} title="Keine quantenanfälligen Verfahren im Inventar" /> : (
            <Table>
              <thead><tr><Th>Priorität</Th><Th>Verfahren</Th><Th>Anzahl</Th><Th>Betroffene IT-Assets</Th><Th>Zielverfahren</Th></tr></thead>
              <tbody>
                {view.backlog.map((g) => {
                  const rec = migrationRecommendation({ ...g.sample, algorithm: g.sample.algorithm })
                  return (
                    <tr key={g.key}>
                      <Td><span className={cx('whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset', prioCls[g.prio])}>{prioLabel[g.prio].split(' – ')[0]}</span></Td>
                      <Td><div className="font-medium">{g.algorithm}</div><div className="text-xs text-ink-500">{assetTypeLabel[g.type]}{g.primitive ? ` · ${primitiveLabel[g.primitive] ?? g.primitive}` : ''}</div></Td>
                      <Td className="tabular-nums"><Link className="hover:underline" to={`/inventory?quantum=quantum_vulnerable&type=${g.type}${g.type !== 'protocol' ? `&algorithm=${encodeURIComponent(g.algorithm)}` : ''}`}>{g.count}</Link></Td>
                      <Td className="max-w-64 text-xs text-ink-700">{[...g.assets].slice(0, 4).join(', ')}{g.assets.size > 4 ? ` +${g.assets.size - 4}` : ''}</Td>
                      <Td className="max-w-72">{rec ? <><div className="text-sm font-medium">{rec.target}</div><div className="text-xs text-ink-500">{rec.note}</div></> : '–'}</Td>
                    </tr>
                  )
                })}
              </tbody>
            </Table>
          )}
        </Card>

        <Card title={<span className="flex items-center gap-1.5"><CalendarClock className="size-4" />Regulatorische Fristen</span>}>
          <ol className="relative space-y-4 border-l border-line pl-4 text-sm">
            <li><div className="font-medium">bis Ende 2026</div><div className="text-ink-700">EU-Roadmap: Krypto-Inventar erstellen, PQC-Migration beginnen.</div></li>
            <li><div className="font-medium">2027</div><div className="text-ink-700">CNSA 2.0: neue NSS-Systeme müssen quantensicher sein.</div></li>
            <li><div className="font-medium">bis 2030</div><div className="text-ink-700">EU-Roadmap: Hochrisiko-Anwendungen migriert. NIST IR 8547: 112-Bit-Verfahren (RSA-2048, P-224 …) deprecated.</div></li>
            <li><div className="font-medium">2035</div><div className="text-ink-700">NIST IR 8547: RSA/ECC vollständig untersagt; EU: Migration so weit wie möglich abgeschlossen.</div></li>
          </ol>
          <p className="mt-4 text-xs text-ink-500">Quellen: NIST IR 8547 (Entwurf), EU Coordinated Implementation Roadmap for PQC (2025), NSA CNSA 2.0, BSI TR-02102.</p>
        </Card>
      </div>

      <div className="mt-6">
        <Card title="Readiness je IT-Asset" pad={false}>
          {view.assets.length === 0 ? <EmptyState title="Keine IT-Assets mit asymmetrischer Kryptografie" /> : (
            <Table>
              <thead><tr><Th>IT-Asset</Th><Th>Umgebung</Th><Th>Klassifizierung</Th><Th>Quantenanfällig</Th><Th>davon P1</Th><Th>Sicher/Hybrid</Th><Th>Readiness</Th></tr></thead>
              <tbody>
                {view.assets.map((a) => {
                  const pct = Math.round((a.ok / (a.ok + a.vuln)) * 100)
                  return (
                    <tr key={a.id}>
                      <Td><Link to={`/assets/${a.id}`} className="font-medium hover:underline">{a.name}</Link></Td>
                      <Td className="text-ink-700">{environmentLabel[a.env]}</Td>
                      <Td className="text-ink-700">{classificationLabel[a.cls]}</Td>
                      <Td className="tabular-nums">{a.vuln}</Td>
                      <Td className="tabular-nums">{a.p1 ? <Tag>{a.p1}</Tag> : 0}</Td>
                      <Td className="tabular-nums">{a.ok}</Td>
                      <Td>
                        <span className="inline-flex items-center gap-2">
                          <span className="relative h-1.5 w-24 overflow-hidden rounded-full bg-surface-3"><span className="absolute inset-y-0 left-0 rounded-full bg-good" style={{ width: `${Math.max(pct, 2)}%` }} /></span>
                          <span className="w-9 text-right text-xs tabular-nums">{pct} %</span>
                        </span>
                      </Td>
                    </tr>
                  )
                })}
              </tbody>
            </Table>
          )}
        </Card>
      </div>
    </>
  )
}
