import { useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { FileJson, FileSpreadsheet, FileBadge, ShieldCheck, Terminal, Sparkles, Upload, Trash2 } from 'lucide-react'
import { supabase } from '../lib/supabase'
import { useOrg } from '../lib/org'
import { unwrap, useAsync } from '../lib/useAsync'
import type { Scan } from '../lib/types'
import { assetTypeLabel, errorMessage, fmtDate, scanTypeLabel } from '../lib/labels'
import { cbomToRecords } from '../shared/cbom.js'
import { importInventory } from '../shared/importer.js'
import { isMpqFindings, mpqFindingsToRecords } from '../shared/mpq.js'
import { CSV_TEMPLATE, csvToRecords, parseCsv } from '../lib/csv'
import { loadDemoData } from '../lib/demo'
import { downloadFile } from '../lib/download'
import { Button, Card, EmptyState, ErrorBox, Field, Input, Notice, PageHeader, Spinner, Table, Td, Th, cx } from '../components/ui'

type Kind = 'cbom' | 'cert' | 'csv' | 'mpq'
interface Pending {
  kind: Kind; fileNames: string[]; records: Record<string, unknown>[]; assets: { name: string }[]; warnings: string[]
  /** Nur migrate-post-quantum: Rohdaten, um bei geänderter Option neu auszuwerten */
  mpq?: { docs: unknown[]; includeNeedsValidation: boolean; needsValidation: number }
}

const scanTypeFor: Record<Kind, string> = { cbom: 'cbom_import', cert: 'certificate_import', csv: 'csv_import', mpq: 'pqc_audit_import' }

function mpqPending(fileNames: string[], docs: unknown[], includeNeedsValidation: boolean): Pending {
  const all = docs.map((d) => mpqFindingsToRecords(d, { includeNeedsValidation }))
  return {
    kind: 'mpq', fileNames, records: all.flatMap((a) => a.records), assets: all.flatMap((a) => a.assets), warnings: all.flatMap((a) => a.warnings),
    mpq: { docs, includeNeedsValidation, needsValidation: all.reduce((n, a) => n + a.stats.needs_validation, 0) },
  }
}

export function DiscoveryPage() {
  const { org, canWrite, canAdmin } = useOrg()
  const [pending, setPending] = useState<Pending | null>(null)
  const [assetName, setAssetName] = useState('')
  const [busy, setBusy] = useState(false)
  const [progress, setProgress] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<string | null>(null)
  const inputs = { cbom: useRef<HTMLInputElement>(null), cert: useRef<HTMLInputElement>(null), csv: useRef<HTMLInputElement>(null), mpq: useRef<HTMLInputElement>(null) }

  const scans = useAsync(async () => unwrap(await supabase.from('scans').select('*').eq('org_id', org!.id).order('started_at', { ascending: false }).limit(50)) as Scan[], [org?.id])

  async function onFiles(kind: Kind, files: FileList | null) {
    if (!files?.length) return
    setError(null); setResult(null)
    try {
      const list = [...files]
      if (kind === 'cbom' || kind === 'mpq') {
        const docs: unknown[] = await Promise.all(list.map(async (f) => JSON.parse(await f.text())))
        // findings.json von migrate-post-quantum auch im CBOM-Feld erkennen
        if (kind === 'mpq' || docs.every(isMpqFindings)) {
          setPending(mpqPending(list.map((f) => f.name), docs, false))
          return
        }
        if (docs.some(isMpqFindings)) throw new Error('CBOM-Dateien und findings.json bitte getrennt importieren.')
        const parsed = docs.map((d) => cbomToRecords(d))
        const all = parsed
        setPending({ kind, fileNames: list.map((f) => f.name), records: all.flatMap((a) => a.records), assets: all.flatMap((a) => a.assets), warnings: all.flatMap((a) => a.warnings) })
      } else if (kind === 'cert') {
        const { parseCertificateFile } = await import('../lib/certs')
        const warnings: string[] = []
        const records = (await Promise.all(list.map(async (f) => {
          try { return await parseCertificateFile(f) } catch (e) { warnings.push(`${f.name}: ${errorMessage(e)}`); return [] }
        }))).flat()
        setPending({ kind, fileNames: list.map((f) => f.name), records, assets: [], warnings })
      } else {
        const rows = (await Promise.all(list.map(async (f) => parseCsv(await f.text())))).flat()
        setPending({ kind, fileNames: list.map((f) => f.name), records: csvToRecords(rows), assets: [], warnings: [] })
      }
    } catch (e) {
      setError(`Datei konnte nicht gelesen werden: ${errorMessage(e)}`)
    } finally {
      Object.values(inputs).forEach((r) => r.current && (r.current.value = ''))
    }
  }

  async function runImport() {
    if (!pending) return
    setBusy(true); setError(null)
    try {
      const { stats } = await importInventory(supabase, {
        orgId: org!.id,
        scan: { name: pending.fileNames.join(', ').slice(0, 200), scan_type: scanTypeFor[pending.kind], source: pending.kind === 'mpq' ? 'migrate-post-quantum (Web-Upload)' : 'Web-Upload' },
        assets: pending.assets,
        records: pending.records,
        defaultAssetName: assetName.trim() || null,
        onProgress: (d, t) => setProgress(`${d} / ${t} Datensätze geschrieben …`),
      })
      setResult(`${stats.total} Krypto-Assets importiert bzw. aktualisiert, ${stats.open_findings} offene Findings erkannt.`)
      setPending(null); setAssetName('')
      scans.reload()
    } catch (e) {
      setError(errorMessage(e))
    } finally {
      setBusy(false); setProgress(null)
    }
  }

  async function demo() {
    setBusy(true); setError(null); setResult(null)
    try {
      const { stats } = await loadDemoData(org!.id)
      setResult(`Demo-Daten geladen: ${stats.total} Krypto-Assets, ${stats.open_findings} offene Findings.`)
      scans.reload()
    } catch (e) { setError(errorMessage(e)) } finally { setBusy(false) }
  }

  async function deleteScan(s: Scan) {
    if (!confirm(`Scan „${s.name}“ und alle Krypto-Assets, die zuletzt durch ihn erfasst wurden, löschen?`)) return
    const { error: e1 } = await supabase.from('crypto_assets').delete().eq('scan_id', s.id)
    const { error: e2 } = e1 ? { error: e1 } : await supabase.from('scans').delete().eq('id', s.id)
    if (e2) setError(errorMessage(e2)); else scans.reload()
  }

  const byType = pending?.records.reduce<Record<string, number>>((acc, r) => ((acc[String(r.asset_type)] = (acc[String(r.asset_type)] ?? 0) + 1), acc), {})

  const source = (icon: React.ReactNode, title: string, text: React.ReactNode, kind: Kind, accept: string, extra?: React.ReactNode) => (
    <Card>
      <div className="flex items-start gap-3">
        <span className="grid size-10 shrink-0 place-items-center rounded-md bg-brand-50 text-brand-700">{icon}</span>
        <div className="min-w-0 flex-1">
          <h3 className="font-semibold">{title}</h3>
          <p className="mt-1 text-sm text-ink-500">{text}</p>
          <div className="mt-3 flex flex-wrap gap-2">
            <input ref={inputs[kind]} type="file" multiple accept={accept} className="hidden" onChange={(e) => onFiles(kind, e.target.files)} />
            <Button disabled={!canWrite || busy} onClick={() => inputs[kind].current?.click()}><Upload className="size-4" />Dateien wählen</Button>
            {extra}
          </div>
        </div>
      </div>
    </Card>
  )

  return (
    <>
      <PageHeader title="Discovery & Import" subtitle="Krypto-Assets aus Scannern, CBOMs, Zertifikatsspeichern und Tabellen übernehmen. Erneute Importe aktualisieren bestehende Einträge." />
      {!canWrite && <Notice>Als Leser kannst du keine Daten importieren.</Notice>}
      <ErrorBox error={error} />
      {result && <Notice tone="success">{result} <Link to="/inventory" className="font-medium underline">Zum Inventar</Link></Notice>}

      {pending && (
        <Card title="Import prüfen" className="mb-6">
          <div className="space-y-4">
            <p className="text-sm">{pending.records.length} Datensätze aus <span className="font-medium">{pending.fileNames.join(', ')}</span>:</p>
            <div className="flex flex-wrap gap-2 text-sm">
              {Object.entries(byType ?? {}).map(([k, v]) => <span key={k} className="rounded-md bg-surface-2 px-2 py-1">{assetTypeLabel[k as keyof typeof assetTypeLabel] ?? k}: <span className="font-semibold tabular-nums">{v}</span></span>)}
            </div>
            {pending.mpq && (
              <div className="space-y-2 rounded-md bg-surface-1 p-3 text-sm">
                <p className="text-ink-700">Befunde aus <span className="font-medium">migrate-post-quantum</span>: Jeder Befund wird ein Krypto-Asset beim jeweiligen Scope (Repository, System, Hersteller). Bestätigte, nicht behobene Befunde erzeugen über die Regel <span className="font-mono text-xs">MPQ-FINDING</span> ein Finding mit Schwere und Migrationsweg aus der Bewertung des Skills; <span className="font-mono text-xs">accepted_risk</span> wird als Risikoakzeptanz übernommen. Erneute Importe aktualisieren die Einträge anhand des <span className="font-mono text-xs">fingerprint</span>.</p>
                {pending.mpq.needsValidation > 0 && (
                  <label className="flex items-center gap-2">
                    <input type="checkbox" checked={pending.mpq.includeNeedsValidation} disabled={busy}
                      onChange={(e) => setPending(mpqPending(pending.fileNames, pending.mpq!.docs, e.target.checked))} />
                    Auch {pending.mpq.needsValidation} ungeprüfte Befunde (<span className="font-mono text-xs">needs_validation</span>) ins Inventar übernehmen – ohne MPQ-Finding
                  </label>
                )}
              </div>
            )}
            {pending.warnings.length > 0 && <ul className="list-inside list-disc text-xs text-serious">{pending.warnings.slice(0, 10).map((w) => <li key={w}>{w}</li>)}</ul>}
            {pending.kind !== 'mpq' && <Field label="IT-Asset für Datensätze ohne Zuordnung" hint="Optional. Wird bei Bedarf angelegt (z. B. Name der Anwendung oder des Servers).">
              <Input value={assetName} onChange={(e) => setAssetName(e.target.value)} placeholder={pending.assets[0]?.name ?? 'z. B. Kunden-API'} className="max-w-md" />
            </Field>}
            <div className="flex items-center gap-2">
              <Button variant="primary" onClick={runImport} loading={busy} disabled={!pending.records.length}>Importieren</Button>
              <Button variant="ghost" onClick={() => setPending(null)} disabled={busy}>Verwerfen</Button>
              {progress && <span className="text-xs text-ink-500">{progress}</span>}
            </div>
          </div>
        </Card>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {source(<FileJson className="size-5" />, 'CycloneDX-CBOM importieren', <>CBOM-Dateien (CycloneDX 1.6, JSON) aus dem CLI-Scanner, IBM Quantum Safe Explorer/Remediator, sonar-cryptography, cbomkit oder anderen Tools.</>, 'cbom', '.json,application/json')}
        {source(<FileBadge className="size-5" />, 'Zertifikate importieren', <>X.509-Zertifikate als PEM (auch Bundles/Chains), CRT, CER oder DER. Die Dateien werden ausschließlich im Browser gelesen.</>, 'cert', '.pem,.crt,.cer,.der,.cert')}
        {source(<FileSpreadsheet className="size-5" />, 'CSV-Import', <>Tabellarische Inventare, z. B. aus CMDB oder Excel (Trennzeichen ; oder ,).</>, 'csv', '.csv,text/csv',
          <Button variant="ghost" onClick={() => downloadFile('cryptoinventory-vorlage.csv', CSV_TEMPLATE, 'text/csv')}>Vorlage herunterladen</Button>)}
        {source(<ShieldCheck className="size-5" />, 'PQC-Audit (migrate-post-quantum)', <>Die <span className="font-mono text-xs">findings.json</span> des Agent-Skills <a className="text-brand-600 hover:underline" href="https://github.com/Factory-AI/migrate-post-quantum" target="_blank" rel="noreferrer">migrate-post-quantum</a>: bestätigte Befunde mit Schwere, Harvest-now-decrypt-later-Exposition, Blast Radius und Migrationsweg.</>, 'mpq', '.json,application/json')}
        <Card>
          <div className="flex items-start gap-3">
            <span className="grid size-10 shrink-0 place-items-center rounded-md bg-brand-50 text-brand-700"><Sparkles className="size-5" /></span>
            <div>
              <h3 className="font-semibold">Demo-Daten</h3>
              <p className="mt-1 text-sm text-ink-500">Lädt ein realistisches Beispielinventar (Banking, ERP, HSM, KMS, VPN, Code-Repository) mit typischen Schwachstellen.</p>
              <div className="mt-3"><Button disabled={!canWrite} loading={busy && !pending} onClick={demo}>Demo-Daten laden</Button></div>
            </div>
          </div>
        </Card>
      </div>

      <Card className="mt-6" title={<span className="flex items-center gap-1.5"><Terminal className="size-4" />CLI-Scanner für automatisierte Discovery</span>}>
        <div className="space-y-3 text-sm text-ink-700">
          <p>Der mitgelieferte Scanner (<code className="font-mono text-xs">scanner/cryptoscan.mjs</code>, Node ≥ 20) erkennt Kryptografie dort, wo der Browser nicht hinkommt, und erzeugt ein CBOM bzw. lädt direkt hoch:</p>
          <ul className="list-inside list-disc space-y-1">
            <li><span className="font-medium">TLS-Endpunkte:</span> Protokollversionen (SSLv3 … TLS 1.3), Cipher-Suites, Schlüsselaustausch, Zertifikatskette</li>
            <li><span className="font-medium">Quellcode:</span> Krypto-API-Aufrufe in Java, Python, JS/TS, Go, C#, C/C++, PHP, Ruby</li>
            <li><span className="font-medium">Dateisystem:</span> Zertifikate, private Schlüssel (inkl. Erkennung hartcodierter Schlüssel), Keystores</li>
            <li><span className="font-medium">Abhängigkeiten:</span> Krypto-Bibliotheken aus package.json, pom.xml, build.gradle, requirements.txt, go.mod, *.csproj</li>
          </ul>
          <pre className="overflow-x-auto rounded-md bg-ink-900 p-3 font-mono text-xs text-surface-2">{`# Scan durchführen und als CBOM speichern
npm run scan -- tls example.com:443 api.example.com --out cbom-tls.json
npm run scan -- code ./mein-repo --asset "Kunden-API" --out cbom-code.json

# Befunde von migrate-post-quantum übernehmen (findings.json)
npm run scan -- mpq ./findings.json --upload --org ${org?.id}

# Direkt in diese Organisation hochladen (Login mit deinem Benutzer)
SUPABASE_URL=… SUPABASE_PUBLISHABLE_KEY=… CRYPTOSCAN_EMAIL=… CRYPTOSCAN_PASSWORD=… \\
  npm run scan -- tls example.com:443 --upload --org ${org?.id}`}</pre>
        </div>
      </Card>

      <Card className="mt-6" title="Scan- und Importhistorie" pad={false}>
        {scans.loading && !scans.data ? <Spinner /> : !scans.data?.length ? <EmptyState title="Noch keine Scans oder Importe" /> : (
          <Table>
            <thead><tr><Th>Name</Th><Th>Typ</Th><Th>Quelle</Th><Th>Gestartet</Th><Th>Status</Th><Th>Krypto-Assets</Th><Th>Offene Findings</Th><Th></Th></tr></thead>
            <tbody>
              {scans.data.map((s) => (
                <tr key={s.id}>
                  <Td className="max-w-72 truncate font-medium">{s.name}</Td>
                  <Td className="whitespace-nowrap text-ink-700">{scanTypeLabel[s.scan_type] ?? s.scan_type}</Td>
                  <Td className="text-ink-700">{s.source ?? '–'}</Td>
                  <Td className="whitespace-nowrap text-xs text-ink-500">{fmtDate(s.started_at, true)}</Td>
                  <Td><span className={cx('text-xs font-medium', s.status === 'failed' ? 'text-critical' : s.status === 'running' ? 'text-serious' : 'text-good')}>
                    {s.status === 'completed' ? 'abgeschlossen' : s.status === 'failed' ? `fehlgeschlagen${s.stats?.error ? ': ' + s.stats.error : ''}` : 'läuft'}</span></Td>
                  <Td className="tabular-nums">{s.stats?.total ?? '–'}</Td>
                  <Td className="tabular-nums">{s.stats?.open_findings ?? '–'}</Td>
                  <Td>{canAdmin && <button title="Scan und zugehörige Krypto-Assets löschen" aria-label="Scan löschen" className="rounded p-1 text-ink-500 hover:bg-red-50 hover:text-critical" onClick={() => deleteScan(s)}><Trash2 className="size-4" /></button>}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  )
}
