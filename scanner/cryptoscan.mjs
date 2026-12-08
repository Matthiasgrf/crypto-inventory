#!/usr/bin/env node
// CryptoInventory Discovery-Scanner (CLI)
//
//   node scanner/cryptoscan.mjs tls  <host[:port]> [...]     TLS-Endpunkte scannen
//   node scanner/cryptoscan.mjs code <verzeichnis>          Quellcode/Repository scannen
//   node scanner/cryptoscan.mjs fs   <verzeichnis>          Dateisystem (Zertifikate, Schlüssel, Libs)
//   node scanner/cryptoscan.mjs mpq  <findings.json> [...]  Befunde von migrate-post-quantum übernehmen
//
// Optionen:
//   --out <datei>        CycloneDX-1.6-CBOM schreiben (Standard: cbom-<modus>-<datum>.json)
//   --asset <name>       IT-Asset, dem die Funde zugeordnet werden (Standard: Host bzw. Verzeichnisname)
//   --env <umgebung>     production|staging|test|development für neu angelegte IT-Assets
//   --upload             Ergebnisse direkt nach Supabase hochladen (benötigt --org und Zugangsdaten)
//   --org <uuid>         Ziel-Organisation (siehe Einstellungen in der Web-App)
//   --enum-ciphers       (tls) alle angebotenen Cipher-Suites ermitteln (langsamer)
//   --timeout <ms>       (tls) Verbindungs-Timeout, Standard 6000
//   --include-unvalidated (mpq) auch Befunde mit verdict "needs_validation" übernehmen
//
// Umgebungsvariablen für --upload:
//   SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, CRYPTOSCAN_EMAIL, CRYPTOSCAN_PASSWORD
import { readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { parseArgs } from 'node:util'
import { recordsToCbom } from '../src/shared/cbom.js'
import { scanTls, parseTarget } from './lib/tls-scan.mjs'
import { scanDirectory } from './lib/code-scan.mjs'
import { mpqFindingsToRecords } from '../src/shared/mpq.js'

const VERSION = '0.1.0'

function usage(code = 0) {
  console.log(`CryptoInventory Scanner ${VERSION}

Verwendung:
  cryptoscan tls  <host[:port]> [...]  [--enum-ciphers] [--timeout ms]
  cryptoscan code <verzeichnis>
  cryptoscan fs   <verzeichnis>
  cryptoscan mpq  <findings.json> [...]  [--include-unvalidated]   (migrate-post-quantum)

Gemeinsame Optionen:
  --out <datei>     CBOM-Datei (CycloneDX 1.6)
  --asset <name>    IT-Asset-Zuordnung
  --env <umgebung>  production | staging | test | development
  --upload --org <uuid>   direkt in Supabase speichern
`)
  process.exit(code)
}

const { values: opt, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    out: { type: 'string' }, asset: { type: 'string' }, env: { type: 'string' },
    upload: { type: 'boolean', default: false }, org: { type: 'string' },
    'enum-ciphers': { type: 'boolean', default: false }, timeout: { type: 'string' },
    'include-unvalidated': { type: 'boolean', default: false },
    help: { type: 'boolean', short: 'h', default: false }, quiet: { type: 'boolean', short: 'q', default: false },
  },
})

const [mode, ...targets] = positionals
if (opt.help || !mode) usage(opt.help ? 0 : 1)
if (!['tls', 'code', 'fs', 'mpq'].includes(mode) || targets.length === 0) usage(1)
const log = opt.quiet ? () => {} : (s) => console.error(s)

const records = []
const assets = new Map()
const env = opt.env ?? 'production'

if (mode === 'mpq') {
  for (const file of targets) {
    log(`▶ migrate-post-quantum: ${file}`)
    try {
      const res = mpqFindingsToRecords(JSON.parse(await readFile(file, 'utf8')), { includeNeedsValidation: opt['include-unvalidated'] })
      for (const w of res.warnings) log(`  ⚠ ${w}`)
      for (const a of res.assets) if (!assets.has(a.name)) assets.set(a.name, { ...a, environment: env })
      records.push(...res.records)
    } catch (e) {
      log(`  ✖ ${e.message}`)
    }
  }
} else if (mode === 'tls') {
  for (const t of targets) {
    const { host, port } = parseTarget(t)
    log(`▶ TLS-Scan ${host}:${port}`)
    try {
      const found = await scanTls(t, { enumCiphers: opt['enum-ciphers'], timeout: opt.timeout ? Number(opt.timeout) : undefined, log })
      const assetName = opt.asset ?? host
      assets.set(assetName, { name: assetName, kind: 'endpoint', environment: env, hostname: host })
      records.push(...found.map((r) => ({ ...r, asset_name: assetName })))
    } catch (e) {
      log(`  ✖ ${e.message}`)
    }
  }
} else {
  for (const dir of targets) {
    const abs = path.resolve(dir)
    log(`▶ ${mode === 'code' ? 'Code' : 'Dateisystem'}-Scan ${abs}`)
    const found = await scanDirectory(abs, { mode, log })
    const assetName = opt.asset ?? path.basename(abs)
    assets.set(assetName, { name: assetName, kind: mode === 'code' ? 'repository' : 'host', environment: mode === 'code' ? (opt.env ?? 'development') : env })
    records.push(...found.map((r) => ({ ...r, asset_name: assetName })))
  }
}

const byType = records.reduce((a, r) => ((a[r.asset_type] = (a[r.asset_type] ?? 0) + 1), a), {})
log(`✔ ${records.length} Krypto-Assets gefunden: ${Object.entries(byType).map(([k, v]) => `${k}=${v}`).join(', ') || '–'}`)

const cbom = recordsToCbom(records, { name: [...assets.keys()].join(', '), toolName: 'CryptoInventory Scanner', version: VERSION })
if (opt.out || (!opt.upload && mode !== 'mpq')) {
  const file = opt.out ?? `cbom-${mode}-${new Date().toISOString().slice(0, 10)}.json`
  await writeFile(file, JSON.stringify(cbom, null, 2))
  log(`✔ CBOM geschrieben: ${file}`)
}

if (mode === 'mpq' && !opt.upload && !opt.out) log('ℹ Mit --upload --org <uuid> in CryptoInventory übernehmen (oder --out für eine CBOM).')

if (opt.upload) {
  const { SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, SUPABASE_ANON_KEY, CRYPTOSCAN_EMAIL, CRYPTOSCAN_PASSWORD } = process.env
  const key = SUPABASE_PUBLISHABLE_KEY ?? SUPABASE_ANON_KEY
  if (!SUPABASE_URL || !key || !CRYPTOSCAN_EMAIL || !CRYPTOSCAN_PASSWORD || !opt.org) {
    console.error('✖ Für --upload werden --org sowie SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, CRYPTOSCAN_EMAIL und CRYPTOSCAN_PASSWORD benötigt.')
    process.exit(2)
  }
  const { createClient } = await import('@supabase/supabase-js')
  const { importInventory } = await import('../src/shared/importer.js')
  const supabase = createClient(SUPABASE_URL, key, { auth: { persistSession: false } })
  const { error } = await supabase.auth.signInWithPassword({ email: CRYPTOSCAN_EMAIL, password: CRYPTOSCAN_PASSWORD })
  if (error) { console.error(`✖ Anmeldung fehlgeschlagen: ${error.message}`); process.exit(3) }
  const scanType = { tls: 'tls_scan', code: 'code_scan', fs: 'filesystem_scan', mpq: 'pqc_audit_import' }[mode]
  try {
    const { stats } = await importInventory(supabase, {
      orgId: opt.org,
      scan: {
        name: (mode === 'mpq' ? `PQC-Audit: ${targets.map((t) => path.basename(t)).join(', ')}` : `${mode.toUpperCase()}-Scan: ${targets.join(', ')}`).slice(0, 200),
        scan_type: scanType, source: mode === 'mpq' ? `migrate-post-quantum via cryptoscan ${VERSION}` : `cryptoscan ${VERSION}`,
      },
      assets: [...assets.values()],
      records,
      onProgress: (d, t) => log(`  … ${d}/${t} hochgeladen`),
    })
    log(`✔ Upload abgeschlossen: ${stats.total} Krypto-Assets, ${stats.open_findings} offene Findings`)
  } catch (e) {
    console.error(`✖ Upload fehlgeschlagen: ${e.message ?? e}`)
    process.exit(4)
  } finally {
    await supabase.auth.signOut()
  }
}
