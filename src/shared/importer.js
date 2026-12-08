// @ts-check
/**
 * Schreibt Discovery-Ergebnisse (Krypto-Datensätze) in Supabase.
 * Funktioniert mit jedem angemeldeten supabase-js-Client – im Browser und im CLI.
 * Die Policy-Engine in der Datenbank bewertet jeden Datensatz automatisch.
 */

export const CRYPTO_COLUMNS = [
  'asset_type', 'name', 'bom_ref', 'algorithm', 'primitive', 'key_size', 'mode', 'padding', 'curve',
  'parameter_set', 'oid', 'crypto_functions', 'classical_security_level', 'nist_quantum_level',
  'protocol_version', 'cipher_suites', 'library_name', 'library_version', 'cert_subject', 'cert_issuer',
  'cert_serial', 'signature_algorithm', 'fingerprint_sha256', 'not_before', 'not_after', 'key_state',
  'location', 'source', 'properties',
]

const ASSET_TYPES = new Set(['algorithm', 'certificate', 'key', 'secret', 'protocol', 'library'])
const PRIMITIVES = new Set(['signature', 'pke', 'kem', 'key-agree', 'block-cipher', 'stream-cipher', 'ae', 'hash', 'mac', 'kdf', 'drbg', 'xof', 'combiner', 'other', 'unknown'])
const KEY_STATES = new Set(['pre-activation', 'active', 'suspended', 'deactivated', 'compromised', 'destroyed'])

async function sha256Hex(/** @type {string} */ s) {
  const buf = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

/**
 * Bringt einen Datensatz in die exakte Spaltenform von crypto_assets.
 * @param {Record<string, any>} r
 */
export function sanitizeRecord(r) {
  /** @type {Record<string, any>} */
  const row = {}
  for (const c of CRYPTO_COLUMNS) row[c] = r[c] ?? null
  if (!ASSET_TYPES.has(row.asset_type)) throw new Error(`Ungültiger asset_type "${row.asset_type}" bei "${r.name}"`)
  row.name = String(row.name ?? '').slice(0, 500) || 'unbenannt'
  row.primitive = row.primitive && PRIMITIVES.has(row.primitive) ? row.primitive : row.primitive ? 'other' : null
  row.key_size = row.key_size && Number(row.key_size) > 0 ? Math.round(Number(row.key_size)) : null
  row.classical_security_level = row.classical_security_level ? Number(row.classical_security_level) : null
  row.nist_quantum_level = row.nist_quantum_level !== null && row.nist_quantum_level >= 0 && row.nist_quantum_level <= 6 ? Number(row.nist_quantum_level) : null
  row.key_state = row.key_state && KEY_STATES.has(row.key_state) ? row.key_state : null
  row.crypto_functions = Array.isArray(row.crypto_functions) ? row.crypto_functions.map(String) : []
  row.cipher_suites = Array.isArray(row.cipher_suites) ? row.cipher_suites.map(String) : []
  row.source = row.source ?? 'manual'
  row.properties = row.properties && typeof row.properties === 'object' ? JSON.parse(JSON.stringify(row.properties)) : {}
  return row
}

/**
 * @param {import('@supabase/supabase-js').SupabaseClient} supabase
 * @param {{
 *   orgId: string,
 *   scan: { name: string, scan_type: string, source?: string },
 *   assets?: { name: string, kind?: string, environment?: string, hostname?: string, description?: string, data_classification?: string, criticality?: string, owner?: string }[],
 *   records: Record<string, any>[],
 *   defaultAssetName?: string | null,
 *   onProgress?: (done: number, total: number) => void,
 * }} opts
 */
export async function importInventory(supabase, opts) {
  const { orgId, scan, records, onProgress } = opts
  const started = Date.now()

  const { data: scanRow, error: scanErr } = await supabase
    .from('scans')
    .insert({ org_id: orgId, name: scan.name, scan_type: scan.scan_type, source: scan.source ?? null, status: 'running' })
    .select('id')
    .single()
  if (scanErr) throw scanErr
  const scanId = scanRow.id

  try {
    // 1) IT-Assets anlegen bzw. wiederverwenden
    const assetNames = new Set([
      ...(opts.assets ?? []).map((a) => a.name),
      ...records.map((r) => r.asset_name ?? opts.defaultAssetName).filter(Boolean),
    ])
    /** @type {Map<string, string>} */
    const assetIds = new Map()
    if (assetNames.size) {
      const explicit = new Map((opts.assets ?? []).map((a) => [a.name, a]))
      const toUpsert = [...assetNames].map((name) => {
        const a = /** @type {Record<string, any>} */ (explicit.get(name) ?? { name })
        return {
          org_id: orgId, name,
          kind: a.kind ?? 'application', environment: a.environment ?? 'production',
          hostname: a.hostname ?? null, description: a.description ?? null,
          data_classification: a.data_classification ?? 'internal', criticality: a.criticality ?? 'medium', owner: a.owner ?? null,
        }
      })
      const { error } = await supabase.from('assets').upsert(toUpsert, { onConflict: 'org_id,name', ignoreDuplicates: true })
      if (error) throw error
      const { data, error: e2 } = await supabase.from('assets').select('id,name').eq('org_id', orgId).in('name', [...assetNames])
      if (e2) throw e2
      for (const a of data ?? []) assetIds.set(a.name, a.id)
    }

    // 2) Datensätze normalisieren & deduplizieren
    /** @type {Map<string, Record<string, any>>} */
    const rows = new Map()
    for (const r of records) {
      const row = sanitizeRecord(r)
      const an = r.asset_name ?? opts.defaultAssetName
      row.asset_id = an ? assetIds.get(an) ?? null : null
      row.org_id = orgId
      row.scan_id = scanId
      // Quellen mit eigener stabiler ID (z. B. migrate-post-quantum) behalten ihren Eintrag,
      // auch wenn sich Titel oder Fundstelle ändern
      row.dedup_key = r.external_ref
        ? await sha256Hex(['ext', row.source, String(r.external_ref), row.asset_id ?? ''].join('|'))
        : await sha256Hex([row.asset_type, row.name, row.location ?? '', row.asset_id ?? '', row.fingerprint_sha256 ?? '', row.cert_serial ?? ''].join('|'))
      rows.set(row.dedup_key, row)
    }

    // 3) In Blöcken schreiben (Upsert: erneute Scans aktualisieren bestehende Einträge)
    const list = [...rows.values()]
    const chunk = 100
    for (let i = 0; i < list.length; i += chunk) {
      const { error } = await supabase.from('crypto_assets').upsert(list.slice(i, i + chunk), { onConflict: 'org_id,dedup_key' })
      if (error) throw error
      onProgress?.(Math.min(i + chunk, list.length), list.length)
    }

    // 4) Statistik
    const byType = list.reduce((/** @type {Record<string, number>} */ acc, r) => ((acc[r.asset_type] = (acc[r.asset_type] ?? 0) + 1), acc), {})
    const { count: findingCount } = await supabase
      .from('findings')
      .select('id, crypto_assets!inner(scan_id)', { count: 'exact', head: true })
      .eq('crypto_assets.scan_id', scanId)
      .in('status', ['open', 'in_progress'])
    const stats = { total: list.length, submitted: records.length, by_type: byType, assets: assetIds.size, open_findings: findingCount ?? 0, duration_ms: Date.now() - started }
    await supabase.from('scans').update({ status: 'completed', finished_at: new Date().toISOString(), stats }).eq('id', scanId)
    return { scanId, stats }
  } catch (e) {
    await supabase.from('scans').update({ status: 'failed', finished_at: new Date().toISOString(), stats: { error: String(/** @type {any} */ (e)?.message ?? e) } }).eq('id', scanId)
    throw e
  }
}
