// @ts-check
/**
 * Import der findings.json aus dem Agent-Skill „migrate-post-quantum“
 * (Factory-AI, https://github.com/Factory-AI/migrate-post-quantum).
 *
 * Jeder Befund wird zu einem Krypto-Asset. Die Bewertung des Skills
 * (Schwere, Exposition, Migrationsweg …) landet unter properties.mpq und
 * wird von der Regel MPQ-FINDING in der Policy-Engine zu einem Finding.
 * Gemeinsam genutzt von Web-App und CLI.
 */
import { parseAlgorithmName } from './algorithms.js'

export const MPQ_SOURCE = 'migrate-post-quantum'

const VERDICTS = new Set(['confirmed', 'needs_validation', 'rejected'])

/** Familie → Algorithmusname, wie ihn die Datenbank einstuft. */
const FAMILY_ALGORITHM = /** @type {Record<string, string>} */ ({
  RSA: 'RSA', ECDSA: 'ECDSA', ECDH: 'ECDH', EdDSA: 'EdDSA', X25519: 'ECDH', X448: 'ECDH',
  DH: 'DH', DSA: 'DSA', ElGamal: 'ElGamal', 'ML-KEM': 'ML-KEM', 'ML-DSA': 'ML-DSA', 'SLH-DSA': 'SLH-DSA', 'LMS-XMSS': 'LMS',
})

/** Funktion → CycloneDX-Primitiv (wie im export-cbom des Skills). */
const FUNCTION_PRIMITIVE = /** @type {Record<string, string>} */ ({
  signature: 'signature', key_exchange: 'key-agree', public_key_encryption: 'pke', encryption_at_rest: 'pke',
  symmetric_encryption: 'block-cipher', hash: 'hash', mac: 'mac', other: 'other',
})

const SCOPE_KIND = /** @type {Record<string, string>} */ ({
  repository: 'repository', system: 'application', vendor: 'cloud_service', dependency: 'other',
})

const SEVERITY = /** @type {Record<string, string>} */ ({
  critical: 'critical', high: 'high', medium: 'medium', low: 'low', informational: 'info', info: 'info',
})

export const MPQ_APPROACH_LABEL = /** @type {Record<string, string>} */ ({
  enable_hybrid: 'Hybrides Verfahren aktivieren',
  add_pq_alongside_classical: 'PQC zusätzlich zum klassischen Verfahren einführen',
  replace_with_pq: 'Durch PQC-Verfahren ersetzen',
  upgrade_dependency: 'Abhängigkeit aktualisieren',
  change_configuration: 'Konfiguration ändern',
  vendor_request: 'Beim Hersteller anfragen',
  increase_symmetric_strength: 'Symmetrische Schlüssellänge erhöhen',
  retire: 'Außer Betrieb nehmen',
  accept_risk: 'Risiko akzeptieren',
  wait_for_ecosystem: 'Auf das Ökosystem warten',
})

/** @param {unknown} v */
const str = (v) => (typeof v === 'string' && v.trim() ? v.trim() : null)
/** @param {unknown} v @returns {string[]} */
const strList = (v) => (Array.isArray(v) ? v.map(str).filter((s) => s !== null) : [])
/** @param {string} s @param {number} n */
const cut = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)

/**
 * Erkennt, ob ein JSON-Dokument eine findings.json von migrate-post-quantum ist.
 * @param {unknown} doc
 */
export function isMpqFindings(doc) {
  const list = Array.isArray(doc) ? doc : /** @type {any} */ (doc)?.findings
  return Array.isArray(list) && list.length > 0 && list.every((f) => f && typeof f === 'object' && 'fingerprint' in f && 'verdict' in f)
}

/**
 * Fundstelle aus dem ersten Nachweis: „repo:pfad:zeile“ bzw. Endpunkt/URL.
 * @param {any[]} evidence
 */
function locationOf(evidence) {
  const e = evidence.find((x) => x && str(x.ref))
  if (!e) return null
  const ref = String(e.ref).trim()
  if (e.kind === 'source' || e.kind === 'config') {
    return `${str(e.repository) ? `${e.repository.trim()}:` : ''}${ref}${Number.isInteger(e.line) ? `:${e.line}` : ''}`
  }
  return ref
}

/**
 * Lesbarer Maßnahmentext aus dem Migrationsweg des Befunds.
 * @param {any} f
 */
export function mpqRemediationText(f) {
  const m = f?.migration
  const parts = []
  if (m && typeof m === 'object') {
    const target = strList(m.target)
    if (target.length) parts.push(`Ziel: ${target.join(', ')}.`)
    if (str(m.approach)) parts.push(`Vorgehen: ${MPQ_APPROACH_LABEL[m.approach] ?? m.approach}.`)
    const steps = strList(m.steps)
    if (steps.length) parts.push(`Schritte: ${steps.map((s, i) => `${i + 1}. ${s}`).join(' ')}`)
    const blockers = strList(m.blockers)
    if (blockers.length) parts.push(`Blocker: ${blockers.join('; ')}.`)
    if (str(m.stopgap?.change)) parts.push(`Übergangslösung: ${m.stopgap.change}${str(m.stopgap.reason) ? ` (${m.stopgap.reason})` : ''}.`)
  } else if (strList(f?.blockers).length) {
    parts.push(`Blocker: ${strList(f.blockers).join('; ')}.`)
  }
  return parts.length ? cut(parts.join(' '), 4000) : null
}

/**
 * Wandelt die findings.json in Krypto-Datensätze um.
 * @param {unknown} doc  Array der Befunde (oder Objekt mit Feld `findings`)
 * @param {{ includeNeedsValidation?: boolean }} [opts]
 * @returns {{ records: Record<string, any>[], assets: {name: string, kind: string, description: string}[], warnings: string[], stats: Record<string, number> }}
 */
export function mpqFindingsToRecords(doc, opts = {}) {
  const list = Array.isArray(doc) ? doc : /** @type {any} */ (doc)?.findings
  if (!Array.isArray(list)) throw new Error('Keine findings.json von migrate-post-quantum: erwartet wird eine Liste von Befunden.')

  /** @type {string[]} */
  const warnings = []
  const stats = { total: list.length, confirmed: 0, needs_validation: 0, rejected: 0, skipped: 0, imported: 0 }
  /** @type {Map<string, {name: string, kind: string, description: string}>} */
  const assets = new Map()
  /** @type {Record<string, any>[]} */
  const records = []
  const seen = new Set()

  list.forEach((f, i) => {
    const label = `Befund ${i + 1}`
    if (!f || typeof f !== 'object') { warnings.push(`${label}: kein Objekt – übersprungen`); stats.skipped++; return }
    const fingerprint = str(f.fingerprint)
    const title = str(f.title)
    const scopeName = str(f.scope?.name)
    if (!fingerprint || !title || !scopeName || !VERDICTS.has(f.verdict)) {
      warnings.push(`${label}${title ? ` („${cut(title, 60)}“)` : ''}: Pflichtfelder fingerprint, verdict, title oder scope fehlen – übersprungen`)
      stats.skipped++
      return
    }
    stats[/** @type {'confirmed'|'needs_validation'|'rejected'} */ (f.verdict)]++
    if (f.verdict === 'rejected') return
    if (f.verdict === 'needs_validation' && !opts.includeNeedsValidation) return
    if (seen.has(fingerprint)) { warnings.push(`${label}: fingerprint ${fingerprint} doppelt – übersprungen`); stats.skipped++; return }
    seen.add(fingerprint)

    const a = f.asset && typeof f.asset === 'object' ? f.asset : {}
    const rawAlg = str(a.algorithm)
    const parsed = parseAlgorithmName(rawAlg)
    const family = str(a.family)
    const hybrid = family === 'hybrid' || a.quantum_status === 'hybrid'
    const algorithm = (family && FAMILY_ALGORITHM[family]) ?? parsed.algorithm ?? rawAlg
    let primitive = (str(a.function) && FUNCTION_PRIMITIVE[a.function]) ?? parsed.primitive ?? null
    if (a.function === 'key_exchange' && (family === 'ML-KEM' || hybrid)) primitive = 'kem'
    const keyBits = Number.isInteger(a.key_bits) && a.key_bits > 0 ? a.key_bits : parsed.key_size

    const evidence = Array.isArray(f.evidence) ? f.evidence.filter((/** @type {any} */ e) => e && typeof e === 'object') : []
    const severity = SEVERITY[String(f.severity?.level ?? '').toLowerCase()] ?? null
    const remediation = mpqRemediationText(f)

    const scopeKind = str(f.scope?.kind) ?? 'repository'
    if (!assets.has(scopeName)) {
      assets.set(scopeName, { name: scopeName, kind: SCOPE_KIND[scopeKind] ?? 'other', description: `Aus migrate-post-quantum importiert (Scope: ${scopeKind})` })
    }

    records.push({
      asset_type: 'algorithm',
      name: cut(title, 500),
      algorithm,
      primitive,
      key_size: keyBits ?? null,
      mode: parsed.mode,
      padding: parsed.padding,
      curve: parsed.curve,
      parameter_set: str(a.parameters) ?? parsed.parameter_set,
      protocol_version: str(a.protocol),
      location: locationOf(evidence),
      source: MPQ_SOURCE,
      asset_name: scopeName,
      external_ref: fingerprint,
      properties: {
        ...(hybrid ? { hybrid: true } : {}),
        mpq: {
          fingerprint,
          verdict: f.verdict,
          title,
          description: str(f.description),
          scope: { kind: scopeKind, name: scopeName, unit: str(f.scope?.unit) },
          algorithm: rawAlg,
          family,
          function: str(a.function),
          quantum_status: str(a.quantum_status),
          severity,
          severity_rationale: str(f.severity?.rationale),
          raised_by_blast_radius: f.severity?.raised_by_blast_radius === true || undefined,
          confidence: str(f.confidence),
          evidence_level: str(f.evidence_level),
          on_by_default: typeof f.on_by_default === 'boolean' ? f.on_by_default : undefined,
          control: str(f.control),
          evidence: evidence.slice(0, 25).map((/** @type {any} */ e) => ({
            kind: str(e.kind), ref: str(e.ref), repository: str(e.repository), line: Number.isInteger(e.line) ? e.line : undefined,
            description: str(e.description) ? cut(e.description.trim(), 1000) : null, live: typeof e.live === 'boolean' ? e.live : undefined,
          })),
          blast_radius: f.blast_radius && typeof f.blast_radius === 'object' ? {
            reach: str(f.blast_radius.reach), what_falls_next: strList(f.blast_radius.what_falls_next),
            stays_isolated: strList(f.blast_radius.stays_isolated), rationale: str(f.blast_radius.rationale),
          } : undefined,
          exposure: f.exposure && typeof f.exposure === 'object' ? {
            harvest_now_decrypt_later: str(f.exposure.harvest_now_decrypt_later), data_lifetime: str(f.exposure.data_lifetime),
            key_lifetime: str(f.exposure.key_lifetime), reachability: str(f.exposure.reachability), rationale: str(f.exposure.rationale),
          } : undefined,
          migration: f.migration && typeof f.migration === 'object' ? {
            target: strList(f.migration.target), approach: str(f.migration.approach), steps: strList(f.migration.steps),
            blockers: strList(f.migration.blockers), effort: str(f.migration.effort), references: strList(f.migration.references),
            stopgap: str(f.migration.stopgap?.change) ? { change: str(f.migration.stopgap.change), reason: str(f.migration.stopgap.reason) } : undefined,
          } : undefined,
          blockers: strList(f.blockers),
          remediation_status: str(f.remediation_status) ?? 'open',
          remediation_evidence: str(f.remediation_evidence),
          remediation,
        },
      },
    })
    stats.imported++
  })

  if (stats.rejected) warnings.push(`${stats.rejected} als „rejected“ markierte Befunde wurden nicht übernommen.`)
  if (stats.needs_validation && !opts.includeNeedsValidation) warnings.push(`${stats.needs_validation} Befunde mit „needs_validation“ wurden nicht übernommen.`)
  return { records, assets: [...assets.values()], warnings, stats }
}
