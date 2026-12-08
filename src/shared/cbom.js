// @ts-check
/**
 * CycloneDX 1.6 CBOM (Cryptography Bill of Materials) – Import & Export.
 * Gemeinsam genutzt von Web-App und CLI-Scanner.
 */
import { parseAlgorithmName, defaultFunctions } from './algorithms.js'

/**
 * Ein Datensatz für die Tabelle crypto_assets (snake_case). Zusätzlich darf
 * `asset_name` gesetzt sein, um den Datensatz einem IT-Asset zuzuordnen.
 * @typedef {Record<string, any>} CryptoRecord
 */

const KEY_TYPES = new Set(['private-key', 'public-key', 'secret-key', 'key', 'key-pair'])
const PROP_PREFIX = 'cryptoinventory:'

/** @param {any} v */
const num = (v) => (v === undefined || v === null || v === '' || isNaN(Number(v)) ? null : Number(v))

/** @param {any} v */
const date = (v) => {
  if (!v) return null
  const d = new Date(v)
  return isNaN(d.getTime()) ? null : d.toISOString()
}

/**
 * Wandelt ein CycloneDX-CBOM-Dokument in Datensätze um.
 * @param {any} bom
 * @returns {{ records: CryptoRecord[], assets: {name: string, kind?: string, description?: string}[], warnings: string[] }}
 */
export function cbomToRecords(bom) {
  const warnings = /** @type {string[]} */ ([])
  if (!bom || typeof bom !== 'object') throw new Error('Ungültiges JSON-Dokument')
  if (bom.bomFormat && bom.bomFormat !== 'CycloneDX') throw new Error(`Nicht unterstütztes Format: ${bom.bomFormat}`)

  /** @type {any[]} */
  const all = []
  const walk = (/** @type {any[]} */ list, /** @type {string|null} */ parent) => {
    for (const c of list ?? []) {
      all.push({ c, parent })
      if (Array.isArray(c.components)) walk(c.components, c.name ?? parent)
    }
  }
  walk(bom.components ?? [], null)

  const byRef = new Map(all.map(({ c }) => [c['bom-ref'], c]))
  const appName = bom.metadata?.component?.name ?? null
  const assets = appName ? [{ name: appName, kind: mapComponentKind(bom.metadata.component.type), description: bom.metadata.component.description }] : []

  /** @type {CryptoRecord[]} */
  const records = []
  for (const { c, parent } of all) {
    const props = Object.fromEntries((c.properties ?? []).map((/** @type {any} */ p) => [p.name, p.value]))
    const own = Object.fromEntries(Object.entries(props).filter(([k]) => k.startsWith(PROP_PREFIX)).map(([k, v]) => [k.slice(PROP_PREFIX.length), v]))
    const occurrences = c.evidence?.occurrences ?? []
    const location = own.location ?? (occurrences[0] ? `${occurrences[0].location}${occurrences[0].line ? ':' + occurrences[0].line : ''}` : null)
    const asset_name = own.asset ?? parent ?? appName ?? null
    const base = {
      name: c.name ?? c['bom-ref'] ?? 'unbenannt',
      bom_ref: c['bom-ref'] ?? null,
      oid: c.cryptoProperties?.oid ?? null,
      location,
      asset_name,
      source: own.source ?? 'cbom-import',
      properties: /** @type {Record<string, any>} */ ({}),
    }
    if (occurrences.length > 1) base.properties.occurrences = occurrences.slice(0, 50)
    for (const [k, v] of Object.entries(own)) {
      if (['location', 'asset', 'source', 'key_size', 'cert_serial', 'fingerprint_sha256', 'library_version'].includes(k)) continue
      base.properties[k] = v === 'true' ? true : v === 'false' ? false : v
    }

    if (c.type === 'library' || c.type === 'framework') {
      records.push({ ...base, name: c.version && !String(base.name).includes(c.version) ? `${base.name} ${c.version}` : base.name, asset_type: 'library', library_name: c.name, library_version: c.version ?? own.library_version ?? null, properties: { ...base.properties, purl: c.purl ?? undefined } })
      continue
    }
    if (c.type !== 'cryptographic-asset' || !c.cryptoProperties) continue

    const cp = c.cryptoProperties
    switch (cp.assetType) {
      case 'algorithm': {
        const ap = cp.algorithmProperties ?? {}
        const parsed = parseAlgorithmName(c.name)
        const ps = ap.parameterSetIdentifier ?? null
        records.push({
          ...base, asset_type: 'algorithm',
          algorithm: parsed.algorithm ?? c.name,
          primitive: mapPrimitive(ap.primitive) ?? parsed.primitive,
          key_size: num(own.key_size) ?? parsed.key_size ?? (ps && /^\d{2,5}$/.test(ps) && !/ML-|SLH|FN-/i.test(c.name) ? Number(ps) : null),
          mode: ap.mode && ap.mode !== 'unknown' ? ap.mode.toUpperCase() : parsed.mode,
          padding: ap.padding && ap.padding !== 'unknown' ? ap.padding : parsed.padding,
          curve: ap.curve ?? parsed.curve,
          parameter_set: ps ?? parsed.parameter_set,
          crypto_functions: ap.cryptoFunctions ?? defaultFunctions(mapPrimitive(ap.primitive) ?? parsed.primitive),
          classical_security_level: num(ap.classicalSecurityLevel),
          nist_quantum_level: num(ap.nistQuantumSecurityLevel),
        })
        break
      }
      case 'certificate': {
        const cert = cp.certificateProperties ?? {}
        const sigAlgName = refName(byRef, cert.signatureAlgorithmRef)
        const pkName = refName(byRef, cert.subjectPublicKeyRef)
        const pk = parseAlgorithmName(pkName)
        records.push({
          ...base, asset_type: 'certificate',
          algorithm: pk.algorithm, key_size: num(own.key_size) ?? pk.key_size, curve: pk.curve,
          primitive: 'signature',
          cert_subject: cert.subjectName ?? null, cert_issuer: cert.issuerName ?? null,
          not_before: date(cert.notValidBefore), not_after: date(cert.notValidAfter),
          signature_algorithm: sigAlgName ?? own.signature_algorithm ?? null,
          cert_serial: own.cert_serial ?? null, fingerprint_sha256: own.fingerprint_sha256 ?? null,
          properties: { ...base.properties, format: cert.certificateFormat ?? undefined,
            self_signed: base.properties.self_signed ?? (cert.subjectName && cert.subjectName === cert.issuerName ? true : undefined) },
        })
        break
      }
      case 'related-crypto-material': {
        const rp = cp.relatedCryptoMaterialProperties ?? {}
        const algName = refName(byRef, rp.algorithmRef)
        const parsed = parseAlgorithmName(algName ?? c.name)
        records.push({
          ...base, asset_type: KEY_TYPES.has(rp.type) ? 'key' : 'secret',
          algorithm: parsed.algorithm, primitive: parsed.primitive, curve: parsed.curve,
          key_size: num(rp.size) ?? num(own.key_size) ?? parsed.key_size,
          key_state: rp.state ?? null,
          not_before: date(rp.activationDate ?? rp.creationDate),
          not_after: date(rp.expirationDate),
          properties: { ...base.properties, material_type: rp.type ?? undefined, format: rp.format ?? undefined },
        })
        break
      }
      case 'protocol': {
        const pp = cp.protocolProperties ?? {}
        const suites = (pp.cipherSuites ?? []).map((/** @type {any} */ s) => s.name).filter(Boolean)
        const type = (pp.type ?? 'tls').toUpperCase()
        records.push({
          ...base, asset_type: 'protocol',
          protocol_version: pp.version ? `${type === 'SSH' ? 'SSH' : type === 'IPSEC' || type === 'IKE' ? 'IKEv' : 'TLS'} ${pp.version}`.replace('IKEv v', 'IKEv') : type,
          cipher_suites: suites,
          properties: { ...base.properties, protocol_type: pp.type ?? undefined },
        })
        break
      }
      default:
        warnings.push(`Unbekannter assetType "${cp.assetType}" bei ${c.name}`)
    }
  }
  return { records, assets, warnings }
}

/** @param {Map<any, any>} byRef @param {string|undefined} ref */
function refName(byRef, ref) {
  if (!ref) return null
  return byRef.get(ref)?.name ?? ref
}

/** @param {string|undefined} p */
function mapPrimitive(p) {
  if (!p || p === 'unknown') return null
  const allowed = ['signature', 'pke', 'kem', 'key-agree', 'block-cipher', 'stream-cipher', 'ae', 'hash', 'mac', 'kdf', 'drbg', 'xof', 'combiner', 'other']
  return allowed.includes(p) ? p : 'other'
}

/** @param {string|undefined} t */
function mapComponentKind(t) {
  switch (t) {
    case 'application': return 'application'
    case 'container': return 'container'
    case 'device': return 'network_device'
    case 'operating-system': return 'host'
    default: return 'application'
  }
}

/**
 * Erstellt ein CycloneDX-1.6-CBOM aus Inventardatensätzen.
 * @param {CryptoRecord[]} rows  Datensätze (optional mit `asset_name`)
 * @param {{ name?: string, toolName?: string, version?: string }} [meta]
 */
export function recordsToCbom(rows, meta = {}) {
  /** @type {any[]} */
  const components = []
  const algRefs = new Map()
  const ref = (/** @type {string} */ prefix, /** @type {string} */ s) => `${prefix}:${s}`.replace(/[^A-Za-z0-9:._@/-]/g, '-')

  const ensureAlgorithm = (/** @type {string|null} */ name, /** @type {Partial<CryptoRecord>} */ hints = {}) => {
    if (!name) return undefined
    if (algRefs.has(name)) return algRefs.get(name)
    const parsed = parseAlgorithmName(name)
    const r = ref('crypto/algorithm', name)
    algRefs.set(name, r)
    components.push({
      type: 'cryptographic-asset', 'bom-ref': r, name,
      cryptoProperties: { assetType: 'algorithm', algorithmProperties: {
        primitive: hints.primitive ?? parsed.primitive ?? 'unknown',
        ...(parsed.curve || hints.curve ? { curve: hints.curve ?? parsed.curve } : {}),
        cryptoFunctions: defaultFunctions(hints.primitive ?? parsed.primitive),
      } },
    })
    return r
  }

  const occ = (/** @type {CryptoRecord} */ r) => (r.location ? { evidence: { occurrences: [{ location: r.location }] } } : {})
  const ownProps = (/** @type {CryptoRecord} */ r) => {
    const p = [
      r.asset_name ? { name: PROP_PREFIX + 'asset', value: r.asset_name } : null,
      r.source ? { name: PROP_PREFIX + 'source', value: r.source } : null,
      r.quantum_status ? { name: PROP_PREFIX + 'quantum_status', value: r.quantum_status } : null,
      r.risk_score !== undefined && r.risk_score !== null ? { name: PROP_PREFIX + 'risk_score', value: String(r.risk_score) } : null,
      r.key_size ? { name: PROP_PREFIX + 'key_size', value: String(r.key_size) } : null,
      r.cert_serial ? { name: PROP_PREFIX + 'cert_serial', value: r.cert_serial } : null,
      r.fingerprint_sha256 ? { name: PROP_PREFIX + 'fingerprint_sha256', value: r.fingerprint_sha256 } : null,
      ...Object.entries(r.properties ?? {})
        .filter(([, v]) => v !== undefined && v !== null && typeof v !== 'object')
        .map(([k, v]) => ({ name: PROP_PREFIX + k, value: String(v) })),
    ].filter(Boolean)
    return p.length ? { properties: p } : {}
  }

  for (const r of rows) {
    const bomRef = r.bom_ref || ref(`crypto/${r.asset_type}`, `${r.name}${r.id ? '@' + String(r.id).slice(0, 8) : ''}`)
    switch (r.asset_type) {
      case 'algorithm': {
        const name = r.name
        algRefs.set(name, bomRef)
        components.push({
          type: 'cryptographic-asset', 'bom-ref': bomRef, name,
          cryptoProperties: {
            assetType: 'algorithm',
            algorithmProperties: {
              primitive: r.primitive ?? 'unknown',
              ...(r.parameter_set ? { parameterSetIdentifier: String(r.parameter_set) } : r.key_size ? { parameterSetIdentifier: String(r.key_size) } : {}),
              ...(r.curve ? { curve: r.curve } : {}),
              ...(r.mode ? { mode: String(r.mode).toLowerCase() } : {}),
              ...(r.padding ? { padding: r.padding } : {}),
              cryptoFunctions: r.crypto_functions?.length ? r.crypto_functions : defaultFunctions(r.primitive),
              ...(r.classical_security_level ? { classicalSecurityLevel: r.classical_security_level } : {}),
              ...(r.nist_quantum_level !== null && r.nist_quantum_level !== undefined ? { nistQuantumSecurityLevel: r.nist_quantum_level } : {}),
            },
            ...(r.oid ? { oid: r.oid } : {}),
          },
          ...occ(r), ...ownProps(r),
        })
        break
      }
      case 'certificate': {
        const pkName = r.algorithm ? `${r.algorithm}${r.key_size ? '-' + r.key_size : ''}${r.curve ? '-' + r.curve : ''}` : null
        components.push({
          type: 'cryptographic-asset', 'bom-ref': bomRef, name: r.name,
          cryptoProperties: {
            assetType: 'certificate',
            certificateProperties: {
              ...(r.cert_subject ? { subjectName: r.cert_subject } : {}),
              ...(r.cert_issuer ? { issuerName: r.cert_issuer } : {}),
              ...(r.not_before ? { notValidBefore: r.not_before } : {}),
              ...(r.not_after ? { notValidAfter: r.not_after } : {}),
              ...(r.signature_algorithm ? { signatureAlgorithmRef: ensureAlgorithm(r.signature_algorithm, { primitive: 'signature' }) } : {}),
              ...(pkName ? { subjectPublicKeyRef: ensureAlgorithm(pkName, { primitive: 'signature', curve: r.curve }) } : {}),
              certificateFormat: r.properties?.format ?? 'X.509',
            },
          },
          ...occ(r), ...ownProps(r),
        })
        break
      }
      case 'key':
      case 'secret': {
        const algName = r.algorithm ? `${r.algorithm}${r.key_size && !r.curve ? '-' + r.key_size : ''}${r.curve ? '-' + r.curve : ''}` : null
        components.push({
          type: 'cryptographic-asset', 'bom-ref': bomRef, name: r.name,
          cryptoProperties: {
            assetType: 'related-crypto-material',
            relatedCryptoMaterialProperties: {
              type: r.properties?.material_type ?? (r.asset_type === 'key' ? 'key' : 'shared-secret'),
              ...(r.key_state ? { state: r.key_state } : {}),
              ...(algName ? { algorithmRef: ensureAlgorithm(algName, { primitive: r.primitive, curve: r.curve }) } : {}),
              ...(r.key_size ? { size: r.key_size } : {}),
              ...(r.not_before ? { activationDate: r.not_before } : {}),
              ...(r.not_after ? { expirationDate: r.not_after } : {}),
            },
          },
          ...occ(r), ...ownProps(r),
        })
        break
      }
      case 'protocol': {
        const pv = String(r.protocol_version ?? '')
        const type = /SSH/i.test(pv) ? 'ssh' : /IKE|IPSEC/i.test(pv) ? 'ipsec' : 'tls'
        components.push({
          type: 'cryptographic-asset', 'bom-ref': bomRef, name: r.name,
          cryptoProperties: {
            assetType: 'protocol',
            protocolProperties: {
              type,
              ...(pv ? { version: pv.replace(/^(TLS|SSL|SSH|IKE)\s*v?/i, '') || pv } : {}),
              cipherSuites: (r.cipher_suites ?? []).map((/** @type {string} */ s) => ({ name: s })),
            },
          },
          ...occ(r), ...ownProps(r),
        })
        break
      }
      case 'library': {
        components.push({
          type: 'library', 'bom-ref': bomRef, name: r.library_name ?? r.name,
          ...(r.library_version ? { version: r.library_version } : {}),
          ...(r.properties?.purl ? { purl: r.properties.purl } : {}),
          ...occ(r), ...ownProps(r),
        })
        break
      }
    }
  }

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${uuid()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: { components: [{ type: 'application', name: meta.toolName ?? 'CryptoInventory', version: meta.version ?? '0.1.0' }] },
      ...(meta.name ? { component: { type: 'application', name: meta.name, 'bom-ref': 'root' } } : {}),
    },
    components,
  }
}

function uuid() {
  return globalThis.crypto?.randomUUID?.() ?? 'xxxxxxxx-xxxx-4xxx-8xxx-xxxxxxxxxxxx'.replace(/x/g, () => Math.floor(Math.random() * 16).toString(16))
}
