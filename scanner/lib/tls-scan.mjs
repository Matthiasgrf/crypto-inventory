// TLS-Endpunkt-Scanner: Protokollversionen, Cipher-Suites, Schlüsselaustausch, Zertifikatskette
import tls from 'node:tls'
import { certificateRecord } from './x509.mjs'

const VERSIONS = [
  { v: 'TLSv1', label: 'TLS 1.0' },
  { v: 'TLSv1.1', label: 'TLS 1.1' },
  { v: 'TLSv1.2', label: 'TLS 1.2' },
  { v: 'TLSv1.3', label: 'TLS 1.3' },
]

/** Zerlegt "host[:port]". */
export function parseTarget(t) {
  const m = /^\[?([^\]]+?)\]?(?::(\d+))?$/.exec(t.replace(/^https?:\/\//, '').replace(/\/.*$/, ''))
  if (!m) throw new Error(`Ungültiges Ziel: ${t}`)
  return { host: m[1], port: Number(m[2] ?? 443) }
}

// Gruppen für den Schlüsselaustausch in TLS 1.3 (hybride PQC-Gruppe zuerst)
const GROUPS = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'X25519', 'P-256', 'P-384', 'P-521', 'X448', 'ffdhe2048', 'ffdhe3072']

function connect({ host, port, servername, minVersion, maxVersion, ciphers, timeout, ecdhCurve }) {
  return new Promise((resolve) => {
    let done = false
    let socket
    const finish = (r) => { if (!done) { done = true; try { socket?.destroy() } catch { /* */ } resolve(r) } }
    try {
      socket = tls.connect({
        host, port, servername, minVersion, maxVersion, rejectUnauthorized: false,
        ciphers: ciphers ?? 'ALL:@SECLEVEL=0', ...(ecdhCurve ? { ecdhCurve } : {}),
      })
    } catch (e) {
      return finish({ ok: false, error: 'unsupported_locally', detail: e.message })
    }
    socket.setTimeout(timeout, () => finish({ ok: false, error: 'timeout' }))
    socket.once('secureConnect', () => {
      finish({
        ok: true,
        protocol: socket.getProtocol(),
        cipher: socket.getCipher(),
        ephemeral: socket.getEphemeralKeyInfo?.() ?? null,
        chain: collectChain(socket.getPeerCertificate(true)),
        authorized: socket.authorized, authError: socket.authorizationError ? String(socket.authorizationError) : null,
      })
    })
    socket.once('error', (e) => finish({ ok: false, error: e.code ?? e.message }))
  })
}

function collectChain(peer) {
  const out = []
  const seen = new Set()
  let c = peer
  while (c && c.raw && !seen.has(c.fingerprint256)) {
    seen.add(c.fingerprint256)
    out.push(c.raw)
    c = c.issuerCertificate
  }
  return out
}

/**
 * Scannt einen TLS-Endpunkt.
 * @param {string} target host[:port]
 * @param {{ timeout?: number, enumCiphers?: boolean, log?: (s: string) => void }} [opts]
 */
export async function scanTls(target, opts = {}) {
  const { host, port } = parseTarget(target)
  const timeout = opts.timeout ?? 6000
  const servername = /^[\d.:]+$/.test(host) ? undefined : host
  const loc = `${host}:${port}`
  const records = []
  const certsSeen = new Set()
  let reachable = false

  for (const { v, label } of VERSIONS) {
    const r = await connect({ host, port, servername, minVersion: v, maxVersion: v, timeout })
    if (!r.ok) { opts.log?.(`  ${label}: nicht angeboten (${r.error})`); continue }
    reachable = true
    const suites = new Set([r.cipher?.standardName ?? r.cipher?.name].filter(Boolean))

    if (opts.enumCiphers && v !== 'TLSv1.3') {
      const candidates = tls.getCiphers().filter((c) => !c.startsWith('tls_')).map((c) => c.toUpperCase())
      for (const c of candidates) {
        const rr = await connect({ host, port, servername, minVersion: v, maxVersion: v, ciphers: `${c}:@SECLEVEL=0`, timeout })
        if (rr.ok && rr.cipher) suites.add(rr.cipher.standardName ?? rr.cipher.name)
      }
    }
    if (opts.enumCiphers && v === 'TLSv1.3') {
      for (const c of ['TLS_AES_128_GCM_SHA256', 'TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256', 'TLS_AES_128_CCM_SHA256']) {
        const rr = await new Promise((resolve) => {
          const s = tls.connect({ host, port, servername, minVersion: v, maxVersion: v, rejectUnauthorized: false, ciphersuites: c }, () => { resolve(s.getCipher()); s.destroy() })
          s.setTimeout(timeout, () => { s.destroy(); resolve(null) })
          s.once('error', () => resolve(null))
        }).catch(() => null)
        if (rr) suites.add(rr.standardName ?? rr.name)
      }
    }

    let kex = r.ephemeral?.name ?? r.ephemeral?.type ?? null
    const groups = []
    let pqcProbe
    if (v === 'TLSv1.3') {
      // Node liefert für TLS 1.3 keine Ephemeral-Key-Info → unterstützte Gruppen einzeln testen
      for (const g of GROUPS) {
        const rg = await connect({ host, port, servername, minVersion: v, maxVersion: v, ecdhCurve: g, timeout })
        if (rg.ok) groups.push(g)
        else if (rg.error === 'unsupported_locally' && g.includes('MLKEM')) pqcProbe = 'lokales OpenSSL unterstützt ML-KEM nicht – PQC-Gruppen ungeprüft'
      }
      kex = groups[0] ?? null
    }
    opts.log?.(`  ${label}: ${[...suites].join(', ')}${kex ? ` · Schlüsselaustausch ${kex}` : ''}`)
    records.push({
      asset_type: 'protocol', name: `${label} @ ${loc}`, protocol_version: label,
      cipher_suites: [...suites], location: loc, source: 'tls-scan',
      properties: { key_exchange: kex ?? undefined, groups: groups.length ? groups.join(',') : undefined, pqc_probe: pqcProbe, ephemeral_key_bits: r.ephemeral?.size ?? undefined, cert_trusted: r.authorized, cert_error: r.authError ?? undefined },
    })

    for (const [i, raw] of r.chain.entries()) {
      try {
        const rec = certificateRecord(raw, { location: i === 0 ? loc : `${loc} (Kette #${i})`, source: 'tls-scan' })
        if (certsSeen.has(rec.fingerprint_sha256)) continue
        certsSeen.add(rec.fingerprint_sha256)
        rec.properties.chain_position = i
        records.push(rec)
      } catch (e) {
        opts.log?.(`  Zertifikat #${i} nicht lesbar: ${e.message}`)
      }
    }
  }
  if (!reachable) throw new Error(`${loc}: kein TLS-Handshake möglich`)
  return records
}
