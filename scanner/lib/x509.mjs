// Zertifikatsanalyse ohne Fremdabhängigkeiten (node:crypto + minimaler DER-Leser)
import { X509Certificate } from 'node:crypto'

const SIG_OIDS = {
  '1.2.840.113549.1.1.2': 'md2WithRSAEncryption',
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.113549.1.1.14': 'sha224WithRSAEncryption',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
  '1.2.840.10045.4.3.1': 'ecdsa-with-SHA224',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.2.840.10040.4.3': 'dsa-with-SHA1',
  '2.16.840.1.101.3.4.3.2': 'dsa-with-SHA256',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
  '2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
  '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
}

/** Liest Tag/Länge an Position i. */
function tlv(buf, i) {
  const tag = buf[i]
  let len = buf[i + 1]
  let hdr = 2
  if (len & 0x80) {
    const n = len & 0x7f
    len = 0
    for (let k = 0; k < n; k++) len = (len << 8) | buf[i + 2 + k]
    hdr = 2 + n
  }
  return { tag, len, start: i + hdr, end: i + hdr + len }
}

function decodeOid(bytes) {
  const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40]
  let v = 0
  for (let k = 1; k < bytes.length; k++) {
    v = (v << 7) | (bytes[k] & 0x7f)
    if (!(bytes[k] & 0x80)) { parts.push(v); v = 0 }
  }
  return parts.join('.')
}

/** Signaturalgorithmus (OID + Name) aus DER-Zertifikat. */
export function signatureAlgorithm(der) {
  try {
    const cert = tlv(der, 0)
    const tbs = tlv(der, cert.start)
    const algId = tlv(der, tbs.end)
    const oid = tlv(der, algId.start)
    if (oid.tag !== 0x06) return null
    const o = decodeOid(der.subarray(oid.start, oid.end))
    return { oid: o, name: SIG_OIDS[o] ?? o }
  } catch {
    return null
  }
}

const CURVES = { prime256v1: 'P-256', secp384r1: 'P-384', secp521r1: 'P-521', secp224r1: 'P-224', prime192v1: 'P-192', secp256k1: 'secp256k1' }

/** Schlüsselinfos eines KeyObject. */
export function keyInfo(keyObject) {
  const t = keyObject.asymmetricKeyType
  const d = keyObject.asymmetricKeyDetails ?? {}
  switch (t) {
    case 'rsa': case 'rsa-pss': return { algorithm: 'RSA', key_size: d.modulusLength ?? null, curve: null }
    case 'dsa': return { algorithm: 'DSA', key_size: d.modulusLength ?? null, curve: null }
    case 'dh': return { algorithm: 'DH', key_size: d.modulusLength ?? null, curve: null }
    case 'ec': { const curve = CURVES[d.namedCurve] ?? d.namedCurve; const bits = { 'P-256': 256, 'P-384': 384, 'P-521': 521, 'P-224': 224, 'P-192': 192, secp256k1: 256 }[curve] ?? null; return { algorithm: 'ECDSA', key_size: bits, curve } }
    case 'ed25519': return { algorithm: 'EdDSA', key_size: 256, curve: 'Ed25519' }
    case 'ed448': return { algorithm: 'EdDSA', key_size: 448, curve: 'Ed448' }
    case 'x25519': return { algorithm: 'ECDH', key_size: 256, curve: 'X25519' }
    case 'x448': return { algorithm: 'ECDH', key_size: 448, curve: 'X448' }
    default: return { algorithm: t ?? null, key_size: null, curve: null }
  }
}

/**
 * Wandelt ein Zertifikat (DER-Buffer oder PEM-String) in einen crypto_assets-Datensatz um.
 * @param {Buffer|string} input
 * @param {{location: string, source: string}} meta
 */
export function certificateRecord(input, meta) {
  const cert = new X509Certificate(input)
  const der = cert.raw
  const sig = signatureAlgorithm(der)
  let k = { algorithm: null, key_size: null, curve: null }
  try { k = keyInfo(cert.publicKey) } catch { /* z. B. PQC-Schlüssel, die OpenSSL nicht kennt */ }
  const cn = /CN=([^\n,]+)/.exec(cert.subject)?.[1] ?? cert.subject.split('\n')[0]
  const fp = cert.fingerprint256.replace(/:/g, '').toLowerCase()
  const subject = cert.subject.split('\n').reverse().join(', ')
  const issuer = cert.issuer.split('\n').reverse().join(', ')
  let selfSigned = cert.subject === cert.issuer
  try { selfSigned = selfSigned && cert.verify(cert.publicKey) } catch { /* ignore */ }
  return {
    asset_type: 'certificate',
    name: `CN=${cn}`,
    cert_subject: subject, cert_issuer: issuer,
    cert_serial: cert.serialNumber.toLowerCase(), fingerprint_sha256: fp,
    not_before: new Date(cert.validFrom).toISOString(), not_after: new Date(cert.validTo).toISOString(),
    algorithm: k.algorithm, key_size: k.key_size, curve: k.curve, primitive: 'signature',
    signature_algorithm: sig?.name ?? null,
    location: meta.location, source: meta.source,
    properties: { self_signed: selfSigned, is_ca: cert.ca, san: cert.subjectAltName ?? undefined, signature_oid: sig?.oid ?? undefined },
  }
}
