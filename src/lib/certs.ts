import { BasicConstraintsExtension, X509Certificate } from '@peculiar/x509'
import { parseAlgorithmName, normalizeCurve } from '../shared/algorithms.js'

export type CertRecord = Record<string, unknown> & { asset_type: 'certificate'; name: string }

const PEM_RE = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g

function sigName(alg: { name?: string; hash?: { name?: string } } | undefined): string | null {
  if (!alg?.name) return null
  const hash = alg.hash?.name?.replace('-', '') ?? ''
  if (alg.name === 'RSASSA-PKCS1-v1_5') return `${hash.toLowerCase()}WithRSAEncryption`
  if (alg.name === 'RSA-PSS') return `RSASSA-PSS (${alg.hash?.name ?? ''})`
  if (alg.name === 'ECDSA') return `ecdsa-with-${hash.toUpperCase()}`
  return alg.name
}

async function toRecord(cert: X509Certificate, location: string): Promise<CertRecord> {
  let algorithm: string | null = null
  let keySize: number | null = null
  let curve: string | null = null
  try {
    const a = cert.publicKey.algorithm as { name: string; modulusLength?: number; namedCurve?: string }
    if (a.name.startsWith('RSA')) { algorithm = 'RSA'; keySize = a.modulusLength ?? null }
    else if (a.name === 'ECDSA' || a.name === 'ECDH') { algorithm = 'ECDSA'; curve = normalizeCurve(a.namedCurve); keySize = parseAlgorithmName(curve).key_size }
    else if (a.name === 'Ed25519' || a.name === 'Ed448') { algorithm = 'EdDSA'; curve = a.name; keySize = a.name === 'Ed25519' ? 256 : 448 }
    else algorithm = a.name
  } catch {
    algorithm = 'unbekannt (nicht unterstützter Schlüsseltyp)'
  }
  if (keySize === null && algorithm === 'RSA') {
    try { keySize = (cert.publicKey.algorithm as { modulusLength?: number }).modulusLength ?? null } catch { /* ignore */ }
  }
  const bc = cert.getExtension(BasicConstraintsExtension)
  const fp = [...new Uint8Array(await cert.getThumbprint('SHA-256'))].map((b) => b.toString(16).padStart(2, '0')).join('')
  const cn = /CN=([^,]+)/.exec(cert.subject)?.[1] ?? cert.subject
  let selfSigned = cert.subject === cert.issuer
  try { selfSigned = await cert.isSelfSigned() } catch { /* ignore */ }
  return {
    asset_type: 'certificate', name: `CN=${cn}`, cert_subject: cert.subject, cert_issuer: cert.issuer,
    cert_serial: cert.serialNumber, fingerprint_sha256: fp, not_before: cert.notBefore.toISOString(), not_after: cert.notAfter.toISOString(),
    algorithm, key_size: keySize, curve, primitive: 'signature',
    signature_algorithm: sigName(cert.signatureAlgorithm as { name?: string; hash?: { name?: string } }),
    location, source: 'certificate-import',
    properties: { self_signed: selfSigned, is_ca: bc?.ca ?? false },
  }
}

/** Liest PEM (auch Bundles) oder DER und liefert Zertifikat-Datensätze. */
export async function parseCertificateFile(file: File): Promise<CertRecord[]> {
  const buf = new Uint8Array(await file.arrayBuffer())
  const text = new TextDecoder('utf-8', { fatal: false }).decode(buf)
  const pems = text.match(PEM_RE)
  const certs = pems ? pems.map((p) => new X509Certificate(p)) : [new X509Certificate(buf)]
  return Promise.all(certs.map((c, i) => toRecord(c, certs.length > 1 ? `${file.name}#${i + 1}` : file.name)))
}
