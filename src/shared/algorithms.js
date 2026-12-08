// @ts-check
/**
 * Wissensbasis zu kryptografischen Algorithmen.
 * Wird von der Web-App und vom CLI-Scanner (Node) gemeinsam genutzt – daher
 * plain JavaScript ohne Abhängigkeiten.
 */

/** @typedef {{algorithm: string|null, primitive: string|null, key_size: number|null, mode: string|null, padding: string|null, curve: string|null, parameter_set: string|null}} ParsedAlgorithm */

const CURVE_BITS = /** @type {Record<string, number>} */ ({
  'P-192': 192, 'P-224': 224, 'P-256': 256, 'P-384': 384, 'P-521': 521,
  'secp192r1': 192, 'secp224r1': 224, 'secp256r1': 256, 'secp384r1': 384, 'secp521r1': 521,
  'prime192v1': 192, 'prime256v1': 256, 'secp256k1': 256,
  'brainpoolP256r1': 256, 'brainpoolP384r1': 384, 'brainpoolP512r1': 512,
  'Ed25519': 256, 'Ed448': 448, 'X25519': 256, 'X448': 448,
})

/** Normalisiert Kurvennamen (prime256v1 → P-256 usw.). */
export function normalizeCurve(/** @type {string|null|undefined} */ c) {
  if (!c) return null
  const s = String(c).trim()
  const l = s.toLowerCase().replace(/[_\s]/g, '')
  if (/^(p-?256|secp256r1|prime256v1|nistp256)$/.test(l)) return 'P-256'
  if (/^(p-?384|secp384r1|nistp384)$/.test(l)) return 'P-384'
  if (/^(p-?521|secp521r1|nistp521)$/.test(l)) return 'P-521'
  if (/^(p-?224|secp224r1|nistp224)$/.test(l)) return 'P-224'
  if (/^(p-?192|secp192r1|prime192v1|nistp192)$/.test(l)) return 'P-192'
  if (l === 'ed25519') return 'Ed25519'
  if (l === 'ed448') return 'Ed448'
  if (l === 'x25519' || l === 'curve25519') return 'X25519'
  if (l === 'x448') return 'X448'
  return s
}

export function curveBits(/** @type {string|null} */ c) {
  if (!c) return null
  return CURVE_BITS[c] ?? CURVE_BITS[normalizeCurve(c) ?? ''] ?? null
}

const HASHES = [
  [/^MD2$/, 'MD2'], [/^MD4$/, 'MD4'], [/^MD5$/, 'MD5'],
  [/^SHA-?1$|^SHA$/, 'SHA-1'], [/^SHA-?224$/, 'SHA-224'], [/^SHA-?(2-)?256$/, 'SHA-256'],
  [/^SHA-?(2-)?384$/, 'SHA-384'], [/^SHA-?(2-)?512(\/256)?$/, 'SHA-512'],
  [/^SHA3-?224$/, 'SHA3-224'], [/^SHA3-?256$/, 'SHA3-256'], [/^SHA3-?384$/, 'SHA3-384'], [/^SHA3-?512$/, 'SHA3-512'],
  [/^SHAKE-?128$/, 'SHAKE128'], [/^SHAKE-?256$/, 'SHAKE256'],
  [/^BLAKE2B(-?512)?$/, 'BLAKE2B'], [/^BLAKE2S(-?256)?$/, 'BLAKE2S'], [/^BLAKE3$/, 'BLAKE3'],
  [/^RIPEMD-?160$/, 'RIPEMD-160'], [/^SM3$/, 'SM3'],
]

/**
 * Zerlegt einen Algorithmus-Bezeichner (z. B. "AES-256-GCM", "SHA256withRSA",
 * "ecdsa-with-SHA384", "ML-KEM-768", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
 * in strukturierte Eigenschaften.
 * @param {string|null|undefined} input
 * @returns {ParsedAlgorithm}
 */
export function parseAlgorithmName(input) {
  /** @type {ParsedAlgorithm} */
  const r = { algorithm: null, primitive: null, key_size: null, mode: null, padding: null, curve: null, parameter_set: null }
  if (!input) return r
  const raw = String(input).trim()
  const u = raw.toUpperCase().replace(/[_\s]+/g, '-')
  let m

  // Hybride KEMs (TLS-Gruppen)
  if ((m = u.match(/^(X25519|X448|SECP256R1|SECP384R1|P-?256|P-?384)-?(MLKEM|ML-KEM|KYBER)-?(512|768|1024)$/))) {
    return { ...r, algorithm: raw.replace(/[-_\s]/g, ''), primitive: 'kem', parameter_set: m[3] }
  }
  // PQC
  if ((m = u.match(/^(ML-?KEM|KYBER)-?(512|768|1024)?$/))) return { ...r, algorithm: 'ML-KEM', primitive: 'kem', parameter_set: m[2] ?? null }
  if ((m = u.match(/^(ML-?DSA|DILITHIUM)-?(44|65|87|2|3|5)?$/))) return { ...r, algorithm: 'ML-DSA', primitive: 'signature', parameter_set: m[2] ?? null }
  if ((m = u.match(/^(SLH-?DSA|SPHINCS\+?)-?(.*)$/))) return { ...r, algorithm: 'SLH-DSA', primitive: 'signature', parameter_set: m[2] || null }
  if ((m = u.match(/^(FN-?DSA|FALCON)-?(512|1024)?$/))) return { ...r, algorithm: 'FN-DSA', primitive: 'signature', parameter_set: m[2] ?? null }
  if (/^(XMSS|XMSSMT|LMS|HSS)/.test(u)) return { ...r, algorithm: u.startsWith('XMSS') ? 'XMSS' : 'LMS', primitive: 'signature' }

  // HMAC
  if ((m = u.match(/^HMAC-?(.+)$/)) || (m = u.match(/^(.+)-?HMAC$/))) {
    const h = parseAlgorithmName(m[1])
    return { ...r, algorithm: h.algorithm ? `HMAC-${h.algorithm}` : 'HMAC', primitive: 'mac' }
  }
  // KDFs / Passwort-Hashing
  if (/^PBKDF2/.test(u)) return { ...r, algorithm: 'PBKDF2', primitive: 'kdf' }
  if (/^HKDF/.test(u)) return { ...r, algorithm: 'HKDF', primitive: 'kdf' }
  if (/^ARGON2/.test(u)) return { ...r, algorithm: 'ARGON2', primitive: 'kdf' }
  if (/^SCRYPT/.test(u)) return { ...r, algorithm: 'SCRYPT', primitive: 'kdf' }
  if (/^BCRYPT/.test(u)) return { ...r, algorithm: 'BCRYPT', primitive: 'kdf' }

  // Signatur mit Hash: SHA256withRSA, sha256WithRSAEncryption, ecdsa-with-SHA256, RSASSA-PSS
  if ((m = u.match(/^(SHA-?\d+|SHA3-\d+|MD5|MD2|SHA1?)-?WITH-?(RSA|ECDSA|DSA)(ENCRYPTION)?(-?\/?PSS)?/))) {
    const h = parseAlgorithmName(m[1]).algorithm
    const alg = m[2] === 'RSA' ? 'RSA' : m[2]
    return { ...r, algorithm: alg, primitive: 'signature', padding: m[4] ? 'PSS' : (alg === 'RSA' ? 'PKCS1v15' : null), parameter_set: h }
  }
  if ((m = u.match(/^ECDSA-?WITH-?(SHA-?\d+|SHA3-\d+|SHA1)/))) {
    return { ...r, algorithm: 'ECDSA', primitive: 'signature', parameter_set: parseAlgorithmName(m[1]).algorithm }
  }
  if (/^(RSASSA-PSS|RSA-PSS|PS(256|384|512))$/.test(u)) return { ...r, algorithm: 'RSA', primitive: 'signature', padding: 'PSS' }
  if (/^RS(256|384|512)$/.test(u)) return { ...r, algorithm: 'RSA', primitive: 'signature', padding: 'PKCS1v15' }
  if ((m = u.match(/^ES(256|384|512)$/))) return { ...r, algorithm: 'ECDSA', primitive: 'signature', curve: m[1] === '512' ? 'P-521' : `P-${m[1]}`, key_size: m[1] === '512' ? 521 : Number(m[1]) }
  if (/^RSAES-OAEP|^RSA-OAEP/.test(u)) return { ...r, algorithm: 'RSA', primitive: 'pke', padding: 'OAEP' }

  // RSA
  if ((m = u.match(/^RSA(ENCRYPTION)?(-?(\d{3,5}))?(-(OAEP|PKCS1(V1[._]?5)?|PSS))?$/))) {
    const pad = m[5] ? (m[5].startsWith('PKCS1') ? 'PKCS1v15' : m[5]) : null
    return { ...r, algorithm: 'RSA', primitive: pad === 'PSS' ? 'signature' : pad ? 'pke' : null, key_size: m[3] ? Number(m[3]) : null, padding: pad }
  }
  // DSA / DH
  if ((m = u.match(/^DSA(-?(\d{3,5}))?$/))) return { ...r, algorithm: 'DSA', primitive: 'signature', key_size: m[2] ? Number(m[2]) : null }
  if ((m = u.match(/^(FF)?DHE?(-?(\d{3,5}))?$|^DIFFIE-?HELLMAN(-?(\d{3,5}))?$|^FFDHE(\d{4})$/))) {
    const size = m[3] || m[5] || m[6]
    return { ...r, algorithm: 'DH', primitive: 'key-agree', key_size: size ? Number(size) : null }
  }
  // EC
  if ((m = u.match(/^(ECDSA|ECDH|ECDHE|EC)-?(P-?\d{3}|SECP\d{3}[RK]1|PRIME\d{3}V1|BRAINPOOLP\d{3}R1)?(-?(SHA-?\d+))?$/))) {
    const curve = m[2] ? normalizeCurve(m[2].toLowerCase().startsWith('brainpool') ? 'brainpoolP' + m[2].slice(10, 13) + 'r1' : m[2]) : null
    const alg = m[1] === 'ECDHE' ? 'ECDH' : m[1] === 'EC' ? 'ECDSA' : m[1]
    return { ...r, algorithm: alg, primitive: alg === 'ECDH' ? 'key-agree' : 'signature', curve, key_size: curveBits(curve) }
  }
  if (/^(ED25519|ED448|EDDSA)$/.test(u)) {
    const curve = u === 'ED448' ? 'Ed448' : 'Ed25519'
    return { ...r, algorithm: 'EdDSA', primitive: 'signature', curve, key_size: curveBits(curve) }
  }
  if (/^(X25519|X448|CURVE25519)$/.test(u)) {
    const curve = u === 'X448' ? 'X448' : 'X25519'
    return { ...r, algorithm: 'ECDH', primitive: 'key-agree', curve, key_size: curveBits(curve) }
  }
  if ((m = u.match(/^(P-?\d{3}|SECP\d{3}[RK]1|PRIME\d{3}V1)$/))) {
    const curve = normalizeCurve(m[1])
    return { ...r, algorithm: 'ECDSA', primitive: 'signature', curve, key_size: curveBits(curve) }
  }

  // Symmetrisch
  if ((m = u.match(/^AES-?(128|192|256)?(-?(GCM|CBC|ECB|CTR|CCM|CFB\d*|OFB|XTS|KW|KWP|SIV|GCM-SIV|OCB))?(-?(NOPADDING|PKCS5PADDING|PKCS7PADDING|PKCS7|PKCS5))?$/))
      || (m = u.match(/^AES\/(ECB|CBC|GCM|CTR|CFB|OFB)\/?(.*)$/))) {
    if (u.startsWith('AES/')) {
      return { ...r, algorithm: 'AES', primitive: /GCM/.test(m[1]) ? 'ae' : 'block-cipher', mode: m[1], padding: m[2] || null }
    }
    const mode = m[3] ?? null
    return { ...r, algorithm: 'AES', primitive: mode && /GCM|CCM|SIV|OCB/.test(mode) ? 'ae' : 'block-cipher', key_size: m[1] ? Number(m[1]) : null, mode, padding: m[5] ?? null }
  }
  if ((m = u.match(/^(3DES|DESEDE|TRIPLEDES|TDEA|DES-EDE3?)(-?(CBC|ECB))?$|^DESEDE\/(ECB|CBC)/))) {
    return { ...r, algorithm: '3DES', primitive: 'block-cipher', key_size: 168, mode: m[3] ?? m[4] ?? null }
  }
  if ((m = u.match(/^DES(-?(CBC|ECB))?$|^DES\/(ECB|CBC)/))) return { ...r, algorithm: 'DES', primitive: 'block-cipher', key_size: 56, mode: m[2] ?? m[3] ?? null }
  if ((m = u.match(/^(RC4|ARCFOUR)(-?(\d+))?$/))) return { ...r, algorithm: 'RC4', primitive: 'stream-cipher', key_size: m[3] ? Number(m[3]) : null }
  if (/^RC2/.test(u)) return { ...r, algorithm: 'RC2', primitive: 'block-cipher' }
  if (/^BLOWFISH|^BF-/.test(u)) return { ...r, algorithm: 'Blowfish', primitive: 'block-cipher' }
  if (/^IDEA/.test(u)) return { ...r, algorithm: 'IDEA', primitive: 'block-cipher', key_size: 128 }
  if (/^CHACHA20(-?POLY1305)?$/.test(u)) return { ...r, algorithm: 'ChaCha20', primitive: u.includes('POLY') ? 'ae' : 'stream-cipher', key_size: 256 }
  if ((m = u.match(/^CAMELLIA-?(128|192|256)?(-?(GCM|CBC))?$/))) return { ...r, algorithm: 'CAMELLIA', primitive: 'block-cipher', key_size: m[1] ? Number(m[1]) : null, mode: m[3] ?? null }

  // Hashes
  for (const [re, name] of HASHES) {
    if (/** @type {RegExp} */ (re).test(u)) return { ...r, algorithm: /** @type {string} */ (name), primitive: 'hash' }
  }

  return { ...r, algorithm: raw }
}

/**
 * Zerlegt eine TLS-Cipher-Suite (IANA-Name) in ihre Bestandteile.
 * @param {string} suite
 */
export function parseCipherSuite(suite) {
  const s = suite.toUpperCase()
  const out = { kex: /** @type {string|null} */ (null), auth: /** @type {string|null} */ (null), cipher: /** @type {string|null} */ (null), mac: /** @type {string|null} */ (null) }
  let m
  if ((m = s.match(/^TLS_(AES_\d+_GCM|AES_\d+_CCM(_8)?|CHACHA20_POLY1305)_(SHA\d+)$/))) {
    out.cipher = m[1].replace(/_/g, '-'); out.mac = m[3]; return out
  }
  if ((m = s.match(/^(?:TLS|SSL)_(.+?)_WITH_(.+?)_(SHA\d*|MD5|NULL)$/))) {
    const kx = m[1].split('_')
    out.kex = kx[0]; out.auth = kx[1] ?? kx[0]
    out.cipher = m[2].replace(/_/g, '-'); out.mac = m[3]
  }
  return out
}

/**
 * Empfehlung für die Migration auf quantensichere bzw. moderne Kryptografie.
 * @param {{asset_type?: string, algorithm?: string|null, primitive?: string|null, key_size?: number|null, protocol_version?: string|null, library_name?: string|null}} a
 * @returns {{target: string, note: string}|null}
 */
export function migrationRecommendation(a) {
  const alg = (a.algorithm ?? '').toUpperCase()
  const prim = a.primitive ?? ''
  if (a.asset_type === 'protocol') {
    const v = (a.protocol_version ?? '').toUpperCase()
    if (v.includes('SSH')) return { target: 'mlkem768x25519-sha256 / sntrup761x25519-sha512', note: 'Hybriden PQC-Schlüsseltausch in OpenSSH (≥ 9.9) aktivieren.' }
    if (v.includes('IKE') || v.includes('IPSEC')) return { target: 'IKEv2 mit ML-KEM (RFC 9370)', note: 'Zusätzlichen ML-KEM-Schlüsseltausch über IKE_INTERMEDIATE konfigurieren.' }
    return { target: 'TLS 1.3 + X25519MLKEM768', note: 'TLS 1.3 erzwingen und die hybride Gruppe X25519MLKEM768 bevorzugen (OpenSSL ≥ 3.5, BoringSSL, Go ≥ 1.24).' }
  }
  if (a.asset_type === 'library') {
    const n = (a.library_name ?? '').toLowerCase()
    if (n.includes('openssl')) return { target: 'OpenSSL 3.5 LTS', note: 'Bringt ML-KEM, ML-DSA und SLH-DSA nativ mit.' }
    if (n.includes('bouncy')) return { target: 'Bouncy Castle ≥ 1.79', note: 'Enthält die finalen FIPS-203/204/205-Verfahren.' }
    if (n.includes('golang') || n === 'go') return { target: 'Go ≥ 1.24 (crypto/mlkem)', note: 'Hybrides X25519MLKEM768 ist Standard in crypto/tls.' }
    if (n.includes('java') || n.includes('jdk')) return { target: 'JDK ≥ 24', note: 'ML-KEM (JEP 496) und ML-DSA (JEP 497) verfügbar.' }
    return { target: 'PQC-fähige Version', note: 'Hersteller-Roadmap für FIPS 203/204/205 prüfen.' }
  }
  if (/^(MD2|MD4|MD5|SHA-1)$/.test(alg)) return { target: 'SHA-256 / SHA3-256', note: 'Gebrochene Hashfunktion ersetzen.' }
  if (/^(DES|3DES|RC2|RC4|BLOWFISH|IDEA)$/.test(alg)) return { target: 'AES-256-GCM', note: 'Veraltete Chiffre ersetzen.' }
  if (alg === 'AES' && (a.key_size ?? 256) < 256) return { target: 'AES-256', note: 'Für langfristige Vertraulichkeit (CNSA 2.0) auf 256 Bit erhöhen.' }
  if (/^(RSA|DSA|ECDSA|EDDSA)$/.test(alg) && (prim === 'signature' || alg !== 'RSA' || a.asset_type === 'certificate')) {
    return { target: 'ML-DSA-65 (FIPS 204)', note: 'Für Firmware/Code-Signing mit langer Laufzeit alternativ SLH-DSA oder LMS/XMSS; für Zertifikate Composite-/Hybrid-Zertifikate prüfen.' }
  }
  if (/^(RSA|DH|ECDH|ELGAMAL|ECIES)$/.test(alg)) {
    return { target: 'ML-KEM-768 (FIPS 203), hybrid mit X25519', note: 'Schlüsselvereinbarung/-transport auf hybriden KEM umstellen – priorisiert wegen Harvest-now-decrypt-later.' }
  }
  return null
}

/** Ableitung der Krypto-Funktionen aus dem Primitiv (CycloneDX cryptoFunctions). */
export function defaultFunctions(/** @type {string|null} */ primitive) {
  switch (primitive) {
    case 'signature': return ['sign', 'verify']
    case 'kem': return ['keygen', 'encapsulate', 'decapsulate']
    case 'key-agree': return ['keygen', 'keyderive']
    case 'pke': return ['encrypt', 'decrypt']
    case 'block-cipher': case 'stream-cipher': case 'ae': return ['encrypt', 'decrypt']
    case 'hash': return ['digest']
    case 'mac': return ['tag']
    case 'kdf': return ['keyderive']
    default: return []
  }
}
