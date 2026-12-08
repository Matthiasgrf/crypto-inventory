// Quellcode- und Dateisystem-Scanner: Krypto-API-Aufrufe, eingebettete Schlüssel/Zertifikate,
// Keystores und Krypto-Bibliotheken in Abhängigkeitsdateien.
import { promises as fs } from 'node:fs'
import path from 'node:path'
import { createPrivateKey } from 'node:crypto'
import { parseAlgorithmName } from '../../src/shared/algorithms.js'
import { certificateRecord, keyInfo } from './x509.mjs'

const SKIP_DIRS = new Set(['node_modules', '.git', '.hg', '.svn', 'dist', 'build', 'out', 'target', 'vendor', '.venv', 'venv', '__pycache__', '.idea', '.vscode', '.next', '.gradle', 'coverage', 'bin', 'obj'])
const CODE_EXT = new Set(['.java', '.kt', '.scala', '.groovy', '.py', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.go', '.cs', '.c', '.h', '.cc', '.cpp', '.hpp', '.php', '.rb', '.rs', '.swift', '.m', '.properties', '.yml', '.yaml', '.conf', '.cfg', '.ini', '.xml', '.json', '.env', '.toml', '.sh', '.tf'])
const CERT_EXT = new Set(['.pem', '.crt', '.cer', '.der', '.cert', '.ca-bundle'])
const KEY_EXT = new Set(['.key', '.pem', '.p8', '.pk8'])
const KEYSTORE_EXT = new Set(['.jks', '.jceks', '.keystore', '.p12', '.pfx', '.bks'])
const MAX_FILE = 2 * 1024 * 1024

const s = (re) => re // Lesbarkeit

/**
 * Muster für Krypto-API-Aufrufe. `alg` liefert aus dem Match einen Algorithmusnamen,
 * der mit parseAlgorithmName() weiter zerlegt wird. `extra` ergänzt Felder.
 */
const PATTERNS = [
  // ---------- Java / Kotlin (JCA/JCE)
  { lang: 'java', re: s(/MessageDigest\.getInstance\(\s*"([^"]+)"/g), alg: (m) => m[1], api: 'MessageDigest' },
  { lang: 'java', re: s(/Cipher\.getInstance\(\s*"([^"]+)"/g), alg: (m) => m[1].split('/')[0], extra: (m) => ({ ...javaTransformation(m[1]), name: m[1] }), api: 'Cipher' },
  { lang: 'java', re: s(/Signature\.getInstance\(\s*"([^"]+)"/g), alg: (m) => m[1], api: 'Signature' },
  { lang: 'java', re: s(/Mac\.getInstance\(\s*"Hmac([^"]+)"/g), alg: (m) => `HMAC-${m[1]}`, api: 'Mac' },
  { lang: 'java', re: s(/KeyGenerator\.getInstance\(\s*"([^"]+)"/g), alg: (m) => m[1], api: 'KeyGenerator' },
  { lang: 'java', re: s(/KeyPairGenerator\.getInstance\(\s*"([^"]+)"/g), alg: (m) => m[1], api: 'KeyPairGenerator' },
  { lang: 'java', re: s(/KeyAgreement\.getInstance\(\s*"([^"]+)"/g), alg: (m) => m[1], api: 'KeyAgreement', extra: () => ({ primitive: 'key-agree' }) },
  { lang: 'java', re: s(/SecretKeyFactory\.getInstance\(\s*"([^"]+)"/g), alg: (m) => m[1].replace(/With/i, '-'), api: 'SecretKeyFactory' },
  { lang: 'java', re: s(/SSLContext\.getInstance\(\s*"((?:TLS|SSL)v?[\d.]*)"/g), protocol: (m) => m[1], api: 'SSLContext' },
  { lang: 'java', re: s(/\.initialize\(\s*(512|768|1024|1536)\s*[,)]/g), alg: () => 'RSA', extra: (m) => ({ key_size: Number(m[1]), name: `RSA-${m[1]} (KeyPairGenerator.initialize)` }), api: 'KeyPairGenerator.initialize' },

  // ---------- Python (hashlib, cryptography, PyCryptodome, ssl)
  { lang: 'py', re: s(/hashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_256|sha3_512|blake2b|blake2s)\s*\(/g), alg: (m) => m[1].replace('_', '-'), api: 'hashlib' },
  { lang: 'py', re: s(/hashlib\.new\(\s*['"]([\w-]+)['"]/g), alg: (m) => m[1], api: 'hashlib.new' },
  { lang: 'py', re: s(/hashes\.(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_256|SHA3_512)\s*\(/g), alg: (m) => m[1].replace('_', '-'), api: 'cryptography.hashes' },
  { lang: 'py', re: s(/algorithms\.(TripleDES|Blowfish|ARC4|IDEA|CAST5|AES|ChaCha20|Camellia)\s*\(/g), alg: (m) => ({ TripleDES: '3DES', ARC4: 'RC4' })[m[1]] ?? m[1], api: 'cryptography.algorithms' },
  { lang: 'py', re: s(/modes\.(ECB|CBC|GCM|CTR|CFB|OFB|XTS)\s*\(/g), alg: () => 'AES', extra: (m) => ({ mode: m[1], name: `Blockchiffre-Modus ${m[1]}` }), api: 'cryptography.modes' },
  { lang: 'py', re: s(/rsa\.generate_private_key\([^)]*key_size\s*=\s*(\d+)/g), alg: (m) => `RSA-${m[1]}`, api: 'cryptography.rsa' },
  { lang: 'py', re: s(/ec\.(SECP192R1|SECP224R1|SECP256R1|SECP384R1|SECP521R1|SECP256K1)\s*\(/g), alg: (m) => `ECDSA-${m[1]}`, api: 'cryptography.ec' },
  { lang: 'py', re: s(/padding\.PKCS1v15\s*\(/g), alg: () => 'RSA', extra: () => ({ padding: 'PKCS1v15', primitive: 'pke', name: 'RSA PKCS#1 v1.5' }), api: 'cryptography.padding' },
  { lang: 'py', re: s(/from\s+Crypto(?:dome)?\.Cipher\s+import\s+([\w, ]+)/g), multi: (m) => m[1].split(',').map((x) => x.trim()).filter((x) => /^(DES3?|ARC4|ARC2|Blowfish|CAST|AES|ChaCha20|Salsa20)$/.test(x)).map((x) => ({ DES3: '3DES', ARC4: 'RC4', ARC2: 'RC2' })[x] ?? x), api: 'PyCryptodome' },
  { lang: 'py', re: s(/AES\.new\([^)]*AES\.MODE_(ECB|CBC|GCM|CTR|CFB|OFB|EAX|CCM)/g), alg: (m) => `AES-${m[1]}`, api: 'PyCryptodome AES' },
  { lang: 'py', re: s(/ssl\.PROTOCOL_(SSLv2|SSLv3|TLSv1(?:_1|_2)?)\b/g), protocol: (m) => m[1].replace('_', '.'), api: 'ssl' },

  // ---------- JavaScript / TypeScript (node:crypto, WebCrypto, CryptoJS, JWT)
  { lang: 'js', re: s(/createHash\(\s*['"`]([\w-]+)['"`]/g), alg: (m) => m[1], api: 'crypto.createHash' },
  { lang: 'js', re: s(/createHmac\(\s*['"`]([\w-]+)['"`]/g), alg: (m) => `HMAC-${m[1]}`, api: 'crypto.createHmac' },
  { lang: 'js', re: s(/create(?:De)?[Cc]ipher(?:iv)?\(\s*['"`]([\w-]+)['"`]/g), alg: (m) => m[1], api: 'crypto.createCipheriv' },
  { lang: 'js', re: s(/createSign\(\s*['"`]([\w-]+)['"`]/g), alg: (m) => m[1].replace(/^RSA-/i, '') + 'withRSA', api: 'crypto.createSign' },
  { lang: 'js', re: s(/generateKeyPair(?:Sync)?\(\s*['"`](rsa|ec|ed25519|x25519|dsa|dh)['"`][^)]*?(?:modulusLength\s*:\s*(\d+)|namedCurve\s*:\s*['"`]([\w-]+)['"`])?/g), alg: (m) => m[1] === 'rsa' ? `RSA${m[2] ? '-' + m[2] : ''}` : m[1] === 'ec' ? `ECDSA${m[3] ? '-' + m[3] : ''}` : m[1], api: 'crypto.generateKeyPair' },
  { lang: 'js', re: s(/CryptoJS\.(MD5|SHA1|SHA256|SHA512|SHA3|DES|TripleDES|RC4|Rabbit|AES|HmacMD5|HmacSHA1|HmacSHA256|PBKDF2)\b/g), alg: (m) => ({ TripleDES: '3DES', HmacMD5: 'HMAC-MD5', HmacSHA1: 'HMAC-SHA1', HmacSHA256: 'HMAC-SHA256' })[m[1]] ?? m[1], api: 'CryptoJS' },
  { lang: 'js', re: s(/CryptoJS\.mode\.(ECB|CBC|CTR|CFB|OFB)/g), alg: () => 'AES', extra: (m) => ({ mode: m[1], name: `AES-${m[1]} (CryptoJS)` }), api: 'CryptoJS.mode' },
  { lang: 'js', re: s(/name\s*:\s*['"`](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|AES-GCM|AES-CBC|AES-CTR|AES-KW|HMAC|Ed25519|X25519)['"`]/g), alg: (m) => m[1] === 'RSASSA-PKCS1-v1_5' ? 'SHA256withRSA' : m[1], api: 'WebCrypto' },
  { lang: 'js', re: s(/algorithms?\s*:\s*\[?\s*['"`](HS256|HS384|HS512|RS256|RS384|RS512|ES256|ES384|ES512|PS256|PS512|EdDSA|none)['"`]/g), alg: (m) => m[1] === 'none' ? 'none' : m[1].startsWith('HS') ? `HMAC-SHA${m[1].slice(2)}` : m[1], api: 'JWT' },
  { lang: 'js', re: s(/(?:secureProtocol|minVersion)\s*:\s*['"`](SSLv3_method|TLSv1_method|TLSv1_1_method|TLSv1|TLSv1\.1)['"`]/g), protocol: (m) => m[1].replace('_method', '').replace('_', '.'), api: 'tls options' },

  // ---------- Go
  { lang: 'go', re: s(/\b(md5|sha1|sha256|sha512|sha3)\.(?:New|Sum)\w*\(/g), alg: (m) => m[1], api: 'Go crypto' },
  { lang: 'go', re: s(/des\.New(TripleDES)?Cipher\(/g), alg: (m) => (m[1] ? '3DES' : 'DES'), api: 'crypto/des' },
  { lang: 'go', re: s(/rc4\.NewCipher\(/g), alg: () => 'RC4', api: 'crypto/rc4' },
  { lang: 'go', re: s(/rsa\.GenerateKey\([^,]+,\s*(\d+)\)/g), alg: (m) => `RSA-${m[1]}`, api: 'crypto/rsa' },
  { lang: 'go', re: s(/elliptic\.(P224|P256|P384|P521)\(\)/g), alg: (m) => `ECDSA-P-${m[1].slice(1)}`, api: 'crypto/elliptic' },
  { lang: 'go', re: s(/ecdh\.(X25519|P256|P384|P521)\(\)/g), alg: (m) => (m[1] === 'X25519' ? 'X25519' : `ECDH-P-${m[1].slice(1)}`), api: 'crypto/ecdh' },
  { lang: 'go', re: s(/mlkem\.GenerateKey(768|1024)\(/g), alg: (m) => `ML-KEM-${m[1]}`, api: 'crypto/mlkem' },
  { lang: 'go', re: s(/tls\.Version(SSL30|TLS10|TLS11)\b/g), protocol: (m) => ({ SSL30: 'SSLv3', TLS10: 'TLSv1', TLS11: 'TLSv1.1' })[m[1]], api: 'crypto/tls' },

  // ---------- C# / .NET
  { lang: 'cs', re: s(/\b(MD5|SHA1|DES|TripleDES|RC2|Rijndael|Aes|RSA|ECDsa|ECDiffieHellman|HMACSHA1|HMACMD5)\.Create\(\s*(\d*)\s*\)/g), alg: (m) => (({ TripleDES: '3DES', Rijndael: 'AES', Aes: 'AES', ECDsa: 'ECDSA', ECDiffieHellman: 'ECDH', HMACSHA1: 'HMAC-SHA1', HMACMD5: 'HMAC-MD5' })[m[1]] ?? m[1]) + (m[2] ? `-${m[2]}` : ''), api: '.NET Create()' },
  { lang: 'cs', re: s(/new\s+(MD5CryptoServiceProvider|SHA1Managed|SHA1CryptoServiceProvider|DESCryptoServiceProvider|TripleDESCryptoServiceProvider|RC2CryptoServiceProvider|RSACryptoServiceProvider)\(\s*(\d*)\s*\)/g), alg: (m) => ({ MD5CryptoServiceProvider: 'MD5', SHA1Managed: 'SHA-1', SHA1CryptoServiceProvider: 'SHA-1', DESCryptoServiceProvider: 'DES', TripleDESCryptoServiceProvider: '3DES', RC2CryptoServiceProvider: 'RC2', RSACryptoServiceProvider: 'RSA' })[m[1]] + (m[2] ? `-${m[2]}` : ''), api: '.NET CryptoServiceProvider' },
  { lang: 'cs', re: s(/CipherMode\.(ECB|CBC|CFB|OFB|CTS)/g), alg: () => 'AES', extra: (m) => ({ mode: m[1], name: `Blockchiffre-Modus ${m[1]} (.NET)` }), api: 'CipherMode' },
  { lang: 'cs', re: s(/SslProtocols\.(Ssl2|Ssl3|Tls|Tls11)\b/g), protocol: (m) => ({ Ssl2: 'SSLv2', Ssl3: 'SSLv3', Tls: 'TLSv1', Tls11: 'TLSv1.1' })[m[1]], api: 'SslProtocols' },

  // ---------- C / C++ (OpenSSL)
  { lang: 'c', re: s(/EVP_(md5|md4|sha1|sha224|sha256|sha384|sha512|sha3_256|des_ede3_cbc|des_ede3|des_cbc|des_ecb|rc4|rc2_cbc|bf_cbc|aes_(?:128|192|256)_(?:ecb|cbc|gcm|ctr|cfb|ofb)|chacha20_poly1305)\(\)/g), alg: (m) => m[1].replace(/_/g, '-').replace(/^des-ede3(-cbc)?$/, '3DES-CBC').replace(/^bf-cbc$/, 'Blowfish'), api: 'OpenSSL EVP' },
  { lang: 'c', re: s(/RSA_generate_key(?:_ex)?\([^,]*,\s*(\d+)/g), alg: (m) => `RSA-${m[1]}`, api: 'OpenSSL RSA' },
  { lang: 'c', re: s(/\b(MD5|SHA1)(?:_Init)?\s*\(/g), alg: (m) => m[1], api: 'OpenSSL low-level' },
  { lang: 'c', re: s(/\b(SSLv2|SSLv3|TLSv1|TLSv1_1)_(?:client_|server_)?method\(\)/g), protocol: (m) => m[1].replace('_', '.'), api: 'OpenSSL method' },

  // ---------- PHP / Ruby
  { lang: 'php', re: s(/\b(md5|sha1)\s*\(/g), alg: (m) => m[1], api: 'PHP' },
  { lang: 'php', re: s(/openssl_(?:encrypt|decrypt)\([^,]+,\s*['"]([\w-]+)['"]/g), alg: (m) => m[1], api: 'openssl_encrypt' },
  { lang: 'php', re: s(/mcrypt_\w+\(\s*MCRYPT_(\w+)/g), alg: (m) => ({ RIJNDAEL_128: 'AES-128', TRIPLEDES: '3DES', BLOWFISH: 'Blowfish' })[m[1]] ?? m[1], api: 'mcrypt (EOL)' },
  { lang: 'rb', re: s(/Digest::(MD5|SHA1|SHA256|SHA512)/g), alg: (m) => m[1], api: 'Ruby Digest' },
  { lang: 'rb', re: s(/OpenSSL::Cipher(?:::\w+)?\.new\(\s*['"]([\w-]+)['"]/g), alg: (m) => m[1], api: 'Ruby OpenSSL::Cipher' },
]

const LANG_EXT = {
  java: ['.java', '.kt', '.scala', '.groovy'], py: ['.py'], js: ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx'],
  go: ['.go'], cs: ['.cs'], c: ['.c', '.h', '.cc', '.cpp', '.hpp'], php: ['.php'], rb: ['.rb'],
}
const extLang = new Map(Object.entries(LANG_EXT).flatMap(([l, exts]) => exts.map((e) => [e, l])))

function javaTransformation(t) {
  const [alg, mode, padding] = t.split('/')
  const out = {}
  if (/^RSA$/i.test(alg)) {
    // Bei RSA ist der "Modus" in JCA bedeutungslos; relevant ist nur das Padding
    out.primitive = 'pke'
    out.padding = !padding ? 'PKCS1v15' : /OAEP/i.test(padding) ? 'OAEP' : /PKCS1/i.test(padding) ? 'PKCS1v15' : padding
    return out
  }
  if (mode) out.mode = mode.toUpperCase()
  else if (/^(AES|DES|DESede|Blowfish)$/i.test(t)) { out.mode = 'ECB'; out.padding = 'PKCS5Padding'; out.note = 'Java-Default ist ECB/PKCS5Padding' }
  if (padding && padding !== 'NoPadding') out.padding = /PKCS1/i.test(padding) ? 'PKCS1v15' : /OAEP/i.test(padding) ? 'OAEP' : padding
  return out
}

/** Krypto-Bibliotheken in Abhängigkeitsdateien. */
const LIBRARIES = [
  { file: /package\.json$/, re: /"((?:@noble\/[\w-]+)|crypto-js|node-forge|jsonwebtoken|jose|bcrypt(?:js)?|tweetnacl|libsodium-wrappers|openpgp|elliptic|node-rsa|sjcl|argon2|@peculiar\/[\w-]+|pqc-kyber|crystals-kyber)"\s*:\s*"([^"]+)"/g },
  { file: /pom\.xml$/, re: /<artifactId>(bcprov[\w-]*|bcpkix[\w-]*|bc-fips|bcpqc[\w-]*|conscrypt[\w-]*|tink|jasypt|nimbus-jose-jwt|jjwt[\w-]*|wildfly-openssl)<\/artifactId>\s*(?:<version>([^<]+)<\/version>)?/g },
  { file: /build\.gradle(\.kts)?$/, re: /['"](?:org\.bouncycastle|com\.google\.crypto\.tink|org\.conscrypt|io\.jsonwebtoken|com\.nimbusds):([\w-]+):([\w.+-]+)['"]/g },
  { file: /(requirements[\w-]*\.txt|Pipfile|pyproject\.toml)$/, re: /^\s*["']?(cryptography|pycryptodomex?|pycrypto|pyopenssl|paramiko|rsa|ecdsa|pynacl|passlib|bcrypt|liboqs-python|oqs|M2Crypto|jwcrypto|pyjwt)["']?\s*(?:[=~<>!]=?\s*["']?([\w.*]+))?/gim },
  { file: /go\.mod$/, re: /^\s*(?:require\s+)?(golang\.org\/x\/crypto|github\.com\/cloudflare\/circl|filippo\.io\/[\w-]+|github\.com\/open-quantum-safe\/liboqs-go)\s+(v[\w.+-]+)/gm },
  { file: /\.csproj$/, re: /<PackageReference\s+Include="(BouncyCastle[\w.]*|Portable\.BouncyCastle|System\.Security\.Cryptography\.[\w.]+|NSec\.Cryptography|libsodium[\w.-]*)"\s+Version="([^"]+)"/g },
  { file: /Cargo\.toml$/, re: /^\s*(ring|rustls|openssl|aes-gcm|rsa|ed25519-dalek|pqcrypto[\w-]*|ml-kem|sha1|md5)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")/gm },
  { file: /Gemfile(\.lock)?$/, re: /^\s*(?:gem\s+)?['"]?(openssl|rbnacl|bcrypt|jwt)['"]?[\s,(]+['"]?([\d.]+)?/gm },
]

const PRIVATE_KEY_RE = /-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----[\s\S]+?-----END \1-----/g
const CERT_RE = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g

async function* walk(dir, root) {
  let entries
  try { entries = await fs.readdir(dir, { withFileTypes: true }) } catch { return }
  for (const e of entries) {
    const p = path.join(dir, e.name)
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name) && !e.name.startsWith('.')) yield* walk(p, root)
    } else if (e.isFile() || e.isSymbolicLink()) {
      yield p
    }
  }
}

/** Vereinheitlicht Protokollangaben: TLSv1 → "TLS 1.0", TLSv1.2 → "TLS 1.2", SSLv3 → "SSLv3". */
export function protocolLabel(v) {
  const t = String(v).trim()
  if (/^SSL/i.test(t)) return 'SSLv' + t.replace(/^SSL\s*v?/i, '')
  const n = t.replace(/^TLS\s*v?/i, '')
  return `TLS ${n === '' || n === '1' ? '1.0' : n}`
}

const lineOf = (text, index) => text.slice(0, index).split('\n').length

/**
 * Scannt ein Verzeichnis.
 * @param {string} root
 * @param {{ mode: 'code' | 'fs', log?: (s: string) => void }} opts
 */
export async function scanDirectory(root, opts) {
  const records = []
  const seen = new Map() // dedup gleicher Fund pro Datei
  const stats = { files: 0, matches: 0 }
  const add = (rec) => {
    const key = `${rec.asset_type}|${rec.name}|${rec.location}`
    if (seen.has(key)) return
    seen.set(key, true)
    records.push(rec)
  }

  for await (const file of walk(root, root)) {
    const rel = path.relative(root, file) || path.basename(file)
    const ext = path.extname(file).toLowerCase()
    const base = path.basename(file)
    let stat
    try { stat = await fs.stat(file) } catch { continue }
    if (stat.size > MAX_FILE) continue

    // Native Bibliotheken (Dateisystem-Modus)
    const so = /^lib(ssl|crypto)\.so\.([\d.]+[a-z]?)$/.exec(base) ?? /^lib(ssl|crypto)-([\d_]+)(?:-x64)?\.dll$/.exec(base)
    if (so) {
      add({ asset_type: 'library', name: `OpenSSL ${so[2].replace(/_/g, '.')}`, library_name: 'openssl', library_version: so[2].replace(/_/g, '.'), location: rel, source: 'fs-scan' })
      continue
    }

    if (KEYSTORE_EXT.has(ext)) {
      add({ asset_type: 'secret', name: `Keystore ${base}`, location: rel, source: `${opts.mode}-scan`,
        properties: { material_type: 'keystore', format: ext.slice(1).toUpperCase(), hardcoded: opts.mode === 'code' } })
      continue
    }

    const relevant = CODE_EXT.has(ext) || CERT_EXT.has(ext) || KEY_EXT.has(ext) || LIBRARIES.some((l) => l.file.test(base)) || /^(Pipfile|Gemfile|Dockerfile)$/.test(base)
    if (!relevant) continue
    stats.files++

    const buf = await fs.readFile(file)
    // DER-Zertifikate
    if ((ext === '.der' || ext === '.cer' || ext === '.crt') && buf[0] === 0x30) {
      try { add(certificateRecord(buf, { location: rel, source: `${opts.mode}-scan` })); continue } catch { /* evtl. PEM */ }
    }
    if (buf.includes(0)) continue // Binärdatei
    const text = buf.toString('utf8')

    // Eingebettete Zertifikate
    let i = 0
    for (const m of text.matchAll(CERT_RE)) {
      try { add(certificateRecord(m[0], { location: `${rel}:${lineOf(text, m.index)}${i ? '#' + (i + 1) : ''}`, source: `${opts.mode}-scan` })) } catch { /* ignore */ }
      i++
    }
    // Private Schlüssel
    for (const m of text.matchAll(PRIVATE_KEY_RE)) {
      const encrypted = m[1].startsWith('ENCRYPTED')
      let info = { algorithm: m[1].startsWith('RSA') ? 'RSA' : m[1].startsWith('EC') ? 'ECDSA' : m[1].startsWith('DSA') ? 'DSA' : null, key_size: null, curve: null }
      if (!encrypted) { try { info = keyInfo(createPrivateKey(m[0])) } catch { /* OpenSSH o. Ä. */ } }
      const isSource = extLang.has(ext) || ['.properties', '.yml', '.yaml', '.json', '.env', '.xml', '.conf', '.toml', '.tf'].includes(ext)
      add({
        asset_type: 'key', name: `Privater Schlüssel ${info.algorithm ?? ''}${info.key_size ? '-' + info.key_size : ''} (${base})`.replace('  ', ' '),
        algorithm: info.algorithm, key_size: info.key_size, curve: info.curve, primitive: 'signature', key_state: 'active',
        location: `${rel}:${lineOf(text, m.index)}`, source: `${opts.mode}-scan`,
        properties: { material_type: 'private-key', encrypted, hardcoded: opts.mode === 'code' || isSource, pem_type: m[1] },
      })
    }

    // Abhängigkeiten
    for (const lib of LIBRARIES) {
      if (!lib.file.test(base)) continue
      for (const m of text.matchAll(lib.re)) {
        const version = (m[2] ?? m[3] ?? '').replace(/^[\^~>=v\s]+/, '') || null
        add({ asset_type: 'library', name: `${m[1]}${version ? ' ' + version : ''}`, library_name: m[1], library_version: version,
          location: `${rel}:${lineOf(text, m.index)}`, source: `${opts.mode}-scan`, properties: { manifest: base } })
      }
    }

    // Krypto-API-Aufrufe (nur Code-Modus)
    if (opts.mode !== 'code') continue
    const lang = extLang.get(ext)
    if (!lang) continue
    for (const p of PATTERNS) {
      if (p.lang !== lang) continue
      for (const m of text.matchAll(p.re)) {
        stats.matches++
        const loc = `${rel}:${lineOf(text, m.index)}`
        const snippet = text.slice(m.index, m.index + m[0].length).slice(0, 160)
        if (p.protocol) {
          add({ asset_type: 'protocol', name: `${protocolLabel(p.protocol(m))} (Code-Konfiguration)`, protocol_version: protocolLabel(p.protocol(m)),
            location: loc, source: 'code-scan', properties: { language: lang, api: p.api, snippet } })
          continue
        }
        const names = p.multi ? p.multi(m) : [p.alg(m)]
        for (const n of names) {
          if (!n) continue
          const parsed = parseAlgorithmName(n)
          const extra = p.extra?.(m) ?? {}
          add({
            asset_type: 'algorithm',
            name: extra.name ?? n,
            algorithm: parsed.algorithm ?? n, primitive: extra.primitive ?? parsed.primitive, key_size: extra.key_size ?? parsed.key_size,
            mode: extra.mode ?? parsed.mode, padding: extra.padding ?? parsed.padding, curve: parsed.curve, parameter_set: parsed.parameter_set,
            location: loc, source: 'code-scan',
            properties: { language: lang, api: p.api, snippet, ...(extra.note ? { note: extra.note } : {}) },
          })
        }
      }
    }
  }
  opts.log?.(`  ${stats.files} Dateien analysiert, ${records.length} Funde`)
  return records
}

