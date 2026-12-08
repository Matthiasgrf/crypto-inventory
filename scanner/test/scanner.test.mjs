import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises'
import { execFileSync } from 'node:child_process'
import { generateKeyPairSync } from 'node:crypto'
import { tmpdir } from 'node:os'
import path from 'node:path'
import https from 'node:https'
import { scanDirectory } from '../lib/code-scan.mjs'
import { scanTls } from '../lib/tls-scan.mjs'

let dir
let hasOpenssl = true
let certPem, keyPem

before(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'cryptoscan-'))
  await mkdir(path.join(dir, 'src'), { recursive: true })
  await mkdir(path.join(dir, 'node_modules', 'x'), { recursive: true })
  await writeFile(path.join(dir, 'src', 'Legacy.java'), `
    import javax.crypto.Cipher;
    class Legacy {
      void a() throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        Cipher d = Cipher.getInstance("AES");
        Signature s = Signature.getInstance("SHA1withRSA");
        SSLContext ctx = SSLContext.getInstance("TLSv1");
        kpg.initialize(1024);
      }
    }`)
  await writeFile(path.join(dir, 'src', 'tool.py'), `import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nh = hashlib.sha1(b"x")\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n`)
  await writeFile(path.join(dir, 'src', 'app.ts'), `import crypto from 'node:crypto'\nconst h = crypto.createHash('sha256')\nconst c = crypto.createCipheriv('aes-128-ecb', k, null)\njwt.sign(p, s, { algorithm: 'HS256' })\n`)
  await writeFile(path.join(dir, 'main.go'), `package main\nimport "crypto/rsa"\nfunc f() { rsa.GenerateKey(rand.Reader, 1024); mlkem.GenerateKey768() }\n`)
  await writeFile(path.join(dir, 'package.json'), JSON.stringify({ dependencies: { 'crypto-js': '^3.1.9', react: '19' } }))
  await writeFile(path.join(dir, 'requirements.txt'), 'pycryptodome==3.20.0\nrequests==2.0\n')
  await writeFile(path.join(dir, 'node_modules', 'x', 'index.js'), `crypto.createHash('md5')`)
  await writeFile(path.join(dir, 'app.keystore'), Buffer.from([0xfe, 0xed, 0xfe, 0xed]))
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
  keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' })
  await writeFile(path.join(dir, 'src', 'config.properties'), `db.user=app\nsigning.key=${keyPem}\n`)
  try {
    await writeFile(path.join(dir, 'key.pem'), keyPem)
    execFileSync('openssl', ['req', '-x509', '-key', path.join(dir, 'key.pem'), '-out', path.join(dir, 'cert.pem'), '-days', '20', '-subj', '/CN=localhost', '-sha256'], { stdio: 'ignore' })
    certPem = (await import('node:fs')).readFileSync(path.join(dir, 'cert.pem'), 'utf8')
  } catch { hasOpenssl = false }
})

after(async () => { await rm(dir, { recursive: true, force: true }) })

test('Code-Scan findet Krypto-API-Aufrufe, Bibliotheken und Schlüssel', async () => {
  const recs = await scanDirectory(dir, { mode: 'code' })
  const find = (pred) => recs.find(pred)
  assert.ok(find((r) => r.algorithm === 'MD5' && r.location.startsWith('src/Legacy.java:')), 'MD5 (Java)')
  const des = find((r) => r.algorithm === '3DES')
  assert.equal(des.mode, 'CBC')
  const aesDefault = find((r) => r.algorithm === 'AES' && r.properties.api === 'Cipher')
  assert.equal(aesDefault.mode, 'ECB', 'Java-Default-Transformation AES → ECB')
  assert.ok(find((r) => r.algorithm === 'RSA' && r.primitive === 'signature' && r.properties.api === 'Signature'))
  assert.ok(find((r) => r.asset_type === 'protocol' && r.protocol_version === 'TLS 1.0'))
  assert.ok(find((r) => r.algorithm === 'RSA' && r.key_size === 1024 && r.location.startsWith('src/Legacy.java')))
  assert.ok(find((r) => r.algorithm === 'SHA-1' && r.location.startsWith('src/tool.py')))
  assert.ok(find((r) => r.algorithm === 'RSA' && r.key_size === 2048 && r.location.startsWith('src/tool.py')))
  assert.ok(find((r) => r.algorithm === 'AES' && r.mode === 'ECB' && r.location.startsWith('src/app.ts')))
  assert.ok(find((r) => r.algorithm === 'HMAC-SHA-256' && r.properties.api === 'JWT'))
  assert.ok(find((r) => r.algorithm === 'ML-KEM' && r.location.startsWith('main.go')))
  assert.ok(find((r) => r.asset_type === 'library' && r.library_name === 'crypto-js' && r.library_version === '3.1.9'))
  assert.ok(find((r) => r.asset_type === 'library' && r.library_name === 'pycryptodome'))
  assert.ok(!find((r) => r.library_name === 'react'), 'Nicht-Krypto-Abhängigkeit ignoriert')
  assert.ok(!recs.some((r) => r.location?.includes('node_modules')), 'node_modules übersprungen')
  const key = find((r) => r.asset_type === 'key' && r.location.startsWith('src/config.properties'))
  assert.equal(key.algorithm, 'RSA'); assert.equal(key.key_size, 2048); assert.equal(key.properties.hardcoded, true)
  assert.ok(find((r) => r.asset_type === 'secret' && r.properties.material_type === 'keystore'))
  if (hasOpenssl) {
    const cert = find((r) => r.asset_type === 'certificate')
    assert.equal(cert.name, 'CN=localhost')
    assert.equal(cert.signature_algorithm, 'sha256WithRSAEncryption')
    assert.equal(cert.properties.self_signed, true)
  }
})

test('Dateisystem-Modus meldet keine Code-Muster', async () => {
  const recs = await scanDirectory(dir, { mode: 'fs' })
  assert.ok(!recs.some((r) => r.asset_type === 'algorithm'))
  assert.ok(recs.some((r) => r.asset_type === 'key'))
})

test('TLS-Scan gegen lokalen Server', { skip: !hasOpenssl && 'openssl nicht verfügbar' }, async () => {
  const server = https.createServer({ key: keyPem, cert: certPem, minVersion: 'TLSv1.2' }, (_, res) => res.end('ok'))
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  const port = server.address().port
  try {
    const recs = await scanTls(`127.0.0.1:${port}`, { timeout: 3000 })
    const versions = recs.filter((r) => r.asset_type === 'protocol').map((r) => r.protocol_version).sort()
    assert.deepEqual(versions, ['TLS 1.2', 'TLS 1.3'])
    const v13 = recs.find((r) => r.protocol_version === 'TLS 1.3')
    assert.match(v13.cipher_suites[0], /^TLS_/)
    assert.ok(v13.properties.key_exchange, 'Schlüsselaustausch erkannt')
    const cert = recs.find((r) => r.asset_type === 'certificate')
    assert.equal(cert.key_size, 2048)
    assert.equal(cert.location, `127.0.0.1:${port}`)
  } finally {
    server.close()
  }
})
