import { test } from 'node:test'
import assert from 'node:assert/strict'
import { parseAlgorithmName, migrationRecommendation } from '../../src/shared/algorithms.js'
import { cbomToRecords, recordsToCbom } from '../../src/shared/cbom.js'
import { sanitizeRecord } from '../../src/shared/importer.js'

test('parseAlgorithmName erkennt gängige Bezeichner', () => {
  const cases = {
    'AES-256-GCM': { algorithm: 'AES', key_size: 256, mode: 'GCM', primitive: 'ae' },
    'AES/ECB/PKCS5Padding': { algorithm: 'AES', mode: 'ECB', primitive: 'block-cipher' },
    'aes-128-cbc': { algorithm: 'AES', key_size: 128, mode: 'CBC' },
    'RSA-2048': { algorithm: 'RSA', key_size: 2048 },
    'SHA256withRSA': { algorithm: 'RSA', primitive: 'signature', parameter_set: 'SHA-256' },
    'sha1WithRSAEncryption': { algorithm: 'RSA', primitive: 'signature', parameter_set: 'SHA-1' },
    'ecdsa-with-SHA384': { algorithm: 'ECDSA', primitive: 'signature' },
    'ECDSA-P-256': { algorithm: 'ECDSA', curve: 'P-256', key_size: 256 },
    'ECDSA-SECP384R1': { algorithm: 'ECDSA', curve: 'P-384', key_size: 384 },
    'Ed25519': { algorithm: 'EdDSA', curve: 'Ed25519' },
    'X25519': { algorithm: 'ECDH', primitive: 'key-agree' },
    'ML-KEM-768': { algorithm: 'ML-KEM', parameter_set: '768', primitive: 'kem' },
    'Kyber1024': { algorithm: 'ML-KEM', parameter_set: '1024' },
    'ML-DSA-65': { algorithm: 'ML-DSA', parameter_set: '65', primitive: 'signature' },
    'X25519MLKEM768': { algorithm: 'X25519MLKEM768', primitive: 'kem' },
    'md5': { algorithm: 'MD5', primitive: 'hash' },
    'SHA1': { algorithm: 'SHA-1', primitive: 'hash' },
    'sha3-256': { algorithm: 'SHA3-256', primitive: 'hash' },
    'des-ede3-cbc': { algorithm: '3DES', mode: 'CBC' },
    'DESede': { algorithm: '3DES' },
    'RC4': { algorithm: 'RC4', primitive: 'stream-cipher' },
    'HmacSHA1': { algorithm: 'HMAC-SHA-1', primitive: 'mac' },
    'HMAC-SHA256': { algorithm: 'HMAC-SHA-256', primitive: 'mac' },
    'PBKDF2-HMAC-SHA1': { algorithm: 'PBKDF2', primitive: 'kdf' },
    'chacha20-poly1305': { algorithm: 'ChaCha20', primitive: 'ae' },
    'DH-1024': { algorithm: 'DH', key_size: 1024 },
    'ES256': { algorithm: 'ECDSA', curve: 'P-256' },
  }
  for (const [input, expected] of Object.entries(cases)) {
    const r = parseAlgorithmName(input)
    for (const [k, v] of Object.entries(expected)) assert.equal(r[k], v, `${input}: ${k}`)
  }
})

test('migrationRecommendation liefert PQC-Ziele', () => {
  assert.match(migrationRecommendation({ asset_type: 'algorithm', algorithm: 'RSA', primitive: 'pke' }).target, /ML-KEM/)
  assert.match(migrationRecommendation({ asset_type: 'certificate', algorithm: 'ECDSA' }).target, /ML-DSA/)
  assert.match(migrationRecommendation({ asset_type: 'protocol', protocol_version: 'TLS 1.2' }).target, /X25519MLKEM768/)
  assert.equal(migrationRecommendation({ asset_type: 'algorithm', algorithm: 'ML-KEM' }), null)
})

test('CBOM-Export und -Import sind verlustarm (Roundtrip)', () => {
  const rows = [
    { asset_type: 'algorithm', name: 'AES-128-ECB', algorithm: 'AES', primitive: 'block-cipher', key_size: 128, mode: 'ECB', location: 'src/A.java:10', asset_name: 'App' },
    { asset_type: 'certificate', name: 'CN=example.com', algorithm: 'RSA', key_size: 2048, cert_subject: 'CN=example.com', cert_issuer: 'CN=CA', not_before: '2025-01-01T00:00:00.000Z', not_after: '2026-01-01T00:00:00.000Z', signature_algorithm: 'sha256WithRSAEncryption', cert_serial: 'abc', asset_name: 'App', properties: { self_signed: false } },
    { asset_type: 'key', name: 'alias/x', algorithm: 'RSA', key_size: 3072, key_state: 'active', asset_name: 'KMS' },
    { asset_type: 'protocol', name: 'TLS 1.2 @ h:443', protocol_version: 'TLS 1.2', cipher_suites: ['TLS_RSA_WITH_AES_128_CBC_SHA'], location: 'h:443', asset_name: 'App' },
    { asset_type: 'library', name: 'openssl 1.1.1', library_name: 'openssl', library_version: '1.1.1w', asset_name: 'App' },
    { asset_type: 'secret', name: 'api-key', properties: { hardcoded: true }, asset_name: 'App' },
  ]
  const bom = recordsToCbom(rows, { name: 'Test' })
  assert.equal(bom.bomFormat, 'CycloneDX')
  assert.equal(bom.specVersion, '1.6')
  const { records } = cbomToRecords(JSON.parse(JSON.stringify(bom)))
  const by = (t) => records.find((r) => r.asset_type === t && (t === 'library' || rows.some((o) => o.name === r.name)))
  assert.deepEqual([by('algorithm').algorithm, by('algorithm').key_size, by('algorithm').mode], ['AES', 128, 'ECB'])
  assert.equal(by('algorithm').asset_name, 'App')
  assert.equal(by('certificate').signature_algorithm, 'sha256WithRSAEncryption')
  assert.equal(by('certificate').algorithm, 'RSA')
  assert.equal(by('certificate').key_size, 2048)
  assert.equal(by('certificate').cert_serial, 'abc')
  assert.equal(by('key').key_size, 3072)
  assert.equal(by('protocol').protocol_version, 'TLS 1.2')
  assert.deepEqual(by('protocol').cipher_suites, ['TLS_RSA_WITH_AES_128_CBC_SHA'])
  assert.equal(by('library').library_version, '1.1.1w')
  assert.equal(by('secret').properties.hardcoded, true)
})

test('cbomToRecords liest fremde CBOMs (z. B. sonar-cryptography/cbomkit)', () => {
  const bom = {
    bomFormat: 'CycloneDX', specVersion: '1.6',
    metadata: { component: { type: 'application', name: 'shop' } },
    components: [
      { type: 'cryptographic-asset', 'bom-ref': 'a1', name: 'AES128-CBC', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'block-cipher', mode: 'cbc', parameterSetIdentifier: '128', cryptoFunctions: ['encrypt'] } }, evidence: { occurrences: [{ location: 'src/Main.java', line: 12 }] } },
      { type: 'cryptographic-asset', 'bom-ref': 'a2', name: 'RSA-2048', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'pke' } } },
      { type: 'cryptographic-asset', 'bom-ref': 'k1', name: 'key@1', cryptoProperties: { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'private-key', algorithmRef: 'a2', size: 2048 } } },
      { type: 'cryptographic-asset', name: 'tls', cryptoProperties: { assetType: 'protocol', protocolProperties: { type: 'tls', version: '1.3', cipherSuites: [{ name: 'TLS_AES_128_GCM_SHA256' }] } } },
    ],
  }
  const { records, assets } = cbomToRecords(bom)
  assert.equal(assets[0].name, 'shop')
  assert.equal(records.length, 4)
  assert.equal(records[0].location, 'src/Main.java:12')
  assert.equal(records[0].key_size, 128)
  assert.equal(records[0].mode, 'CBC')
  assert.equal(records[2].asset_type, 'key')
  assert.equal(records[2].algorithm, 'RSA')
  assert.equal(records[3].protocol_version, 'TLS 1.3')
})

test('sanitizeRecord normalisiert und validiert', () => {
  const r = sanitizeRecord({ asset_type: 'algorithm', name: 'x', key_size: '256', primitive: 'weird', key_state: 'nope', foo: 'bar' })
  assert.equal(r.key_size, 256)
  assert.equal(r.primitive, 'other')
  assert.equal(r.key_state, null)
  assert.equal(r.foo, undefined)
  assert.deepEqual(r.cipher_suites, [])
  assert.throws(() => sanitizeRecord({ asset_type: 'bogus', name: 'x' }))
})
