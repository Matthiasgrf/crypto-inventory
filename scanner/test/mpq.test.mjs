import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { isMpqFindings, mpqFindingsToRecords, MPQ_SOURCE } from '../../src/shared/mpq.js'
import { sanitizeRecord } from '../../src/shared/importer.js'

const fixture = JSON.parse(await readFile(new URL('./fixtures/mpq-findings.json', import.meta.url), 'utf8'))

test('isMpqFindings erkennt findings.json und keine CBOM', () => {
  assert.equal(isMpqFindings(fixture.slice(0, 5)), true)
  assert.equal(isMpqFindings({ findings: fixture.slice(0, 2) }), true)
  assert.equal(isMpqFindings({ bomFormat: 'CycloneDX', components: [] }), false)
  assert.equal(isMpqFindings([]), false)
})

test('mpqFindingsToRecords übernimmt bestätigte Befunde', () => {
  const { records, assets, warnings, stats } = mpqFindingsToRecords(fixture)
  assert.deepEqual(stats, { total: 6, confirmed: 3, needs_validation: 1, rejected: 1, skipped: 1, imported: 3 })
  assert.equal(records.length, 3)
  assert.ok(warnings.some((w) => w.includes('rejected')))
  assert.ok(warnings.some((w) => w.includes('needs_validation')))
  assert.ok(warnings.some((w) => w.includes('Pflichtfelder')))
  assert.deepEqual(assets.map((a) => [a.name, a.kind]), [['auth-service', 'repository'], ['shop-frontend', 'application']])

  const jwt = records[0]
  assert.equal(jwt.name, 'JWT access tokens signed with RS256')
  assert.equal(jwt.algorithm, 'RSA')
  assert.equal(jwt.primitive, 'signature')
  assert.equal(jwt.key_size, 2048)
  assert.equal(jwt.location, 'src/token/signer.ts:42')
  assert.equal(jwt.source, MPQ_SOURCE)
  assert.equal(jwt.asset_name, 'auth-service')
  assert.equal(jwt.external_ref, 'a1b2c3-jwt-rs256')
  const m = jwt.properties.mpq
  assert.equal(m.severity, 'high')
  assert.equal(m.verdict, 'confirmed')
  assert.equal(m.remediation_status, 'planned')
  assert.deepEqual(m.blast_radius.what_falls_next, ['api-gateway', 'billing'])
  assert.equal(m.evidence.length, 2)
  assert.match(m.remediation, /^Ziel: ML-DSA-65\. Vorgehen: PQC zusätzlich/)
  assert.match(m.remediation, /Schritte: 1\. Add ML-DSA key pair 2\. Publish both keys in JWKS/)
  assert.match(m.remediation, /Blocker: jose library lacks ML-DSA\./)
  assert.match(m.remediation, /Übergangslösung: Rotate to RSA-3072 \(Library support pending\)\./)

  const tls = records[1]
  assert.equal(tls.algorithm, 'ECDH')
  assert.equal(tls.primitive, 'key-agree')
  assert.equal(tls.protocol_version, 'TLS 1.3')
  assert.equal(tls.location, 'https://shop.example.com:443')
  assert.equal(tls.properties.mpq.severity, 'info')
  assert.equal(tls.properties.mpq.remediation_status, 'open')
  assert.equal(tls.properties.mpq.exposure.harvest_now_decrypt_later, 'yes')

  const hybrid = records[2]
  assert.equal(hybrid.primitive, 'kem')
  assert.equal(hybrid.properties.hybrid, true)
  assert.equal(hybrid.location, 'infra:mesh/tls.yaml:7')
  assert.equal(hybrid.properties.mpq.remediation_status, 'remediated')
})

test('needs_validation lässt sich zusätzlich übernehmen', () => {
  const { records, assets } = mpqFindingsToRecords(fixture, { includeNeedsValidation: true })
  assert.equal(records.length, 4)
  const v = records.find((r) => r.external_ref === 'g7-maybe')
  assert.equal(v.properties.mpq.verdict, 'needs_validation')
  assert.equal(v.algorithm, null)
  assert.ok(assets.some((a) => a.name === 'Payments Inc.' && a.kind === 'cloud_service'))
})

test('MPQ-Datensätze passen in die Spaltenform von crypto_assets', () => {
  for (const r of mpqFindingsToRecords(fixture, { includeNeedsValidation: true }).records) {
    const row = sanitizeRecord(r)
    assert.equal(row.asset_type, 'algorithm')
    assert.equal('external_ref' in row, false)
    assert.equal('asset_name' in row, false)
    assert.equal(JSON.stringify(row.properties).includes('undefined'), false)
  }
})

test('Doppelte fingerprints und Unsinn werden abgewiesen', () => {
  assert.throws(() => mpqFindingsToRecords({ foo: 1 }), /Liste von Befunden/)
  const dup = mpqFindingsToRecords([fixture[0], fixture[0]])
  assert.equal(dup.records.length, 1)
  assert.ok(dup.warnings.some((w) => w.includes('doppelt')))
})
