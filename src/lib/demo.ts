import { supabase } from './supabase'
import { importInventory } from '../shared/importer.js'

const day = 86_400_000
const at = (days: number) => new Date(Date.now() + days * day).toISOString()

type Rec = Record<string, unknown> & { asset_type: string; name: string; asset_name: string }

const assets = [
  { name: 'Online-Banking Portal', kind: 'application', environment: 'production', data_classification: 'strictly_confidential', criticality: 'critical', owner: 'Digital Channels', hostname: 'banking.example.com' },
  { name: 'Payment Gateway', kind: 'application', environment: 'production', data_classification: 'strictly_confidential', criticality: 'critical', owner: 'Payments', hostname: 'pay.example.com' },
  { name: 'Kunden-API', kind: 'endpoint', environment: 'production', data_classification: 'confidential', criticality: 'high', owner: 'Platform Team', hostname: 'api.example.com' },
  { name: 'Legacy-ERP (SAP R/3)', kind: 'application', environment: 'production', data_classification: 'confidential', criticality: 'high', owner: 'Finance IT', hostname: 'erp01.corp.local' },
  { name: 'Data Warehouse', kind: 'database', environment: 'production', data_classification: 'confidential', criticality: 'high', owner: 'Data & Analytics', hostname: 'dwh.corp.local' },
  { name: 'VPN-Gateway', kind: 'network_device', environment: 'production', data_classification: 'confidential', criticality: 'critical', owner: 'Netzwerk', hostname: 'vpn.example.com' },
  { name: 'Payment-HSM Cluster', kind: 'hsm', environment: 'production', data_classification: 'strictly_confidential', criticality: 'critical', owner: 'Security Engineering' },
  { name: 'AWS KMS (eu-central-1)', kind: 'kms', environment: 'production', data_classification: 'confidential', criticality: 'high', owner: 'Cloud Platform' },
  { name: 'mobile-app-backend (Git)', kind: 'repository', environment: 'development', data_classification: 'internal', criticality: 'medium', owner: 'Mobile Team' },
  { name: 'Intranet', kind: 'application', environment: 'production', data_classification: 'internal', criticality: 'low', owner: 'Corporate IT', hostname: 'intranet.corp.local' },
  { name: 'CI/CD Code-Signing', kind: 'cloud_service', environment: 'production', data_classification: 'confidential', criticality: 'high', owner: 'DevOps' },
  { name: 'Staging Webshop', kind: 'application', environment: 'staging', data_classification: 'internal', criticality: 'medium', owner: 'E-Commerce', hostname: 'staging.shop.example.com' },
]

function cert(asset: string, cn: string, o: { alg?: string; size?: number; curve?: string; sig?: string; from: number; to: number; issuer?: string; self?: boolean; ca?: boolean; loc?: string }): Rec {
  return {
    asset_type: 'certificate', asset_name: asset, name: `CN=${cn}`, cert_subject: `CN=${cn}, O=Example AG, C=DE`,
    cert_issuer: o.self ? `CN=${cn}, O=Example AG, C=DE` : (o.issuer ?? 'CN=Example Issuing CA 2, O=Example AG, C=DE'),
    algorithm: o.alg ?? 'RSA', key_size: o.size ?? 2048, curve: o.curve ?? null, primitive: 'signature',
    signature_algorithm: o.sig ?? 'sha256WithRSAEncryption', not_before: at(o.from), not_after: at(o.to),
    cert_serial: Math.floor(Math.random() * 1e16).toString(16), location: o.loc ?? `${cn}:443`, source: 'tls-scan',
    properties: { self_signed: Boolean(o.self), is_ca: Boolean(o.ca), san: [cn] },
  }
}

function tls(asset: string, host: string, version: string, suites: string[], extra: Record<string, unknown> = {}): Rec {
  return { asset_type: 'protocol', asset_name: asset, name: `${version} @ ${host}`, protocol_version: version, cipher_suites: suites, location: host, source: 'tls-scan', properties: extra }
}

function alg(asset: string, name: string, o: Record<string, unknown> = {}): Rec {
  return { asset_type: 'algorithm', asset_name: asset, name, source: 'code-scan', ...o }
}

function key(asset: string, name: string, o: Record<string, unknown>): Rec {
  return { asset_type: 'key', asset_name: asset, name, source: 'kms-inventory', key_state: 'active', ...o }
}

export function demoRecords(): Rec[] {
  const B = 'Online-Banking Portal', P = 'Payment Gateway', A = 'Kunden-API', E = 'Legacy-ERP (SAP R/3)', D = 'Data Warehouse'
  const V = 'VPN-Gateway', H = 'Payment-HSM Cluster', K = 'AWS KMS (eu-central-1)', M = 'mobile-app-backend (Git)', I = 'Intranet'
  const C = 'CI/CD Code-Signing', S = 'Staging Webshop'
  return [
    // --- Zertifikate
    cert(B, 'banking.example.com', { alg: 'ECDSA', size: 256, curve: 'P-256', sig: 'ecdsa-with-SHA256', from: -200, to: 165 }),
    cert(P, 'pay.example.com', { from: -380, to: 18 }),
    cert(A, 'api.example.com', { from: -300, to: 65 }),
    cert(E, 'erp01.corp.local', { size: 1024, sig: 'sha1WithRSAEncryption', from: -2900, to: -40, issuer: 'CN=Old Corp CA, O=Example AG' }),
    cert(I, 'intranet.corp.local', { from: -500, to: 600, self: true }),
    cert(V, 'vpn.example.com', { size: 3072, from: -100, to: 265 }),
    cert(S, 'staging.shop.example.com', { from: -80, to: 9 }),
    cert(C, 'Example AG Code Signing', { size: 3072, sig: 'sha384WithRSAEncryption', from: -400, to: 700, loc: 'Azure Key Vault: codesign-prod' }),
    cert(D, 'dwh.corp.local', { from: -60, to: 305 }),
    cert(B, 'Example Root CA G2', { size: 4096, sig: 'sha256WithRSAEncryption', from: -3000, to: 4000, self: true, ca: true, loc: 'Trust Store' }),
    cert(A, 'mtls-client.api.example.com', { alg: 'EdDSA', size: 256, curve: 'Ed25519', sig: 'Ed25519', from: -30, to: 60 }),
    cert(B, 'pqc-pilot.banking.example.com', { alg: 'ML-DSA', size: undefined, sig: 'ML-DSA-65', from: -10, to: 80, loc: 'pqc-pilot.banking.example.com:443' }),

    // --- Protokolle
    tls(B, 'banking.example.com:443', 'TLS 1.3', ['TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256'], { key_exchange: 'X25519MLKEM768', groups: 'X25519MLKEM768,X25519' }),
    tls(B, 'banking.example.com:443', 'TLS 1.2', ['TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384', 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256']),
    tls(P, 'pay.example.com:443', 'TLS 1.2', ['TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', 'TLS_RSA_WITH_AES_128_CBC_SHA']),
    tls(P, 'pay.example.com:443', 'TLS 1.1', ['TLS_RSA_WITH_3DES_EDE_CBC_SHA']),
    tls(A, 'api.example.com:443', 'TLS 1.3', ['TLS_AES_128_GCM_SHA256', 'TLS_AES_256_GCM_SHA384'], { key_exchange: 'X25519' }),
    tls(E, 'erp01.corp.local:8443', 'TLS 1.0', ['TLS_RSA_WITH_RC4_128_SHA', 'TLS_RSA_WITH_DES_CBC_SHA']),
    tls(E, 'erp01.corp.local:8443', 'SSLv3', ['SSL_RSA_WITH_RC4_128_MD5']),
    tls(V, 'vpn.example.com:500', 'IKEv2', ['AES-256-GCM', 'ECP-384', 'SHA-384']),
    tls(V, 'vpn.example.com:22', 'SSH 2.0', ['curve25519-sha256', 'diffie-hellman-group1-sha1', 'ssh-rsa', 'aes256-ctr', 'hmac-sha2-256']),
    tls(D, 'dwh.corp.local:5432', 'TLS 1.2', ['TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384']),
    tls(I, 'intranet.corp.local:443', 'TLS 1.2', ['TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256', 'TLS_RSA_WITH_AES_256_CBC_SHA']),

    // --- Algorithmen aus Code-Scans
    alg(M, 'MD5', { algorithm: 'MD5', primitive: 'hash', location: 'src/main/java/com/example/auth/TokenUtil.java:42', properties: { language: 'java', api: 'MessageDigest.getInstance("MD5")' } }),
    alg(M, 'SHA-1', { algorithm: 'SHA-1', primitive: 'hash', location: 'src/main/java/com/example/sync/Checksum.java:17', properties: { language: 'java' } }),
    alg(M, 'AES-128-ECB', { algorithm: 'AES', key_size: 128, mode: 'ECB', primitive: 'block-cipher', location: 'src/main/java/com/example/crypto/LocalStore.java:88', properties: { api: 'Cipher.getInstance("AES/ECB/PKCS5Padding")' } }),
    alg(M, 'AES-256-GCM', { algorithm: 'AES', key_size: 256, mode: 'GCM', primitive: 'ae', location: 'src/main/java/com/example/crypto/Vault.java:31' }),
    alg(M, 'RSA-2048-PKCS1', { algorithm: 'RSA', key_size: 2048, padding: 'PKCS1v15', primitive: 'pke', location: 'src/main/java/com/example/crypto/KeyWrap.java:54' }),
    alg(M, 'PBKDF2-HMAC-SHA1', { algorithm: 'PBKDF2', primitive: 'kdf', location: 'src/main/java/com/example/auth/PasswordHasher.java:12', properties: { iterations: 1000 } }),
    alg(A, 'ECDSA-P256', { algorithm: 'ECDSA', curve: 'P-256', key_size: 256, primitive: 'signature', location: 'services/token-service/jwt.go:27', properties: { usage: 'JWT ES256' } }),
    alg(A, 'HMAC-SHA256', { algorithm: 'HMAC-SHA-256', primitive: 'mac', location: 'services/webhooks/sign.go:15' }),
    alg(A, 'X25519', { algorithm: 'ECDH', curve: 'X25519', key_size: 256, primitive: 'key-agree', location: 'services/e2e/session.go:44' }),
    alg(A, 'ML-KEM-768', { algorithm: 'ML-KEM', parameter_set: '768', primitive: 'kem', nist_quantum_level: 3, location: 'services/e2e/pqc.go:12' }),
    alg(E, '3DES-CBC', { algorithm: '3DES', key_size: 168, mode: 'CBC', primitive: 'block-cipher', location: 'ABAP: ZFI_PAYMENT_FILE_ENCRYPT', properties: { language: 'abap' } }),
    alg(E, 'DES-ECB', { algorithm: 'DES', key_size: 56, mode: 'ECB', primitive: 'block-cipher', location: 'ABAP: ZHR_LEGACY_EXPORT' }),
    alg(D, 'AES-256-CBC', { algorithm: 'AES', key_size: 256, mode: 'CBC', primitive: 'block-cipher', location: 'TDE: tablespace dwh_core' }),
    alg(D, 'SHA-256', { algorithm: 'SHA-256', primitive: 'hash', location: 'etl/pseudonymize.py:22', properties: { language: 'python', api: 'hashlib.sha256' } }),
    alg(I, 'RC4', { algorithm: 'RC4', key_size: 128, primitive: 'stream-cipher', location: 'legacy/sso/cookie.php:71', properties: { language: 'php' } }),
    alg(B, 'Ed25519', { algorithm: 'EdDSA', curve: 'Ed25519', key_size: 256, primitive: 'signature', location: 'webauthn/verify.ts:30' }),
    alg(B, 'Argon2id', { algorithm: 'ARGON2', primitive: 'kdf', location: 'auth/passwords.ts:8' }),
    alg(C, 'ML-DSA-65', { algorithm: 'ML-DSA', parameter_set: '65', primitive: 'signature', nist_quantum_level: 3, location: 'pipelines/sign-artifacts.yml:14', properties: { status: 'Pilot' } }),
    alg(S, 'SHA-1', { algorithm: 'SHA-1', primitive: 'hash', location: 'shop/legacy/hash.js:5', properties: { language: 'javascript' } }),

    // --- Schlüssel (HSM/KMS)
    key(H, 'PIN Encryption Key (ZPK)', { algorithm: '3DES', key_size: 168, primitive: 'block-cipher', not_before: at(-1500), location: 'HSM slot 3 / label ZPK-01', properties: { material_type: 'secret-key', hsm: 'Thales payShield 10K' } }),
    key(H, 'Card Verification Key', { algorithm: 'AES', key_size: 256, primitive: 'block-cipher', not_before: at(-200), location: 'HSM slot 4 / label CVK-AES' , properties: { material_type: 'secret-key' } }),
    key(H, 'Issuer Signing Key', { algorithm: 'RSA', key_size: 2048, primitive: 'signature', not_before: at(-900), location: 'HSM slot 1 / label ISS-RSA', properties: { material_type: 'private-key' } }),
    key(K, 'alias/customer-data', { algorithm: 'AES', key_size: 256, primitive: 'ae', not_before: at(-420), location: 'arn:aws:kms:eu-central-1:111122223333:key/7c1e…', properties: { material_type: 'secret-key', rotation: 'disabled' } }),
    key(K, 'alias/jwt-signing', { algorithm: 'ECDSA', curve: 'P-256', key_size: 256, primitive: 'signature', not_before: at(-120), location: 'arn:aws:kms:eu-central-1:111122223333:key/a3f0…', properties: { material_type: 'private-key' } }),
    key(K, 'alias/legacy-backup', { algorithm: 'RSA', key_size: 1024, primitive: 'pke', not_before: at(-2100), location: 'arn:aws:kms:eu-central-1:111122223333:key/0b9d…', properties: { material_type: 'private-key' } }),
    key(M, 'Hartcodierter API-Schlüssel', { asset_type: 'secret', algorithm: 'HMAC-SHA-256', primitive: 'mac', key_state: 'active', source: 'code-scan', location: 'src/main/resources/application.properties:19', properties: { material_type: 'secret', hardcoded: true } }),
    key(M, 'debug-keystore privkey', { algorithm: 'RSA', key_size: 2048, primitive: 'signature', source: 'code-scan', location: 'app/debug.keystore', not_before: at(-700), properties: { material_type: 'private-key', hardcoded: true } }),
    key(V, 'IKE Pre-Shared Key Standort Hamburg', { asset_type: 'secret', primitive: 'other', not_before: at(-1300), location: 'vpn.example.com / tunnel HH-01', key_state: 'compromised', properties: { material_type: 'shared-secret' } }),
    key(C, 'Code-Signing-Key (RSA)', { algorithm: 'RSA', key_size: 3072, primitive: 'signature', not_before: at(-400), location: 'Azure Key Vault: codesign-prod', properties: { material_type: 'private-key' } }),

    // --- Bibliotheken
    { asset_type: 'library', asset_name: E, name: 'OpenSSL 1.0.2u', library_name: 'openssl', library_version: '1.0.2u', location: '/usr/lib64/libssl.so.1.0.0', source: 'fs-scan' },
    { asset_type: 'library', asset_name: B, name: 'OpenSSL 3.5.1', library_name: 'openssl', library_version: '3.5.1', location: 'container: banking-frontend', source: 'fs-scan' },
    { asset_type: 'library', asset_name: M, name: 'Bouncy Castle 1.70', library_name: 'bouncycastle (bcprov-jdk15on)', library_version: '1.70', location: 'pom.xml', source: 'code-scan', properties: { purl: 'pkg:maven/org.bouncycastle/bcprov-jdk15on@1.70' } },
    { asset_type: 'library', asset_name: A, name: 'Go crypto (Go 1.24)', library_name: 'golang crypto', library_version: '1.24.4', location: 'go.mod', source: 'code-scan' },
    { asset_type: 'library', asset_name: S, name: 'crypto-js 3.1.9', library_name: 'crypto-js', library_version: '3.1.9-1', location: 'package.json', source: 'code-scan', properties: { purl: 'pkg:npm/crypto-js@3.1.9-1' } },
    { asset_type: 'library', asset_name: D, name: 'pycryptodome 3.20', library_name: 'pycryptodome', library_version: '3.20.0', location: 'requirements.txt', source: 'code-scan' },
  ]
}

export async function loadDemoData(orgId: string) {
  return importInventory(supabase, {
    orgId,
    scan: { name: 'Demo-Datensatz', scan_type: 'demo', source: 'CryptoInventory Demo' },
    assets,
    records: demoRecords(),
  })
}
