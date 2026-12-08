import type { AppRole, AssetKind, CryptoAssetType, DataClassification, Environment, FindingStatus, QuantumStatus, Severity } from './types'

export const assetTypeLabel: Record<CryptoAssetType, string> = {
  algorithm: 'Algorithmus', certificate: 'Zertifikat', key: 'Schlüssel', secret: 'Secret', protocol: 'Protokoll', library: 'Bibliothek',
}
export const assetKindLabel: Record<AssetKind, string> = {
  application: 'Anwendung', host: 'Server/Host', endpoint: 'Endpunkt', repository: 'Code-Repository', database: 'Datenbank',
  hsm: 'HSM', kms: 'Cloud-KMS', container: 'Container', network_device: 'Netzwerkgerät', cloud_service: 'Cloud-Service', other: 'Sonstiges',
}
export const environmentLabel: Record<Environment, string> = { production: 'Produktion', staging: 'Staging', test: 'Test', development: 'Entwicklung' }
export const severityLabel: Record<Severity, string> = { critical: 'Kritisch', high: 'Hoch', medium: 'Mittel', low: 'Niedrig', info: 'Info' }
export const severityOrder: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
export const findingStatusLabel: Record<FindingStatus, string> = {
  open: 'Offen', in_progress: 'In Bearbeitung', accepted_risk: 'Risiko akzeptiert', resolved: 'Behoben', false_positive: 'False Positive',
}
export const quantumLabel: Record<QuantumStatus, string> = {
  quantum_safe: 'Quantensicher', hybrid: 'Hybrid (PQC)', quantum_vulnerable: 'Quantenanfällig', not_applicable: 'Klassisch unsicher / n. a.', unknown: 'Unbekannt',
}
export const lifecycleLabel: Record<string, string> = {
  plan: 'Planung', phaseIn: 'Einführung', active: 'Aktiv', phaseOut: 'Auslaufend', endOfLife: 'End of Life',
}
export const factSheetTypeLabel: Record<string, string> = { Application: 'Application', ITComponent: 'IT Component' }
export const roleLabel: Record<AppRole, string> = { owner: 'Owner', admin: 'Administrator', analyst: 'Analyst', viewer: 'Leser' }
export const classificationLabel: Record<DataClassification, string> = {
  public: 'Öffentlich', internal: 'Intern', confidential: 'Vertraulich', strictly_confidential: 'Streng vertraulich',
}
export const categoryLabel: Record<string, string> = {
  deprecated: 'Veraltet', weak: 'Schwach', quantum: 'Quantenrisiko', expiry: 'Ablauf', compliance: 'Compliance', hygiene: 'Hygiene',
}
export const scanTypeLabel: Record<string, string> = {
  cbom_import: 'CBOM-Import', tls_scan: 'TLS-Scan', code_scan: 'Code-Scan', filesystem_scan: 'Dateisystem-Scan',
  certificate_import: 'Zertifikatsimport', csv_import: 'CSV-Import', manual: 'Manuell', demo: 'Demo-Daten',
  pqc_audit_import: 'PQC-Audit (migrate-post-quantum)',
}
export const primitiveLabel: Record<string, string> = {
  signature: 'Signatur', pke: 'Public-Key-Verschlüsselung', kem: 'Key Encapsulation (KEM)', 'key-agree': 'Schlüsselvereinbarung',
  'block-cipher': 'Blockchiffre', 'stream-cipher': 'Stromchiffre', ae: 'Authentifizierte Verschlüsselung', hash: 'Hashfunktion',
  mac: 'MAC', kdf: 'Schlüsselableitung (KDF)', drbg: 'Zufallszahlengenerator', xof: 'XOF', combiner: 'Kombinierer', other: 'Sonstiges', unknown: 'Unbekannt',
}

export function fmtDate(d: string | null | undefined, withTime = false) {
  if (!d) return '–'
  const date = new Date(d)
  return withTime
    ? date.toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' })
    : date.toLocaleDateString('de-DE', { dateStyle: 'medium' })
}

export function daysUntil(d: string | null | undefined) {
  if (!d) return null
  return Math.floor((new Date(d).getTime() - Date.now()) / 86_400_000)
}

export function relTime(d: string) {
  const diff = (Date.now() - new Date(d).getTime()) / 1000
  const rtf = new Intl.RelativeTimeFormat('de', { numeric: 'auto' })
  if (diff < 60) return rtf.format(-Math.round(diff), 'second')
  if (diff < 3600) return rtf.format(-Math.round(diff / 60), 'minute')
  if (diff < 86400) return rtf.format(-Math.round(diff / 3600), 'hour')
  return rtf.format(-Math.round(diff / 86400), 'day')
}

export function errorMessage(e: unknown): string {
  if (!e) return 'Unbekannter Fehler'
  if (typeof e === 'string') return e
  const m = (e as { message?: string }).message
  return m ?? JSON.stringify(e)
}
