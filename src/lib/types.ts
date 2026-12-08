export type AppRole = 'owner' | 'admin' | 'analyst' | 'viewer'
export type CryptoAssetType = 'algorithm' | 'certificate' | 'key' | 'secret' | 'protocol' | 'library'
export type AssetKind = 'application' | 'host' | 'endpoint' | 'repository' | 'database' | 'hsm' | 'kms' | 'container' | 'network_device' | 'cloud_service' | 'other'
export type Environment = 'production' | 'staging' | 'test' | 'development'
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'
export type FindingStatus = 'open' | 'in_progress' | 'accepted_risk' | 'resolved' | 'false_positive'
export type QuantumStatus = 'quantum_safe' | 'hybrid' | 'quantum_vulnerable' | 'not_applicable' | 'unknown'
export type DataClassification = 'public' | 'internal' | 'confidential' | 'strictly_confidential'

export interface Organization { id: string; name: string; created_at: string }
export interface Membership { org_id: string; role: AppRole; organizations: Organization }

export interface Asset {
  id: string; org_id: string; name: string; kind: AssetKind; environment: Environment
  owner: string | null; business_unit: string | null; criticality: Severity
  data_classification: DataClassification; hostname: string | null; description: string | null
  tags: string[]; created_at: string; updated_at: string
  source: 'local' | 'leanix'; external_id: string | null; external_type: 'Application' | 'ITComponent' | null
  external_url: string | null; external_data: Record<string, unknown>; lifecycle: string | null
  mastered_fields: string[]; synced_at: string | null; archived_at: string | null
}

export interface Integration {
  org_id: string; provider: 'leanix'; base_url: string; workspace: string | null
  fact_sheet_types: string[]; enabled: boolean; has_token: boolean
  last_sync_at: string | null; last_status: string | null
}

export interface SyncRun {
  id: string; org_id: string; trigger: 'manual' | 'scheduled'; triggered_by: string | null
  status: 'running' | 'completed' | 'failed'; started_at: string; finished_at: string | null
  stats: { received?: number; created?: number; updated?: number; unchanged?: number; adopted?: number; renamed?: number; archived?: number; duration_ms?: number }
  error: string | null
}

export interface CryptoAsset {
  id: string; org_id: string; asset_id: string | null; scan_id: string | null
  asset_type: CryptoAssetType; name: string; bom_ref: string | null
  algorithm: string | null; primitive: string | null; key_size: number | null; mode: string | null
  padding: string | null; curve: string | null; parameter_set: string | null; oid: string | null
  crypto_functions: string[]; classical_security_level: number | null; nist_quantum_level: number | null
  protocol_version: string | null; cipher_suites: string[]
  library_name: string | null; library_version: string | null
  cert_subject: string | null; cert_issuer: string | null; cert_serial: string | null
  signature_algorithm: string | null; fingerprint_sha256: string | null
  not_before: string | null; not_after: string | null; key_state: string | null
  location: string | null; source: string; properties: Record<string, unknown>
  quantum_status: QuantumStatus; risk_score: number
  first_seen: string; last_seen: string; created_at: string; updated_at: string
  assets?: Pick<Asset, 'id' | 'name' | 'environment' | 'kind'> | null
}

export interface PolicyCondition { field: string; op: string; value?: unknown }
export interface PolicyRule {
  id: string; org_id: string; code: string; name: string; description: string | null
  category: 'deprecated' | 'weak' | 'quantum' | 'expiry' | 'compliance' | 'hygiene'
  severity: Severity; conditions: PolicyCondition[]; remediation: string | null; reference: string | null
  enabled: boolean; is_builtin: boolean; created_at: string; updated_at: string
}

export interface Finding {
  id: string; org_id: string; crypto_asset_id: string; rule_id: string; severity: Severity
  status: FindingStatus; title: string; remediation: string | null; assignee: string | null
  due_date: string | null; notes: string | null; first_detected: string; last_detected: string
  resolved_at: string | null; updated_at: string
  /** Status laut Quelle (z. B. accepted_risk aus migrate-post-quantum) */
  source_status?: string | null
  crypto_assets?: Pick<CryptoAsset, 'id' | 'name' | 'asset_type' | 'algorithm' | 'location' | 'quantum_status'> & { assets?: Pick<Asset, 'id' | 'name' | 'environment'> | null }
  policy_rules?: Pick<PolicyRule, 'code' | 'category' | 'reference' | 'description'>
}

export interface Scan {
  id: string; org_id: string; name: string; scan_type: string; source: string | null
  status: 'running' | 'completed' | 'failed'; stats: Record<string, any>
  started_at: string; finished_at: string | null; created_by: string | null
}

export interface Member { user_id: string; email: string | null; full_name: string | null; role: AppRole; created_at: string }

export interface AuditEntry {
  id: number; org_id: string; actor: string | null; action: string; entity: string
  entity_id: string | null; summary: string | null; changes: Record<string, { from: unknown; to: unknown }> | null; created_at: string
}

export interface DashboardStats {
  total_crypto_assets: number; total_assets: number; open_findings: number; avg_risk: number
  by_type: Partial<Record<CryptoAssetType, number>>
  by_quantum: Partial<Record<QuantumStatus, number>>
  findings_by_severity: Partial<Record<Severity, number>>
  findings_by_category: Record<string, number>
  top_algorithms: { algorithm: string; count: number; quantum_status: QuantumStatus }[]
  cert_expiry: { expired: number; d30: number; d90: number; d365: number; later: number }
  protocols: Record<string, number>
  riskiest_assets: { id: string; name: string; kind: AssetKind; environment: Environment; max_risk: number; crypto_count: number; findings: number }[]
}
