/** Minimaler CSV-Parser (Trennzeichen ; oder , automatisch, Anführungszeichen). */
export function parseCsv(text: string): Record<string, string>[] {
  const firstLine = text.split(/\r?\n/, 1)[0] ?? ''
  const delim = (firstLine.match(/;/g)?.length ?? 0) >= (firstLine.match(/,/g)?.length ?? 0) ? ';' : ','
  const rows: string[][] = []
  let row: string[] = [], field = '', quoted = false
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { field += '"'; i++ }
      else if (c === '"') quoted = false
      else field += c
    } else if (c === '"') quoted = true
    else if (c === delim) { row.push(field); field = '' }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++
      row.push(field); rows.push(row); row = []; field = ''
    } else field += c
  }
  if (field || row.length) { row.push(field); rows.push(row) }
  const [header, ...data] = rows.filter((r) => r.some((v) => v.trim() !== ''))
  if (!header) return []
  const keys = header.map((h) => h.trim().toLowerCase())
  return data.map((r) => Object.fromEntries(keys.map((k, i) => [k, (r[i] ?? '').trim()])))
}

export const CSV_TEMPLATE = [
  'asset_type;name;asset_name;algorithm;primitive;key_size;mode;curve;protocol_version;cipher_suites;library_name;library_version;cert_subject;cert_issuer;signature_algorithm;not_before;not_after;key_state;location',
  'algorithm;AES-256-GCM;Kunden-API;AES;ae;256;GCM;;;;;;;;;;;;src/crypto.ts:12',
  'certificate;CN=www.example.com;Webshop;RSA;signature;2048;;;;;;;CN=www.example.com;CN=Example CA;sha256WithRSAEncryption;2026-01-01;2026-12-31;;www.example.com:443',
  'protocol;TLS 1.2 @ www.example.com;Webshop;;;;;;TLS 1.2;TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256|TLS_RSA_WITH_AES_128_CBC_SHA;;;;;;;;;www.example.com:443',
  'key;alias/backup;AWS KMS;RSA;pke;3072;;;;;;;;;;2024-05-01;;active;arn:aws:kms:…',
  'library;OpenSSL;ERP;;;;;;;;openssl;1.1.1w;;;;;;;/usr/lib/libssl.so',
].join('\n')

/** Wandelt CSV-Zeilen in Krypto-Datensätze um. */
export function csvToRecords(rows: Record<string, string>[]) {
  return rows.map((r) => ({
    asset_type: r.asset_type || 'algorithm', name: r.name, asset_name: r.asset_name || null,
    algorithm: r.algorithm || null, primitive: r.primitive || null, key_size: r.key_size ? Number(r.key_size) : null,
    mode: r.mode || null, curve: r.curve || null, padding: r.padding || null, parameter_set: r.parameter_set || null,
    protocol_version: r.protocol_version || null, cipher_suites: r.cipher_suites ? r.cipher_suites.split('|').map((s) => s.trim()).filter(Boolean) : [],
    library_name: r.library_name || null, library_version: r.library_version || null,
    cert_subject: r.cert_subject || null, cert_issuer: r.cert_issuer || null, signature_algorithm: r.signature_algorithm || null,
    not_before: r.not_before ? new Date(r.not_before).toISOString() : null, not_after: r.not_after ? new Date(r.not_after).toISOString() : null,
    key_state: r.key_state || null, location: r.location || null, source: 'csv-import',
  }))
}
