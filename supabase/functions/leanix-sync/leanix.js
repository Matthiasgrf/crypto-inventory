// @ts-check
/**
 * LeanIX-Client und Mapping Factsheet → IT-Asset.
 * Reines JavaScript ohne Abhängigkeiten (nur fetch): läuft in der Edge Function (Deno)
 * und in den Node-Tests (scanner/test/leanix.test.mjs).
 */

export const SUPPORTED_TYPES = ['Application', 'ITComponent']

const PAGE_SIZE = 100

/** Felder, die bei jedem Typ aus LeanIX kommen (im Tool gesperrt) */
const BASE_MASTERED = ['name', 'kind', 'description', 'tags', 'lifecycle', 'owner']
/** zusätzlich gesperrt bei Applications */
const APP_MASTERED = ['criticality', 'business_unit']

/** @type {Record<string, 'critical' | 'high' | 'medium' | 'low'>} */
const CRITICALITY = {
  missionCritical: 'critical',
  businessCritical: 'high',
  businessOperational: 'medium',
  administrativeService: 'low',
}

const FACT_SHEET_QUERY = `
query ($type: FactSheetType!, $first: Int!, $after: String) {
  allFactSheets(factSheetType: $type, first: $first, after: $after) {
    totalCount
    pageInfo { hasNextPage endCursor }
    edges {
      node {
        id name displayName type description status
        tags { name tagGroup { name } }
        subscriptions { edges { node { type user { displayName email } } } }
        ... on Application {
          businessCriticality
          lifecycle { asString }
          relApplicationToUserGroup { edges { node { factSheet { name } } } }
        }
        ... on ITComponent {
          category
          lifecycle { asString }
        }
      }
    }
  }
}`

/**
 * Normalisiert die Instanz-Adresse (z. B. "https://eu-10.leanix.net/") und lässt nur *.leanix.net zu.
 * @param {string} url
 */
export function normalizeBaseUrl(url) {
  const u = String(url ?? '').trim().toLowerCase().replace(/\/+$/, '')
  if (!/^https:\/\/([a-z0-9-]+\.)*leanix\.net$/.test(u)) throw new Error(`Ungültige LeanIX-Adresse: ${url}`)
  return u
}

/** @param {string} jwt */
function jwtClaims(jwt) {
  try {
    const part = jwt.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')
    return JSON.parse(atob(part + '='.repeat((4 - (part.length % 4)) % 4)))
  } catch {
    return {}
  }
}

/**
 * API-Token gegen ein Access-Token tauschen.
 * @param {string} baseUrl
 * @param {string} apiToken
 * @param {typeof fetch} [fetchImpl]
 * @returns {Promise<{ accessToken: string, workspace: string | null }>}
 */
export async function getAccessToken(baseUrl, apiToken, fetchImpl = fetch) {
  const res = await fetchImpl(`${baseUrl}/services/mtm/v1/oauth2/token`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${btoa(`apitoken:${apiToken}`)}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: 'grant_type=client_credentials',
  })
  if (!res.ok) {
    throw new Error(res.status === 401 || res.status === 403
      ? 'LeanIX hat den API-Token abgelehnt (abgelaufen oder ungültig?)'
      : `LeanIX-Anmeldung fehlgeschlagen (HTTP ${res.status})`)
  }
  const body = await res.json()
  if (!body.access_token) throw new Error('LeanIX lieferte kein Access-Token')
  const claims = jwtClaims(body.access_token)
  return { accessToken: body.access_token, workspace: claims?.principal?.permission?.workspaceName ?? null }
}

/**
 * Alle Factsheets eines Typs seitenweise laden. Wirft bei jedem Fehler,
 * damit nie ein unvollständiges Ergebnis abgeglichen (und archiviert) wird.
 * @param {string} baseUrl
 * @param {string} accessToken
 * @param {string} type
 * @param {typeof fetch} [fetchImpl]
 */
export async function fetchFactSheets(baseUrl, accessToken, type, fetchImpl = fetch) {
  /** @type {any[]} */
  const nodes = []
  /** @type {string | null} */
  let after = null
  for (let page = 0; page < 1000; page++) {
    const res = await fetchImpl(`${baseUrl}/services/pathfinder/v1/graphql`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: FACT_SHEET_QUERY, variables: { type, first: PAGE_SIZE, after } }),
    })
    if (!res.ok) throw new Error(`LeanIX-Abfrage ${type} fehlgeschlagen (HTTP ${res.status})`)
    const body = await res.json()
    if (body.errors?.length) throw new Error(`LeanIX-Abfrage ${type}: ${body.errors.map((/** @type {any} */ e) => e.message).join('; ')}`)
    const conn = body.data?.allFactSheets
    if (!conn) throw new Error(`LeanIX-Abfrage ${type}: unerwartete Antwort`)
    for (const e of conn.edges ?? []) if (e?.node) nodes.push(e.node)
    if (!conn.pageInfo?.hasNextPage) return nodes
    after = conn.pageInfo.endCursor
    if (!after) throw new Error(`LeanIX-Abfrage ${type}: Seitenzeiger fehlt`)
  }
  throw new Error(`LeanIX-Abfrage ${type}: zu viele Seiten`)
}

/**
 * Asset-Typ einer IT Component aus Name und Kategorie ableiten.
 * @param {string} name
 * @param {string | null | undefined} category
 * @returns {string}
 */
export function itComponentKind(name, category) {
  const n = String(name ?? '').toLowerCase()
  const c = String(category ?? '').toLowerCase()
  if (/\bhsm\b|hardware security module/.test(n)) return 'hsm'
  if (/\bkms\b|key management|key vault|secrets? manager/.test(n)) return 'kms'
  if (/database|datenbank|\bdb2?\b|postgres|mysql|mariadb|oracle db|oracle database|sql server|mongodb|hana|redis|cassandra/.test(n)) return 'database'
  if (/hardware|server|appliance|network|router|switch|firewall/.test(c)) return /network|router|switch|firewall/.test(c) ? 'network_device' : 'host'
  if (/saas|paas|iaas|service|cloud/.test(c)) return 'cloud_service'
  if (/kubernetes|openshift|docker|container/.test(n)) return 'container'
  return 'other'
}

/** @param {any} fs */
function responsibles(fs) {
  const subs = (fs.subscriptions?.edges ?? []).map((/** @type {any} */ e) => e?.node).filter(Boolean)
  const pick = (/** @type {string} */ type) => subs.filter((/** @type {any} */ s) => s.type === type)
    .map((/** @type {any} */ s) => s.user?.displayName || s.user?.email).filter(Boolean)
  const names = pick('RESPONSIBLE')
  const list = names.length ? names : pick('ACCOUNTABLE')
  return list.length ? [...new Set(list)].join(', ') : null
}

/**
 * Factsheet in die Form bringen, die leanix_apply erwartet.
 * @param {any} fs
 * @param {{ baseUrl: string, workspace: string | null }} ctx
 */
export function mapFactSheet(fs, ctx) {
  const type = fs.type === 'ITComponent' ? 'ITComponent' : 'Application'
  const name = String(fs.displayName || fs.name || '').trim()
  const tags = (fs.tags ?? [])
    .map((/** @type {any} */ t) => (t?.tagGroup?.name ? `${t.tagGroup.name}: ${t.name}` : t?.name))
    .filter(Boolean)
  const isApp = type === 'Application'
  const userGroups = isApp
    ? (fs.relApplicationToUserGroup?.edges ?? []).map((/** @type {any} */ e) => e?.node?.factSheet?.name).filter(Boolean)
    : []
  return {
    external_id: String(fs.id),
    external_type: type,
    name,
    description: fs.description || null,
    owner: responsibles(fs),
    business_unit: isApp ? (userGroups.length ? [...new Set(userGroups)].join(', ') : null) : null,
    kind: isApp ? 'application' : itComponentKind(name, fs.category),
    criticality: isApp ? (CRITICALITY[fs.businessCriticality] ?? null) : null,
    lifecycle: fs.lifecycle?.asString || null,
    tags,
    external_url: ctx.workspace ? `${ctx.baseUrl}/${encodeURIComponent(ctx.workspace)}/factsheet/${type}/${fs.id}` : null,
    external_data: {
      type,
      ...(fs.category ? { category: fs.category } : {}),
      ...(fs.businessCriticality ? { business_criticality: fs.businessCriticality } : {}),
      ...(fs.name && fs.name !== name ? { leanix_name: fs.name } : {}),
    },
    mastered_fields: isApp ? [...BASE_MASTERED, ...APP_MASTERED] : BASE_MASTERED,
  }
}

/**
 * Kompletter Abruf: Token holen, alle gewünschten Typen laden und mappen.
 * Archivierte Factsheets werden ausgelassen (im Tool dann als archiviert markiert).
 * @param {{ baseUrl: string, apiToken: string, types: string[], fetchImpl?: typeof fetch }} opts
 */
export async function runSync({ baseUrl, apiToken, types, fetchImpl = fetch }) {
  const base = normalizeBaseUrl(baseUrl)
  const wanted = types.filter((t) => SUPPORTED_TYPES.includes(t))
  if (!wanted.length) throw new Error('Kein unterstützter Factsheet-Typ ausgewählt')
  if (!apiToken) throw new Error('Kein LeanIX-API-Token hinterlegt')
  const { accessToken, workspace } = await getAccessToken(base, apiToken, fetchImpl)
  const items = []
  /** @type {Record<string, number>} */
  const counts = {}
  for (const type of wanted) {
    const nodes = await fetchFactSheets(base, accessToken, type, fetchImpl)
    const active = nodes.filter((n) => n.status !== 'ARCHIVED')
    counts[type] = active.length
    for (const n of active) {
      const item = mapFactSheet({ ...n, type: n.type ?? type }, { baseUrl: base, workspace })
      if (item.name) items.push(item)
    }
  }
  return { items, workspace, counts }
}
