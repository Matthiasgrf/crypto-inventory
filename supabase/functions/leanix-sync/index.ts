// Edge Function: IT-Systeme aus LeanIX abgleichen.
//
// Aufruf aus der Web-App:  Authorization: Bearer <Nutzer-JWT>, Body {"org_id": "..."}  (Owner/Admin)
// Nächtlicher Aufruf:      x-cron-secret: <Vault: leanix_cron_secret>, Body {"org_id": "...", "scheduled": true}
//
// Deployment: supabase functions deploy leanix-sync --no-verify-jwt  (Authentifizierung erfolgt hier)
import { createClient } from 'npm:@supabase/supabase-js@2'
import { runSync } from './leanix.js'

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type, x-cron-secret',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
}

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { ...cors, 'Content-Type': 'application/json' } })
}

function serviceKey(): string {
  const legacy = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')
  if (legacy) return legacy
  try {
    const keys = JSON.parse(Deno.env.get('SUPABASE_SECRET_KEYS') ?? '{}')
    return keys.default ?? Object.values(keys)[0]
  } catch {
    throw new Error('Kein Service-Schlüssel verfügbar')
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors })
  if (req.method !== 'POST') return json({ error: 'Nur POST' }, 405)

  const admin = createClient(Deno.env.get('SUPABASE_URL')!, serviceKey(), {
    auth: { persistSession: false, autoRefreshToken: false },
  })
  const body = await req.json().catch(() => ({}))
  const orgId = String(body?.org_id ?? '')
  if (!UUID.test(orgId)) return json({ error: 'org_id fehlt oder ist ungültig' }, 400)

  // --- Authentifizierung ---------------------------------------------------
  let trigger: 'manual' | 'scheduled' = 'manual'
  let triggeredBy: string | null = null
  const cronSecret = req.headers.get('x-cron-secret')
  if (cronSecret) {
    const { data: ok } = await admin.rpc('leanix_check_cron_secret', { p_secret: cronSecret })
    if (ok !== true) return json({ error: 'Nicht autorisiert' }, 401)
    trigger = 'scheduled'
  } else {
    const jwt = req.headers.get('Authorization')?.replace(/^Bearer\s+/i, '')
    if (!jwt) return json({ error: 'Nicht angemeldet' }, 401)
    const { data: userData, error: userErr } = await admin.auth.getUser(jwt)
    if (userErr || !userData?.user) return json({ error: 'Nicht angemeldet' }, 401)
    const { data: member } = await admin.from('org_members').select('role')
      .eq('org_id', orgId).eq('user_id', userData.user.id).maybeSingle()
    if (!member || !['owner', 'admin'].includes(member.role)) return json({ error: 'Nur Owner und Admins dürfen synchronisieren' }, 403)
    triggeredBy = userData.user.id
  }

  // --- Konfiguration --------------------------------------------------------
  const { data: cfg, error: cfgErr } = await admin.rpc('leanix_get_config', { p_org: orgId })
  if (cfgErr) return json({ error: cfgErr.message }, 500)
  if (!cfg) return json({ error: 'LeanIX ist für diese Organisation nicht eingerichtet' }, 404)
  if (trigger === 'scheduled' && !cfg.enabled) return json({ status: 'skipped' })

  const { data: run, error: runErr } = await admin.from('sync_runs')
    .insert({ org_id: orgId, provider: 'leanix', trigger, triggered_by: triggeredBy, status: 'running' })
    .select('id').single()
  if (runErr) return json({ error: runErr.message }, 500)

  // --- Abgleich -------------------------------------------------------------
  const started = Date.now()
  try {
    const { items, workspace, counts } = await runSync({
      baseUrl: cfg.base_url, apiToken: cfg.token, types: cfg.fact_sheet_types ?? [],
    })
    const { data: applied, error: applyErr } = await admin.rpc('leanix_apply', { p_org: orgId, p_items: items })
    if (applyErr) throw new Error(applyErr.message)
    const stats = { ...applied, by_type: counts, duration_ms: Date.now() - started }
    await admin.from('sync_runs').update({ status: 'completed', finished_at: new Date().toISOString(), stats }).eq('id', run.id)
    await admin.from('integrations').update({ workspace, last_sync_at: new Date().toISOString(), last_status: 'completed' })
      .eq('org_id', orgId).eq('provider', 'leanix')
    return json({ run_id: run.id, status: 'completed', stats })
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e)
    await admin.from('sync_runs').update({ status: 'failed', finished_at: new Date().toISOString(), error: message }).eq('id', run.id)
    await admin.from('integrations').update({ last_sync_at: new Date().toISOString(), last_status: 'failed' })
      .eq('org_id', orgId).eq('provider', 'leanix')
    return json({ run_id: run.id, status: 'failed', error: message })
  }
})
