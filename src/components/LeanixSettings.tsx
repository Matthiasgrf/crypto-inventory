import { useEffect, useState, type FormEvent } from 'react'
import { CheckCircle2, CircleAlert, KeyRound, RefreshCw } from 'lucide-react'
import { supabase } from '../lib/supabase'
import { useOrg } from '../lib/org'
import { unwrap, useAsync } from '../lib/useAsync'
import type { Integration, SyncRun } from '../lib/types'
import { errorMessage, fmtDate } from '../lib/labels'
import { Button, Card, ErrorBox, Field, Input, Notice, Table, Td, Th, cx } from './ui'

const TYPES = [
  { value: 'Application', label: 'Applications', hint: 'Fachliche Anwendungen – inkl. Geschäftskritikalität' },
  { value: 'ITComponent', label: 'IT Components', hint: 'Software, Hardware, Cloud-Dienste – Art wird abgeleitet' },
]

/** Abgleich mit LeanIX: Konfiguration (nur Admins), manueller Start und Protokoll */
export function LeanixSettings() {
  const { org } = useOrg()
  const cfg = useAsync(async () =>
    unwrap(await supabase.from('integrations').select('org_id,provider,base_url,workspace,fact_sheet_types,enabled,has_token,last_sync_at,last_status')
      .eq('org_id', org!.id).eq('provider', 'leanix').maybeSingle()) as Integration | null, [org?.id])
  const runs = useAsync(async () =>
    unwrap(await supabase.from('sync_runs').select('*').eq('org_id', org!.id).order('started_at', { ascending: false }).limit(8)) as SyncRun[], [org?.id])

  const [baseUrl, setBaseUrl] = useState('')
  const [token, setToken] = useState('')
  const [types, setTypes] = useState<string[]>(['Application', 'ITComponent'])
  const [enabled, setEnabled] = useState(true)
  const [busy, setBusy] = useState<'save' | 'sync' | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)

  useEffect(() => {
    if (!cfg.data) return
    setBaseUrl(cfg.data.base_url)
    setTypes(cfg.data.fact_sheet_types)
    setEnabled(cfg.data.enabled)
  }, [cfg.data])

  async function save(e: FormEvent) {
    e.preventDefault(); setBusy('save'); setError(null); setInfo(null)
    try {
      unwrap(await supabase.rpc('set_leanix_config', { p_org: org!.id, p_base_url: baseUrl, p_token: token || null, p_types: types, p_enabled: enabled }))
      setToken('')
      await cfg.reload()
      setInfo('LeanIX-Konfiguration gespeichert.')
    } catch (err) { setError(errorMessage(err)) } finally { setBusy(null) }
  }

  async function syncNow() {
    setBusy('sync'); setError(null); setInfo(null)
    try {
      const { data, error } = await supabase.functions.invoke('leanix-sync', { body: { org_id: org!.id } })
      if (error) {
        const ctx = (error as { context?: Response }).context
        const body = ctx && typeof ctx.json === 'function' ? await ctx.json().catch(() => null) : null
        throw new Error(body?.error ?? error.message)
      }
      if (data?.status === 'failed') throw new Error(data.error ?? 'Abgleich fehlgeschlagen')
      const s = data?.stats ?? {}
      setInfo(`Abgleich abgeschlossen: ${s.received ?? 0} Factsheets – ${s.created ?? 0} neu, ${s.updated ?? 0} aktualisiert, ${s.adopted ?? 0} übernommen, ${s.archived ?? 0} archiviert.`)
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      setBusy(null); runs.reload(); cfg.reload()
    }
  }

  const c = cfg.data
  return (
    <Card title="LeanIX-Integration" actions={c?.has_token && <Button size="sm" onClick={syncNow} loading={busy === 'sync'} disabled={!!busy}><RefreshCw className="size-4" />Jetzt synchronisieren</Button>}>
      <p className="mb-4 text-sm text-ink-700">
        IT-Systeme werden aus LeanIX importiert. LeanIX bleibt führend für die Stammdaten (Name, Beschreibung, Owner, Lifecycle,
        Kritikalität von Applications); diese Felder sind hier gesperrt. Umgebung, Datenklassifizierung und alle Krypto-Daten werden im Tool gepflegt.
        Systeme, die in LeanIX archiviert oder gelöscht werden, bleiben hier als „archiviert“ mit ihrer Krypto-Historie erhalten.
      </p>
      <ErrorBox error={error ?? cfg.error} />
      {info && <Notice tone="success">{info}</Notice>}
      <form onSubmit={save} className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <Field label="LeanIX-Instanz" hint="z. B. https://eu-10.leanix.net bzw. https://firma.leanix.net">
          <Input required type="url" placeholder="https://eu-10.leanix.net" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />
        </Field>
        <Field label="API-Token" hint={<span className="inline-flex items-center gap-1"><KeyRound className="size-3" />{c?.has_token ? 'Hinterlegt (verschlüsselt). Nur ausfüllen, um ihn zu ersetzen.' : 'Technischer Nutzer in LeanIX, Leserecht genügt.'}</span>}>
          <Input type="password" autoComplete="off" required={!c?.has_token} placeholder={c?.has_token ? '••••••••' : ''} value={token} onChange={(e) => setToken(e.target.value)} />
        </Field>
        <fieldset className="sm:col-span-2">
          <legend className="mb-1 text-xs font-medium text-ink-700">Importierte Factsheet-Typen</legend>
          <div className="flex flex-wrap gap-4">
            {TYPES.map((t) => (
              <label key={t.value} className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-1" checked={types.includes(t.value)}
                  onChange={(e) => setTypes((s) => e.target.checked ? [...s, t.value] : s.filter((x) => x !== t.value))} />
                <span><span className="font-medium text-ink-900">{t.label}</span><span className="block text-xs text-ink-500">{t.hint}</span></span>
              </label>
            ))}
          </div>
        </fieldset>
        <label className="flex items-center gap-2 text-sm sm:col-span-2">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          Jede Nacht automatisch synchronisieren
        </label>
        <div className="flex items-center gap-3 sm:col-span-2">
          <Button type="submit" variant="primary" loading={busy === 'save'} disabled={!!busy || types.length === 0}>Speichern</Button>
          {c && (
            <span className="text-xs text-ink-500">
              {c.workspace && <>Workspace <span className="font-mono">{c.workspace}</span> · </>}
              Letzter Abgleich: {c.last_sync_at ? `${fmtDate(c.last_sync_at, true)} (${c.last_status === 'completed' ? 'erfolgreich' : 'fehlgeschlagen'})` : 'noch nie'}
            </span>
          )}
        </div>
      </form>

      {!!runs.data?.length && (
        <div className="-mx-4 -mb-4 mt-5 border-t border-line">
          <Table>
            <thead><tr><Th>Start</Th><Th>Auslöser</Th><Th>Status</Th><Th>Ergebnis</Th></tr></thead>
            <tbody>
              {runs.data.map((r) => (
                <tr key={r.id}>
                  <Td className="whitespace-nowrap text-xs text-ink-700">{fmtDate(r.started_at, true)}</Td>
                  <Td className="text-xs text-ink-700">{r.trigger === 'scheduled' ? 'Nächtlich' : 'Manuell'}</Td>
                  <Td>
                    <span className={cx('inline-flex items-center gap-1 text-xs font-medium', r.status === 'completed' ? 'text-good' : r.status === 'failed' ? 'text-critical' : 'text-ink-500')}>
                      {r.status === 'completed' ? <CheckCircle2 className="size-3.5" /> : r.status === 'failed' ? <CircleAlert className="size-3.5" /> : <RefreshCw className="size-3.5 animate-spin" />}
                      {r.status === 'completed' ? 'Erfolgreich' : r.status === 'failed' ? 'Fehlgeschlagen' : 'Läuft'}
                    </span>
                  </Td>
                  <Td className="text-xs text-ink-700">
                    {r.status === 'failed' ? <span className="text-critical">{r.error}</span>
                      : `${r.stats.received ?? 0} Factsheets · ${r.stats.created ?? 0} neu · ${r.stats.updated ?? 0} aktualisiert · ${r.stats.adopted ?? 0} übernommen · ${r.stats.archived ?? 0} archiviert`}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      )}
    </Card>
  )
}
