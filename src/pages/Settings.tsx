import { useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { Trash2, UserPlus } from 'lucide-react'
import { supabase } from '../lib/supabase'
import { useOrg } from '../lib/org'
import { useAuth } from '../lib/auth'
import { unwrap, useAsync } from '../lib/useAsync'
import type { AppRole } from '../lib/types'
import { errorMessage, fmtDate, roleLabel } from '../lib/labels'
import { Button, Card, ErrorBox, Field, Input, Notice, PageHeader, Select, Table, Td, Th } from '../components/ui'
import { useMembers } from '../components/FindingEditor'
import { LeanixSettings } from '../components/LeanixSettings'

const roleOptions = (['viewer', 'analyst', 'admin', 'owner'] as AppRole[]).map((r) => ({ value: r, label: roleLabel[r] }))

export function SettingsPage() {
  const { org, role, canAdmin, reload: reloadOrg } = useOrg()
  const { user } = useAuth()
  const navigate = useNavigate()
  const members = useMembers()
  const invitations = useAsync(async () => canAdmin ? unwrap(await supabase.from('org_invitations').select('*').eq('org_id', org!.id).order('created_at')) as { id: string; email: string; role: AppRole; created_at: string }[] : [], [org?.id, canAdmin])
  const [orgName, setOrgName] = useState(org?.name ?? '')
  const [email, setEmail] = useState('')
  const [newRole, setNewRole] = useState<AppRole>('analyst')
  const [error, setError] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [fullName, setFullName] = useState<string>(String(user?.user_metadata?.full_name ?? ''))

  const run = async (fn: () => Promise<unknown>, ok?: string) => {
    setBusy(true); setError(null); setInfo(null)
    try { await fn(); if (ok) setInfo(ok) } catch (e) { setError(errorMessage(e)) } finally { setBusy(false) }
  }

  const invite = (e: FormEvent) => { e.preventDefault(); run(async () => {
    const res = unwrap(await supabase.rpc('add_org_member', { p_org: org!.id, p_email: email, p_role: newRole })) as string
    setEmail(''); members.reload(); invitations.reload()
    setInfo(res === 'added' ? 'Benutzer wurde hinzugefügt.' : 'Einladung gespeichert: Sobald sich die Person mit dieser E-Mail-Adresse registriert, erhält sie automatisch Zugriff.')
  }) }

  return (
    <>
      <PageHeader title="Einstellungen" subtitle={`Organisation, Benutzer & Rollen, Integrationen – deine Rolle: ${role ? roleLabel[role] : ''}`} />
      <ErrorBox error={error} />
      {info && <Notice tone="success">{info}</Notice>}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="space-y-6 xl:col-span-2">
          <Card title="Mitglieder" pad={false}>
            <Table>
              <thead><tr><Th>Name</Th><Th>E-Mail</Th><Th>Rolle</Th><Th>Seit</Th><Th></Th></tr></thead>
              <tbody>
                {(members.data ?? []).map((m) => (
                  <tr key={m.user_id}>
                    <Td className="font-medium">{m.full_name ?? '–'}{m.user_id === user?.id && <span className="ml-1 text-xs text-ink-500">(du)</span>}</Td>
                    <Td className="text-ink-700">{m.email}</Td>
                    <Td>
                      {canAdmin && m.user_id !== user?.id ? (
                        <Select className="w-40 py-1" value={m.role} disabled={busy}
                          onChange={(e) => run(async () => { unwrap(await supabase.from('org_members').update({ role: e.target.value }).eq('org_id', org!.id).eq('user_id', m.user_id).select()); await members.reload() }, 'Rolle geändert.')}
                          options={roleOptions} />
                      ) : roleLabel[m.role]}
                    </Td>
                    <Td className="text-xs text-ink-500">{fmtDate(m.created_at)}</Td>
                    <Td>{(canAdmin || m.user_id === user?.id) && (
                      <button aria-label="Entfernen" title={m.user_id === user?.id ? 'Organisation verlassen' : 'Entfernen'} className="rounded p-1 text-ink-500 hover:bg-red-50 hover:text-critical"
                        onClick={() => confirm(m.user_id === user?.id ? 'Organisation wirklich verlassen?' : `${m.email} entfernen?`) && run(async () => {
                          unwrap(await supabase.from('org_members').delete().eq('org_id', org!.id).eq('user_id', m.user_id).select())
                          if (m.user_id === user?.id) { await reloadOrg(); navigate('/') } else await members.reload()
                        })}>
                        <Trash2 className="size-4" />
                      </button>)}
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </Card>

          {canAdmin && (
            <Card title="Benutzer hinzufügen / einladen">
              <form onSubmit={invite} className="flex flex-wrap items-end gap-3">
                <div className="min-w-64 flex-1"><Field label="E-Mail-Adresse"><Input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></Field></div>
                <div className="w-44"><Field label="Rolle"><Select value={newRole} onChange={(e) => setNewRole(e.target.value as AppRole)} options={roleOptions.filter((r) => role === 'owner' || r.value !== 'owner')} /></Field></div>
                <Button type="submit" variant="primary" loading={busy}><UserPlus className="size-4" />Hinzufügen</Button>
              </form>
              <dl className="mt-4 grid grid-cols-1 gap-2 text-xs text-ink-500 sm:grid-cols-2">
                <div><dt className="font-medium text-ink-700">Leser</dt><dd>Sieht Inventar, Findings, Dashboard und Audit-Log.</dd></div>
                <div><dt className="font-medium text-ink-700">Analyst</dt><dd>Importiert/pflegt Inventar und bearbeitet Findings.</dd></div>
                <div><dt className="font-medium text-ink-700">Administrator</dt><dd>Zusätzlich Richtlinien, Mitglieder und Löschungen.</dd></div>
                <div><dt className="font-medium text-ink-700">Owner</dt><dd>Volle Kontrolle inkl. Löschen der Organisation.</dd></div>
              </dl>
              {!!invitations.data?.length && (
                <div className="mt-4">
                  <div className="mb-1 text-xs font-medium text-ink-700">Offene Einladungen</div>
                  <ul className="divide-y divide-line rounded-md border border-line text-sm">
                    {invitations.data.map((i) => (
                      <li key={i.id} className="flex items-center justify-between px-3 py-2">
                        <span>{i.email} <span className="text-xs text-ink-500">· {roleLabel[i.role]}</span></span>
                        <Button size="sm" variant="ghost" onClick={() => run(async () => { unwrap(await supabase.from('org_invitations').delete().eq('id', i.id).select()); invitations.reload() })}>Zurückziehen</Button>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </Card>
          )}

          {canAdmin && <LeanixSettings />}
        </div>

        <div className="space-y-6">
          <Card title="Mein Profil">
            <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); run(async () => {
              const { error } = await supabase.auth.updateUser({ data: { full_name: fullName } }); if (error) throw error
              unwrap(await supabase.from('profiles').update({ full_name: fullName }).eq('id', user!.id).select()); members.reload()
            }, 'Profil gespeichert.') }}>
              <Field label="E-Mail"><Input value={user?.email ?? ''} disabled /></Field>
              <Field label="Name"><Input value={fullName} onChange={(e) => setFullName(e.target.value)} /></Field>
              <Button type="submit" loading={busy}>Speichern</Button>
            </form>
          </Card>
          {canAdmin && (
            <Card title="Organisation">
              <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); run(async () => { unwrap(await supabase.from('organizations').update({ name: orgName }).eq('id', org!.id).select()); await reloadOrg() }, 'Name gespeichert.') }}>
                <Field label="Name"><Input value={orgName} onChange={(e) => setOrgName(e.target.value)} minLength={2} /></Field>
                <Field label="Organisations-ID" hint="Für den CLI-Scanner (--org)."><Input value={org?.id ?? ''} readOnly className="font-mono text-xs" /></Field>
                <Button type="submit" loading={busy}>Speichern</Button>
              </form>
              {role === 'owner' && (
                <div className="mt-6 border-t border-line pt-4">
                  <Button variant="danger" onClick={() => confirm(`Organisation „${org!.name}“ mit allen Daten unwiderruflich löschen?`) && run(async () => {
                    unwrap(await supabase.from('organizations').delete().eq('id', org!.id).select()); localStorage.removeItem('cryptoinventory.org'); await reloadOrg(); navigate('/')
                  })}><Trash2 className="size-4" />Organisation löschen</Button>
                </div>
              )}
            </Card>
          )}
        </div>
      </div>
    </>
  )
}
