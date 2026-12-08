import { useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { Building2 } from 'lucide-react'
import { supabase } from '../lib/supabase'
import { useOrg } from '../lib/org'
import { useAuth } from '../lib/auth'
import { errorMessage } from '../lib/labels'
import { loadDemoData } from '../lib/demo'
import { Button, ErrorBox, Field, Input } from '../components/ui'

export function OnboardingPage() {
  const { reload, switchOrg, memberships } = useOrg()
  const { user } = useAuth()
  const navigate = useNavigate()
  const [name, setName] = useState('')
  const [demo, setDemo] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError(null)
    try {
      const { data, error } = await supabase.rpc('create_organization', { p_name: name })
      if (error) throw error
      const orgId = data as string
      if (demo) await loadDemoData(orgId)
      switchOrg(orgId)
      await reload()
      navigate('/')
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex min-h-full items-center justify-center p-6">
      <form onSubmit={submit} className="w-full max-w-md space-y-5 rounded-lg border border-line bg-white p-8">
        <div className="flex items-center gap-3">
          <span className="grid size-10 place-items-center rounded-md bg-brand-50 text-brand-700"><Building2 className="size-5" /></span>
          <div>
            <h1 className="text-xl font-semibold">Organisation anlegen</h1>
            <p className="text-sm text-ink-500">Angemeldet als {user?.email}</p>
          </div>
        </div>
        <p className="text-sm text-ink-700">
          Das Inventar ist mandantenfähig. Lege eine Organisation an – du wirst deren Owner und kannst Kolleg:innen
          als Administrator, Analyst oder Leser einladen. {memberships.length === 0 && 'Falls du eingeladen wurdest, bitte die einladende Person, dich mit dieser E-Mail-Adresse hinzuzufügen.'}
        </p>
        <ErrorBox error={error} />
        <Field label="Name der Organisation"><Input required minLength={2} maxLength={120} value={name} onChange={(e) => setName(e.target.value)} placeholder="z. B. Muster AG – Konzern-IT" /></Field>
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" checked={demo} onChange={(e) => setDemo(e.target.checked)} className="mt-0.5" />
          <span>Mit Demo-Daten starten <span className="text-ink-500">(realistisches Beispielinventar mit ca. 70 Krypto-Assets – jederzeit löschbar)</span></span>
        </label>
        <div className="flex justify-end gap-2">
          {memberships.length > 0 && <Button type="button" variant="ghost" onClick={() => navigate('/')}>Abbrechen</Button>}
          <Button type="submit" variant="primary" loading={busy}>Organisation erstellen</Button>
        </div>
      </form>
    </div>
  )
}
