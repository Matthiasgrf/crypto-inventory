import { useState, type FormEvent } from 'react'
import { Lock, ShieldCheck, Atom, Radar } from 'lucide-react'
import { supabase } from '../lib/supabase'
import { useAuth } from '../lib/auth'
import { errorMessage } from '../lib/labels'
import { Button, ErrorBox, Field, Input, Notice, cx } from '../components/ui'

type Mode = 'login' | 'signup' | 'reset'

export function LoginPage() {
  const [mode, setMode] = useState<Mode>('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [fullName, setFullName] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true); setError(null); setInfo(null)
    try {
      if (mode === 'login') {
        const { error } = await supabase.auth.signInWithPassword({ email, password })
        if (error) throw error
      } else if (mode === 'signup') {
        if (password.length < 10) throw new Error('Das Passwort muss mindestens 10 Zeichen lang sein.')
        const { data, error } = await supabase.auth.signUp({
          email, password, options: { data: { full_name: fullName }, emailRedirectTo: window.location.origin },
        })
        if (error) throw error
        if (!data.session) setInfo('Fast geschafft: Bitte bestätige deine E-Mail-Adresse über den Link, den wir dir gesendet haben.')
      } else {
        const { error } = await supabase.auth.resetPasswordForEmail(email, { redirectTo: window.location.origin })
        if (error) throw error
        setInfo('Falls ein Konto existiert, wurde eine E-Mail zum Zurücksetzen des Passworts versendet.')
      }
    } catch (err) {
      setError(errorMessage(err) === 'Invalid login credentials' ? 'E-Mail oder Passwort ist falsch.' : errorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid min-h-full lg:grid-cols-2">
      <div className="hidden flex-col justify-between bg-brand-900 p-12 text-brand-100 lg:flex">
        <div className="flex items-center gap-2 text-white">
          <span className="grid size-9 place-items-center rounded-md bg-brand-600"><Lock className="size-5" /></span>
          <span className="text-lg font-semibold">CryptoInventory</span>
        </div>
        <div className="max-w-md space-y-6">
          <h1 className="text-3xl font-semibold leading-tight text-white">Wissen, wo welche Kryptografie steckt – und was sie gefährdet.</h1>
          <ul className="space-y-4 text-sm">
            <li className="flex gap-3"><Radar className="size-5 shrink-0 text-brand-300" />Discovery von Zertifikaten, Schlüsseln, Protokollen, Algorithmen und Bibliotheken – als CycloneDX-CBOM.</li>
            <li className="flex gap-3"><ShieldCheck className="size-5 shrink-0 text-brand-300" />Richtlinienbasierte Risikobewertung nach NIST, BSI TR-02102 und CNSA 2.0.</li>
            <li className="flex gap-3"><Atom className="size-5 shrink-0 text-brand-300" />PQC-Readiness: quantenanfällige Verfahren erkennen und die Migration auf ML-KEM/ML-DSA planen.</li>
          </ul>
        </div>
        <p className="text-xs text-brand-300">Zugriff nur für autorisierte Benutzer. Alle Aktionen werden protokolliert.</p>
      </div>

      <div className="flex items-center justify-center p-6">
        <form onSubmit={submit} className="w-full max-w-sm space-y-4">
          <div>
            <h2 className="text-2xl font-semibold">{mode === 'login' ? 'Anmelden' : mode === 'signup' ? 'Konto erstellen' : 'Passwort zurücksetzen'}</h2>
            <p className="mt-1 text-sm text-ink-500">{mode === 'reset' ? 'Wir senden dir einen Link per E-Mail.' : 'Für die Nutzung ist eine Anmeldung erforderlich.'}</p>
          </div>
          <div className="flex rounded-md bg-surface-2 p-1 text-sm">
            {(['login', 'signup'] as const).map((m) => (
              <button type="button" key={m} onClick={() => { setMode(m); setError(null); setInfo(null) }}
                className={cx('flex-1 rounded px-3 py-1.5', mode === m ? 'bg-white font-medium shadow-sm' : 'text-ink-500')}>
                {m === 'login' ? 'Anmelden' : 'Registrieren'}
              </button>
            ))}
          </div>
          <ErrorBox error={error} />
          {info && <Notice tone="success">{info}</Notice>}
          {mode === 'signup' && <Field label="Name"><Input value={fullName} onChange={(e) => setFullName(e.target.value)} autoComplete="name" /></Field>}
          <Field label="E-Mail"><Input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" /></Field>
          {mode !== 'reset' && (
            <Field label="Passwort" hint={mode === 'signup' ? 'Mindestens 10 Zeichen.' : undefined}>
              <Input type="password" required value={password} onChange={(e) => setPassword(e.target.value)} autoComplete={mode === 'login' ? 'current-password' : 'new-password'} />
            </Field>
          )}
          <Button type="submit" variant="primary" className="w-full" loading={busy}>
            {mode === 'login' ? 'Anmelden' : mode === 'signup' ? 'Registrieren' : 'Link senden'}
          </Button>
          <div className="text-center text-sm">
            {mode === 'reset'
              ? <button type="button" className="text-brand-600 hover:underline" onClick={() => setMode('login')}>Zurück zur Anmeldung</button>
              : <button type="button" className="text-brand-600 hover:underline" onClick={() => setMode('reset')}>Passwort vergessen?</button>}
          </div>
        </form>
      </div>
    </div>
  )
}

export function UpdatePasswordPage() {
  const { clearRecovery } = useAuth()
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError(null)
    if (password.length < 10) { setError('Mindestens 10 Zeichen.'); setBusy(false); return }
    const { error } = await supabase.auth.updateUser({ password })
    setBusy(false)
    if (error) setError(errorMessage(error)); else clearRecovery()
  }
  return (
    <div className="flex min-h-full items-center justify-center p-6">
      <form onSubmit={submit} className="w-full max-w-sm space-y-4">
        <h2 className="text-2xl font-semibold">Neues Passwort setzen</h2>
        <ErrorBox error={error} />
        <Field label="Neues Passwort"><Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" /></Field>
        <Button type="submit" variant="primary" className="w-full" loading={busy}>Speichern</Button>
      </form>
    </div>
  )
}
