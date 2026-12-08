import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { Boxes, FileClock, Gauge, KeyRound, LogOut, Radar, ScrollText, Server, Settings, ShieldAlert, Atom, Lock } from 'lucide-react'
import { supabase } from '../lib/supabase'
import { useAuth } from '../lib/auth'
import { useOrg } from '../lib/org'
import { roleLabel } from '../lib/labels'
import { cx } from './ui'

const nav = [
  { to: '/', label: 'Dashboard', icon: Gauge, end: true },
  { to: '/inventory', label: 'Krypto-Inventar', icon: KeyRound },
  { to: '/assets', label: 'IT-Assets', icon: Server },
  { to: '/findings', label: 'Findings', icon: ShieldAlert },
  { to: '/quantum', label: 'PQC-Readiness', icon: Atom },
  { to: '/discovery', label: 'Discovery & Import', icon: Radar },
  { to: '/policies', label: 'Richtlinien', icon: ScrollText },
  { to: '/audit', label: 'Audit-Log', icon: FileClock },
  { to: '/settings', label: 'Einstellungen', icon: Settings },
]

export function Layout() {
  const { user } = useAuth()
  const { org, role, memberships, switchOrg } = useOrg()
  const navigate = useNavigate()

  return (
    <div className="flex min-h-full">
      <aside className="sticky top-0 flex h-screen w-60 shrink-0 flex-col bg-brand-900 text-brand-100">
        <div className="flex items-center gap-2 px-5 py-5 text-white">
          <span className="grid size-8 place-items-center rounded-md bg-brand-600"><Lock className="size-4" /></span>
          <div className="leading-tight">
            <div className="text-sm font-semibold">CryptoInventory</div>
            <div className="text-[11px] text-brand-200">Krypto-Inventar & PQC</div>
          </div>
        </div>

        <div className="px-3 pb-3">
          <label className="mb-1 block px-2 text-[11px] uppercase tracking-wide text-brand-300">Organisation</label>
          <select
            value={org?.id ?? ''}
            onChange={(e) => (e.target.value === '__new' ? navigate('/onboarding') : switchOrg(e.target.value))}
            className="w-full rounded-md border border-brand-700 bg-brand-800 px-2 py-1.5 text-sm text-white focus:outline-none"
          >
            {memberships.map((m) => <option key={m.org_id} value={m.org_id}>{m.organizations.name}</option>)}
            <option value="__new">+ Neue Organisation …</option>
          </select>
        </div>

        <nav className="flex-1 space-y-0.5 overflow-y-auto px-3">
          {nav.map(({ to, label, icon: Icon, end }) => (
            <NavLink key={to} to={to} end={end}
              className={({ isActive }) => cx('flex items-center gap-2.5 rounded-md px-2.5 py-2 text-sm transition-colors',
                isActive ? 'bg-brand-700 text-white' : 'text-brand-100 hover:bg-brand-800 hover:text-white')}>
              <Icon className="size-4" />{label}
            </NavLink>
          ))}
        </nav>

        <div className="border-t border-brand-800 p-3">
          <div className="flex items-center gap-2 px-2 py-1">
            <span className="grid size-8 place-items-center rounded-full bg-brand-700 text-xs font-semibold uppercase text-white">{user?.email?.slice(0, 2)}</span>
            <div className="min-w-0 flex-1 leading-tight">
              <div className="truncate text-xs text-white">{user?.email}</div>
              <div className="text-[11px] text-brand-300">{role ? roleLabel[role] : ''}</div>
            </div>
            <button title="Abmelden" aria-label="Abmelden" onClick={() => supabase.auth.signOut()} className="rounded p-1.5 text-brand-200 hover:bg-brand-800 hover:text-white">
              <LogOut className="size-4" />
            </button>
          </div>
        </div>
      </aside>

      <main className="min-w-0 flex-1">
        <div className="mx-auto max-w-[1400px] px-8 py-8">
          <Outlet />
        </div>
      </main>
    </div>
  )
}

export function NotFound() {
  return <div className="flex flex-col items-center gap-2 py-20 text-ink-500"><Boxes className="size-10" />Seite nicht gefunden.</div>
}
