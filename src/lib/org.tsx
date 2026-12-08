import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { supabase } from './supabase'
import { useAuth } from './auth'
import type { AppRole, Membership, Organization } from './types'

interface OrgState {
  loading: boolean
  memberships: Membership[]
  org: Organization | null
  role: AppRole | null
  canWrite: boolean
  canAdmin: boolean
  switchOrg: (id: string) => void
  reload: () => Promise<void>
}

const OrgContext = createContext<OrgState | null>(null)
const STORAGE_KEY = 'cryptoinventory.org'

export function OrgProvider({ children }: { children: ReactNode }) {
  const { user } = useAuth()
  const [memberships, setMemberships] = useState<Membership[]>([])
  const [currentId, setCurrentId] = useState<string | null>(() => localStorage.getItem(STORAGE_KEY))
  const [loading, setLoading] = useState(true)

  const reload = useCallback(async () => {
    if (!user) { setMemberships([]); setLoading(false); return }
    const { data, error } = await supabase
      .from('org_members')
      .select('org_id, role, organizations(id, name, created_at)')
      .eq('user_id', user.id)
      .order('created_at')
    if (error) console.error(error)
    setMemberships((data as unknown as Membership[]) ?? [])
    setLoading(false)
  }, [user])

  useEffect(() => { setLoading(true); reload() }, [reload])

  const current = memberships.find((m) => m.org_id === currentId) ?? memberships[0] ?? null

  const value = useMemo<OrgState>(() => ({
    loading,
    memberships,
    org: current?.organizations ?? null,
    role: current?.role ?? null,
    canWrite: ['owner', 'admin', 'analyst'].includes(current?.role ?? ''),
    canAdmin: ['owner', 'admin'].includes(current?.role ?? ''),
    switchOrg: (id: string) => { localStorage.setItem(STORAGE_KEY, id); setCurrentId(id) },
    reload,
  }), [loading, memberships, current, reload])

  return <OrgContext.Provider value={value}>{children}</OrgContext.Provider>
}

export function useOrg() {
  const ctx = useContext(OrgContext)
  if (!ctx) throw new Error('useOrg außerhalb von OrgProvider')
  return ctx
}

/** Org-ID der aktuell gewählten Organisation (innerhalb geschützter Seiten immer gesetzt). */
export function useOrgId() {
  const { org } = useOrg()
  return org?.id ?? ''
}
