import { createClient } from '@supabase/supabase-js'

const url = import.meta.env.VITE_SUPABASE_URL as string | undefined
const key = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY as string | undefined

export const supabaseConfigured = Boolean(url && key)

export const supabase = createClient(url ?? 'http://localhost:54321', key ?? 'missing-key', {
  auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: true },
})

/** Öffentliche Adresse der App inkl. Basis-Pfad (z. B. GitHub Pages), Ziel für Bestätigungs- und Reset-Links. */
export function appUrl() {
  return new URL(import.meta.env.BASE_URL, window.location.origin).href
}
