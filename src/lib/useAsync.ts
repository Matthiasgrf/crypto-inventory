import { useCallback, useEffect, useRef, useState, type DependencyList } from 'react'
import { errorMessage } from './labels'

/** Kleiner Daten-Hook: lädt bei Änderung der Abhängigkeiten neu, liefert reload(). */
export function useAsync<T>(fn: () => Promise<T>, deps: DependencyList) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const seq = useRef(0)

  // eslint-disable-next-line react-hooks/exhaustive-deps
  const run = useCallback(fn, deps)

  const reload = useCallback(async () => {
    const id = ++seq.current
    setLoading(true)
    try {
      const result = await run()
      if (id === seq.current) { setData(result); setError(null) }
    } catch (e) {
      if (id === seq.current) setError(errorMessage(e))
    } finally {
      if (id === seq.current) setLoading(false)
    }
  }, [run])

  useEffect(() => { reload() }, [reload])
  return { data, error, loading, reload, setData }
}

/** Wirft den Supabase-Fehler, sonst Daten. */
export function unwrap<T>(res: { data: T | null; error: unknown }): T {
  if (res.error) throw res.error
  return res.data as T
}
