import { useSearchParams } from 'react-router'
/** Filters live in the address, so a filtered list can be bookmarked and the Back button works. */
export function useFilters() {
  const [params, setParams] = useSearchParams()
  const set = (key: string, value: string) => setParams((p) => { const next = new URLSearchParams(p); if (value) next.set(key, value); else next.delete(key); return next }, { replace: true })
  return [Object.fromEntries(params) as Record<string, string | undefined>, set] as const
}
