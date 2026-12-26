import { useMutation, useQuery, useQueryClient, type UseMutationOptions } from '@tanstack/react-query'
import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { useToast } from '../components/ui'
import { acceptSession, api, DEMO, forgetSession, listen, refresh, setSignedOutHandler, type Query } from './api'
import type { Session } from './types'

interface Auth { session: Session | null; loading: boolean; can: (p: string) => boolean; accept: (s: Session) => void; signOut: () => Promise<void> }
const Context = createContext<Auth | null>(null)

export function SessionProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(null)
  const [loading, setLoading] = useState(true)
  const queries = useQueryClient()
  useEffect(() => {
    setSignedOutHandler(() => { setSession(null); queries.clear() })
    refresh().then(setSession, () => setSession(null)).finally(() => setLoading(false))
  }, [queries])
  const live = session?.permissions.length ? `${session.user.id} ${session.organization?.id}` : null
  useEffect(() => {
    if (DEMO || !live) return
    let timer = 0
    const stop = listen(() => { clearTimeout(timer); timer = window.setTimeout(() => void queries.invalidateQueries(), 400) }) // several changes, one reload
    return () => { clearTimeout(timer); stop() }
  }, [live, queries])
  const value = useMemo<Auth>(() => ({
    session, loading,
    can: (p) => session?.permissions.includes(p) ?? false,
    accept: (s) => { queries.clear(); setSession(acceptSession(s)) }, // another person or organization: forget everything loaded
    signOut: async () => { await api.post('/auth/logout').catch(() => undefined); forgetSession(); setSession(null); queries.clear() },
  }), [session, loading, queries])
  return <Context value={value}>{children}</Context>
}
export function useSession(): Auth { const a = useContext(Context); if (!a) throw new Error('useSession needs SessionProvider'); return a }

/** Reads are keyed by organization, so switching can never show the previous one's data. */
export function useApi<T>(path: string, query?: Query, options: { enabled?: boolean; refetchInterval?: number } = {}) {
  const org = useSession().session?.organization?.id
  return useQuery({ queryKey: [org, path, query ?? {}], queryFn: () => api.get<T>(path, query), ...options })
}
/** A change, then a refresh of everything on screen: one change often shows in several places. */
export function useChange<V = void, R = unknown>(run: (v: V) => Promise<R>, done?: string, options: Pick<UseMutationOptions<R, Error, V>, 'onSuccess'> = {}) {
  const queries = useQueryClient(), toast = useToast()
  return useMutation<R, Error, V>({ mutationFn: run, onSuccess: (...a) => { void queries.invalidateQueries(); if (done) toast(done); return options.onSuccess?.(...a) } })
}
