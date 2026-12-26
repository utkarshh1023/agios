/**
 * API client. The access token lives in memory only, so a script in another page or a stolen disk
 * finds nothing. The refresh token is an HttpOnly cookie this code cannot read.
 * In a demo build the same calls go to src/demo/server.ts and never leave the browser.
 */
import type { Session } from './types'

export const DEMO = import.meta.env.VITE_DEMO === 'true'
const BASE = '/api/v1'
let accessToken: string | null = null
let refreshing: Promise<Session | null> | null = null
let onSignedOut: () => void = () => undefined

export class ApiError extends Error {
  constructor(readonly status: number, message: string, readonly code = '') { super(message) }
}
export const setSignedOutHandler = (handler: () => void) => { onSignedOut = handler }
export const acceptSession = (s: Session) => { accessToken = s.access_token; return s }
export const forgetSession = () => { accessToken = null }

const csrf = () => /(?:^|; )aegis_csrf=([^;]*)/.exec(document.cookie)?.[1] ?? ''

/** Restore the session from the cookie. Callers at the same moment share one request. */
export function refresh(): Promise<Session | null> {
  if (DEMO) return import('../demo/server').then((m) => acceptSession(m.demoSession()))
  if (!csrf()) return Promise.resolve(null)
  const ask = () => fetch(`${BASE}/auth/refresh`, { method: 'POST', headers: { 'X-CSRF-Token': csrf() } })
  // 409: another tab renewed the session a moment ago. Its new cookie is ours too, so ask once more.
  refreshing ??= ask().then((r) => (r.status === 409 ? new Promise((wait) => setTimeout(wait, 400)).then(ask) : r))
    .then(async (r) => (r.ok ? acceptSession((await r.json()) as Session) : null))
    .finally(() => { refreshing = null })
  return refreshing
}

export type Query = Record<string, string | number | boolean | null | undefined>
const usable = (query: Query = {}) => Object.entries(query).filter(([, v]) => v !== undefined && v !== null && v !== '' && v !== false).map(([k, v]) => [k, String(v)] as const)

async function call<T>(method: string, path: string, query?: Query, body?: unknown, retry = true): Promise<T> {
  if (DEMO) {
    const { handle } = await import('../demo/server')
    return handle(method, path, Object.fromEntries(usable(query)), body) as Promise<T>
  }
  const text = new URLSearchParams(usable(query).map(([k, v]) => [k, v])).toString()
  const headers = new Headers()
  const used = accessToken
  if (used) headers.set('Authorization', `Bearer ${used}`)
  if (path === '/auth/logout') headers.set('X-CSRF-Token', csrf())
  if (body !== undefined && !(body instanceof FormData)) headers.set('Content-Type', 'application/json')
  let response: Response
  try {
    response = await fetch(`${BASE}${path}${text ? `?${text}` : ''}`, { method, headers, body: body === undefined ? undefined : body instanceof FormData ? body : JSON.stringify(body) })
  } catch {
    throw new ApiError(0, 'AEGIS ONE could not be reached. Check your connection and try again.')
  }
  if (response.status === 401 && used && retry) {
    if (accessToken !== used || (await refresh())) return call<T>(method, path, query, body, false)
    forgetSession()
    onSignedOut()
  }
  if (!response.ok) {
    const problem = (await response.json().catch(() => null)) as { detail?: string; title?: string; code?: string } | null
    throw new ApiError(response.status, problem?.detail ?? problem?.title ?? `The request failed (${response.status}).`, problem?.code)
  }
  if (response.status === 204 || response.status === 202 && response.headers.get('content-length') === '0') return undefined as T
  return (response.headers.get('content-type')?.includes('json') ? await response.json() : await response.blob()) as T
}

/** Calls back whenever something changed on the server. Returns a function that stops listening. */
export function listen(changed: () => void): () => void {
  let socket: WebSocket | null = null, stopped = false, wait = 1000, timer = 0
  const open = async () => {
    try {
      const { ticket } = await api.post<{ ticket: string }>('/live/ticket')
      if (stopped) return
      socket = new WebSocket(`${location.origin.replace(/^http/, 'ws')}${BASE}/live?ticket=${encodeURIComponent(ticket)}`)
      socket.onopen = () => { if (wait > 1000) changed(); wait = 1000 } // something may have happened while we were away
      socket.onmessage = (e) => { if (String(e.data).includes('"changed"')) changed() }
      socket.onclose = again
    } catch { again() }
  }
  const again = () => { if (!stopped) { timer = window.setTimeout(() => void open(), wait); wait = Math.min(wait * 2, 60_000) } }
  void open()
  return () => { stopped = true; clearTimeout(timer); socket?.close() }
}

export const api = {
  get: <T>(path: string, query?: Query) => call<T>('GET', path, query),
  post: <T>(path: string, body?: unknown) => call<T>('POST', path, undefined, body),
  put: <T>(path: string, body: unknown) => call<T>('PUT', path, undefined, body),
  patch: <T>(path: string, body: unknown) => call<T>('PATCH', path, undefined, body),
  remove: (path: string) => call<undefined>('DELETE', path),
}
