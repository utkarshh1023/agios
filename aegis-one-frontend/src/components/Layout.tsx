import { Bell, BookOpen, Bot, Bug, Building2, Check, ChevronsUpDown, CircleUser, ClipboardCheck, Cloud, FileText, Gauge, Globe, LogOut, Menu as MenuIcon, Moon, Radar, Search, Settings, Siren, Sun, Waypoints, X } from 'lucide-react'
import { Component, useEffect, useState, type ReactNode } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router'
import { api, DEMO } from '../lib/api'
import { ago, ROLE_NAMES } from '../lib/format'
import { useApi, useChange, useSession } from '../lib/session'
import type { Notice, Role, Session } from '../lib/types'
import Palette from './Palette'
import { cx, Menu, MenuItem, MenuLabel, MenuLine, Problem } from './ui'

export const NAV = [
  { to: '/', label: 'Overview', icon: Gauge, need: 'dashboard:read' }, { to: '/threats', label: 'Threat Monitoring', icon: Radar, need: 'alerts:read' },
  { to: '/attack-surface', label: 'Attack Surface', icon: Globe, need: 'assets:read' }, { to: '/vulnerabilities', label: 'Vulnerabilities', icon: Bug, need: 'vulns:read' },
  { to: '/attack-paths', label: 'Attack Path Analysis', icon: Waypoints, need: 'graph:read' }, { to: '/analyst', label: 'AI Security Analyst', icon: Bot, need: 'ai:use' },
  { to: '/cloud', label: 'Cloud Security', icon: Cloud, need: 'cloud:read' }, { to: '/incidents', label: 'Incident Response', icon: Siren, need: 'incidents:read' },
  { to: '/compliance', label: 'Compliance', icon: ClipboardCheck, need: 'compliance:read' }, { to: '/reports', label: 'Reports', icon: FileText, need: 'reports:read' },
  { to: '/settings', label: 'Settings', icon: Settings, need: 'org:read' },
]

export function useTheme() {
  const [theme, setTheme] = useState<'dark' | 'light'>(() => { try { return localStorage.getItem('aegis-theme') === 'light' ? 'light' : 'dark' } catch { return 'dark' } })
  useEffect(() => { document.documentElement.dataset.theme = theme; try { localStorage.setItem('aegis-theme', theme) } catch { /* private window: the choice lasts until the page closes */ } }, [theme])
  return [theme, () => setTheme(theme === 'dark' ? 'light' : 'dark')] as const
}

class Boundary extends Component<{ children: ReactNode }, { error: unknown }> {
  state = { error: null as unknown }
  static getDerivedStateFromError(error: unknown) { return { error } }
  render() { return this.state.error ? <Problem error="This page ran into a problem. Your data is safe." onRetry={() => this.setState({ error: null })} /> : this.props.children }
}

function Notifications() {
  const query = useApi<Notice[]>('/notifications', undefined, { refetchInterval: 60_000 })
  const read = useChange(() => api.post('/notifications/read'))
  const items = query.data ?? [], unread = items.filter((n) => !n.read_at).length
  return (
    <Menu label={`Notifications, ${unread} unread`} trigger={<span className="relative"><Bell className="size-5" />{unread > 0 && <span className="absolute -top-1.5 -right-1.5 min-w-4 rounded-full bg-accent-fill px-1 text-center text-[11px] leading-4 font-semibold text-on-accent">{unread}</span>}</span>}>
      <MenuLabel>Notifications</MenuLabel>
      {items.length === 0 && <p className="px-3 pt-1 pb-3 text-soft">Nothing new.</p>}
      {items.map((n) => <MenuItem key={n.id} to={n.link}><span aria-hidden className={cx('size-2 shrink-0 rounded-full', n.read_at ? 'bg-transparent' : 'bg-accent')} /><span className="min-w-0"><span className="block text-[14px] leading-snug">{n.title}</span><span className="text-[13px] text-muted">{ago(n.created_at)}</span></span></MenuItem>)}
      {unread > 0 && <><MenuLine /><MenuItem onSelect={() => read.mutate()}><Check className="size-4" />Mark all as read</MenuItem></>}
    </Menu>
  )
}

export default function Layout() {
  const { session, can, accept, signOut } = useSession()
  const [theme, flip] = useTheme()
  const location = useLocation()
  const [openAt, setOpenAt] = useState<string | null>(null)
  const [searching, setSearching] = useState(false)
  const menu = openAt === location.key // going to another page closes the menu
  const change = useChange((run: () => Promise<Session>) => run(), undefined, { onSuccess: (s) => accept(s) })
  useEffect(() => {
    const key = (e: KeyboardEvent) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setSearching(true) } }
    addEventListener('keydown', key)
    return () => removeEventListener('keydown', key)
  }, [])
  useEffect(() => { scrollTo(0, 0) }, [location.pathname])
  const items = NAV.filter((n) => can(n.need)), org = session?.organization

  return (
    <div className="min-h-dvh md:grid md:grid-cols-[68px_minmax(0,1fr)] xl:grid-cols-[240px_minmax(0,1fr)]">
      <a href="#main" className="sr-only z-50 rounded bg-accent-fill px-3 py-1 text-on-accent focus:not-sr-only focus:absolute focus:top-2 focus:left-2">Skip to content</a>
      <aside className={cx('fixed inset-0 z-30 overflow-y-auto bg-panel md:sticky md:top-0 md:block md:h-dvh md:border-r md:border-line', menu ? 'block' : 'hidden')}>
        <div className="flex h-16 items-center gap-3 px-5 md:max-xl:justify-center md:max-xl:px-0"><img src={`${import.meta.env.BASE_URL}icon.svg`} alt="" className="size-8" /><span className="title text-[17px] tracking-wide md:max-xl:hidden">AEGIS ONE</span><button type="button" aria-label="Close menu" className="ml-auto p-1 md:hidden" onClick={() => setOpenAt(null)}><X /></button></div>
        <nav aria-label="Main" className="space-y-0.5 px-3 py-2">
          {items.map(({ to, label, icon: Icon }) => <NavLink key={to} to={to} end={to === '/'} title={label} className={({ isActive }) => cx('flex items-center gap-3 rounded-control px-3 py-2.5 md:max-xl:justify-center md:max-xl:px-0', isActive ? 'bg-raised font-semibold text-ink [&>svg]:text-accent' : 'text-soft hover:bg-raised/60 hover:text-ink')}><Icon aria-hidden className="size-[18px] shrink-0" /><span className="md:max-xl:sr-only">{label}</span></NavLink>)}
        </nav>
      </aside>
      <div className="min-w-0">
        {org?.is_demo && <p className="bg-medium/15 px-4 py-1.5 text-center text-[14px] text-medium">Sample data. Nothing here is real.</p>}
        <header className="sticky top-0 z-20 flex h-16 items-center gap-1 border-b border-line bg-ground px-3 md:px-6">
          <button type="button" aria-label="Open menu" className="p-2 md:hidden" onClick={() => setOpenAt(location.key)}><MenuIcon className="size-5" /></button>
          <Menu align="start" label="Switch organization" trigger={<><Building2 aria-hidden className="size-[18px] max-sm:hidden" /><span className="max-w-40 truncate font-medium text-ink max-sm:max-w-24">{org?.name ?? 'No organization'}</span><ChevronsUpDown aria-hidden className="size-4" /></>}>
            <MenuLabel>Your organizations</MenuLabel>
            {session?.organizations?.map((o) => <MenuItem key={o.id} onSelect={() => change.mutate(() => api.post<Session>('/auth/switch-organization', { organization_id: o.id }))}><span className="min-w-0 flex-1 truncate">{o.name}</span>{o.id === org?.id && <Check className="size-4 text-accent" />}</MenuItem>)}
          </Menu>
          <button type="button" className="ml-auto flex items-center gap-2.5 rounded-control border border-line px-3 py-1.5 text-[14px] text-muted hover:text-ink lg:min-w-64" onClick={() => setSearching(true)}><Search aria-hidden className="size-4" /><span className="max-lg:sr-only">Search</span><kbd className="ml-auto text-[13px] max-lg:hidden">Ctrl K</kbd></button>
          <Notifications />
          <NavLink to="/docs" aria-label="Documentation" title="Documentation" className="rounded-control p-2 text-soft hover:bg-raised hover:text-ink max-sm:hidden"><BookOpen className="size-5" /></NavLink>
          <button type="button" aria-label={theme === 'dark' ? 'Use light theme' : 'Use dark theme'} className="rounded-control p-2 text-soft hover:bg-raised hover:text-ink" onClick={flip}>{theme === 'dark' ? <Sun className="size-5" /> : <Moon className="size-5" />}</button>
          <Menu label="Your profile" trigger={<CircleUser className="size-5" />}>
            <div className="px-3 py-2"><p className="font-medium">{session?.user.full_name}</p><p className="text-[14px] text-muted">{session?.role && ROLE_NAMES[session.role]}</p></div><MenuLine />
            <MenuItem to="/settings/account"><CircleUser className="size-4" />My account</MenuItem><MenuItem to="/docs"><BookOpen className="size-4" />Documentation</MenuItem>
            {DEMO ? <><MenuLine /><MenuLabel>See the demo as</MenuLabel>{(Object.keys(ROLE_NAMES) as Role[]).map((r) => <MenuItem key={r} onSelect={() => change.mutate(() => api.post<Session>('/demo/role', { role: r }))}><span className="flex-1">{ROLE_NAMES[r]}</span>{r === session?.role && <Check className="size-4 text-accent" />}</MenuItem>)}</> : <><MenuLine /><MenuItem onSelect={() => void signOut()}><LogOut className="size-4" />Sign out</MenuItem></>}
          </Menu>
        </header>
        {searching && <Palette pages={items} onClose={() => setSearching(false)} />}
        <main id="main" tabIndex={-1} className="mx-auto max-w-[1360px] px-4 py-6 outline-none md:px-6 md:py-8"><Problem error={change.error} /><Boundary key={location.pathname}><Outlet /></Boundary></main>
      </div>
    </div>
  )
}
