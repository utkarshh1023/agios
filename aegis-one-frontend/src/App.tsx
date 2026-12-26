import { lazy, Suspense } from 'react'
import { Navigate, Route, Routes } from 'react-router'
import Layout from './components/Layout'
import { Empty, LinkButton, Skeleton } from './components/ui'
import { useSession } from './lib/session'

const from = <K extends string>(load: () => Promise<Record<K, React.ComponentType>>, name: K) => lazy(() => load().then((m) => ({ default: m[name] })))
const Overview = lazy(() => import('./features/Overview')), Auth = lazy(() => import('./features/Auth')), Paths = lazy(() => import('./features/AttackPaths')), Analyst = lazy(() => import('./features/Analyst')), Cloud = lazy(() => import('./features/Cloud')), Compliance = lazy(() => import('./features/Compliance')), Docs = lazy(() => import('./features/Docs'))
const SetupRequired = from(() => import('./features/Auth'), 'SetupRequired'), NoOrganization = from(() => import('./features/Auth'), 'NoOrganization')
const threats = () => import('./features/Threats'), surface = () => import('./features/Surface'), vulns = () => import('./features/Vulnerabilities'), incidents = () => import('./features/Incidents'), reports = () => import('./features/Reports'), settings = () => import('./features/Settings')
const Alerts = from(threats, 'Alerts'), AlertPage = from(threats, 'AlertPage'), Events = from(threats, 'Events'), Rules = from(threats, 'Rules')
const Assets = from(surface, 'Assets'), AssetPage = from(surface, 'AssetPage'), Domains = from(surface, 'Domains')
const Vulnerabilities = from(vulns, 'Vulnerabilities'), VulnerabilityPage = from(vulns, 'VulnerabilityPage')
const Incidents = from(incidents, 'Incidents'), IncidentPage = from(incidents, 'IncidentPage'), Reports = from(reports, 'Reports'), ReportPage = from(reports, 'ReportPage')
const SettingsLayout = from(settings, 'SettingsLayout'), OrganizationSettings = from(settings, 'OrganizationSettings'), Members = from(settings, 'Members'), ScoreSettings = from(settings, 'ScoreSettings'), Sources = from(settings, 'Sources'), Audit = from(settings, 'Audit'), Account = from(settings, 'Account')

function Need({ permission, children }: { permission: string; children: React.ReactNode }) {
  return useSession().can(permission) ? children : <Empty title="Your role does not include this page">Ask an owner or security administrator if you need it.</Empty>
}
const page = (path: string, permission: string, element: React.ReactNode) => <Route path={path} element={<Need permission={permission}>{element}</Need>} />

export default function App() {
  const { session, loading } = useSession()
  if (loading) return <Skeleton rows={6} />
  return <Suspense fallback={<Skeleton rows={8} />}>{!session ? <Auth /> : session.mfa_setup_required ? <SetupRequired /> : !session.organization ? <NoOrganization /> : <Routes><Route element={<Layout />}>
    <Route index element={<Overview />} />
    {page('threats', 'alerts:read', <Alerts />)}{page('threats/events', 'events:read', <Events />)}{page('threats/rules', 'rules:read', <Rules />)}{page('threats/:id', 'alerts:read', <AlertPage />)}
    {page('attack-surface', 'assets:read', <Assets />)}{page('attack-surface/domains', 'assets:read', <Domains />)}{page('attack-surface/:id', 'assets:read', <AssetPage />)}
    {page('vulnerabilities', 'vulns:read', <Vulnerabilities />)}{page('vulnerabilities/:id', 'vulns:read', <VulnerabilityPage />)}
    {page('attack-paths', 'graph:read', <Paths />)}{page('analyst', 'ai:use', <Analyst />)}{page('cloud', 'cloud:read', <Cloud />)}
    {page('incidents', 'incidents:read', <Incidents />)}{page('incidents/:id', 'incidents:read', <IncidentPage />)}
    {page('compliance', 'compliance:read', <Compliance />)}{page('reports', 'reports:read', <Reports />)}{page('reports/:id', 'reports:read', <ReportPage />)}
    <Route path="docs" element={<Docs />} />
    <Route path="settings" element={<SettingsLayout />}><Route index element={<OrganizationSettings />} />{page('members', 'members:read', <Members />)}{page('score', 'dashboard:read', <ScoreSettings />)}{page('sources', 'sources:manage', <Sources />)}{page('audit', 'audit:read', <Audit />)}<Route path="account" element={<Account />} /></Route>
    <Route path="login" element={<Navigate to="/" replace />} />
    <Route path="*" element={<Empty title="This page does not exist" action={<LinkButton to="/" kind="primary">Go to the overview</LinkButton>} />} />
  </Route></Routes>}</Suspense>
}
