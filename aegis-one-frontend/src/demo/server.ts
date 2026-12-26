/**
 * Stands in for the Java service in demo builds. Same paths, shapes and permission checks as docs/03-api.md,
 * on sample data held in memory. Reloading the page starts again. Never part of a normal build.
 */
import { ApiError } from '../lib/api'
import { checkFactor, posture, priority, threatFactor, vulnerabilityFactor, WEIGHTS } from '../lib/scoring'
import { plural, ROLE_NAMES, words } from '../lib/format'
import type * as T from '../lib/types'
import { answer } from './analyst'
import { attackPaths } from './paths'
import { reportBody } from './reports'
import * as seed from './seed'

const { past, ahead, token } = seed
const READ = ['org', 'members', 'dashboard', 'assets', 'vulns', 'events', 'alerts', 'rules', 'graph', 'cloud', 'incidents', 'compliance', 'reports'].map((x) => `${x}:read`)
const ANALYST = [...READ, 'scans:run', 'vulns:write', 'alerts:write', 'ai:use', 'incidents:write', 'reports:create']
const ADMIN = [...ANALYST, 'members:manage', 'audit:read', 'score:configure', 'assets:write', 'domains:manage', 'rules:write', 'sources:manage', 'cloud:manage', 'actions:approve', 'compliance:write']
export const ROLE_PERMISSIONS: Record<T.Role, string[]> = { VIEWER: READ, ANALYST, SECURITY_ADMIN: ADMIN, OWNER: [...ADMIN, 'org:manage'] }
const RANK: Record<T.Role, number> = { VIEWER: 0, ANALYST: 1, SECURITY_ADMIN: 2, OWNER: 3 }
export const SEVERITIES: T.Severity[] = ['critical', 'high', 'medium', 'low']
const CLOSED = ['remediated', 'accepted_risk', 'false_positive']
const OPEN_INCIDENT = ['open', 'investigating', 'contained']
const OPEN_ALERT = ['open', 'acknowledged']
const DEMO_OFF = 'This is a demo organization, so it never contacts real systems.'

const ORGS: T.Organization[] = [{ id: 'kestrel', name: 'Kestrel Foods', slug: 'kestrel', is_demo: true }, { id: 'labs', name: 'Kestrel Labs (new, empty)', slug: 'labs', is_demo: true }]
const users = seed.PEOPLE.map(([id, full_name, , mfa_enabled, last_login_at]): T.User => ({ id, full_name, mfa_enabled, last_login_at, email: `${full_name.toLowerCase().replace(' ', '.')}@kestrelfoods.example` }))
const me = users[0] as T.User
const person = (id: string | null | undefined): T.Person | null => { const u = users.find((x) => x.id === id); return u ? { id: u.id, full_name: u.full_name } : null }

interface Asset extends Omit<T.Asset, 'risk_score' | 'status' | 'open_findings'> { archived?: boolean; expected_ports?: number[]; software?: T.AssetDetail['software'] }
interface Finding { id: string; cve: string; asset: string; matched: string; status: T.Finding['status']; seen: string; assignee: string | null; closed_at: string | null; history: T.FindingDetail['history'] }
interface Alert extends T.Alert { next_steps: string[]; closed_reason: string | null }

/** Everything one organization owns. A second organization is a second object, so nothing can leak between them. */
function empty() {
  return {
    assets: [] as Asset[], authorizations: [] as T.Authorization[], findings: [] as Finding[], alerts: [] as Alert[], events: [] as T.LogEvent[],
    rules: seed.RULES.map(([code, name, description, severity, tech, p, false_positives, n]): T.DetectionRule => ({ code, name, description, severity, enabled: true, false_positives, alerts_30_days: n, techniques: techniques(tech), parameters: p ? [{ name: p[0], label: p[1], value: p[2], minimum: p[3], maximum: p[4] }] : [] })),
    suppressions: [] as T.Suppression[], links: [] as { id: string; from: string; to: string; relation: string; weakness: T.AssetLink['weakness']; note: string; fix: string }[], files: new Map<string, Blob>(), consent: false, quiet: { enabled: false, start_hour: 8, end_hour: 20, timezone: 'UTC' } as T.QuietHours,
    incidents: [] as T.IncidentDetail[], graph: { nodes: [], edges: [], collected_at: past() } as T.Graph,
    cloud: [] as T.CloudAccount[], cloudFindings: [] as T.CloudFinding[], controls: [] as T.Control[], reports: [] as T.Report[],
    members: [{ user: me, role: 'OWNER', status: 'active', joined_at: past(1) }] as T.Member[], invitations: [] as T.Invitation[],
    audit: [] as T.AuditEntry[], sources: [] as T.LogSource[], notices: [] as T.Notice[], conversations: [] as T.Conversation[], questions: 0, weights: { ...WEIGHTS }, name: '',
  }
}
export type Store = ReturnType<typeof empty>
function techniques(ids: string[]) { return ids.map((id) => ({ id, name: seed.TECHNIQUES[id] ?? id })) }

function kestrel(): Store {
  const s = empty()
  s.name = 'Kestrel Foods'
  s.members = seed.PEOPLE.map(([id, , role], i) => ({ user: users.find((u) => u.id === id) as T.User, role, status: 'active', joined_at: past(200 - i * 30) }))
  s.authorizations = [
    { id: 'auth-main', scope_kind: 'domain', scope_value: 'kestrelfoods.example', method: 'dns_txt', status: 'verified', challenge: null, verified_at: past(48), expires_at: ahead(42) },
    { id: 'auth-aws', scope_kind: 'cidr', scope_value: '203.0.113.0/26', method: 'cloud_account', status: 'verified', challenge: null, verified_at: past(48), expires_at: ahead(42) },
    { id: 'auth-new', scope_kind: 'domain', scope_value: 'kestrel-recipes.example', method: 'dns_txt', status: 'pending', challenge: `aegis-verify=${token(24)}`, verified_at: null, expires_at: null },
  ]
  s.assets = seed.ASSETS.map(([id, kind, name, address, environment, criticality, business_impact, internet_exposed, owner, source, tags, hours]) => ({
    id, kind, name, address, environment, criticality, business_impact, internet_exposed, owner: person(owner), source, tags: tags ? tags.split(',') : [],
    authorization_id: name.endsWith('kestrelfoods.example') ? 'auth-main' : null, last_scanned_at: hours === null ? null : past(0, hours),
  }))
  s.findings = seed.FINDINGS.map(([cve, asset, matched, status, days, who], i) => {
    const seen = past(days, 2), closed_at = CLOSED.includes(status) ? past(Math.max(3, days - 14)) : null
    const history: T.FindingDetail['history'] = [{ at: seen, actor: 'AEGIS ONE', from: null, to: 'open', note: 'Found by comparing installed versions.' }]
    if (status !== 'open') history.push({ at: closed_at ?? past(1), actor: person(who)?.full_name ?? 'Daniel Fernandes', from: 'open', to: status, note: status === 'accepted_risk' ? 'Test site only. Not reachable with real data.' : status === 'remediated' ? 'Updated and confirmed.' : 'Update is being tested.' })
    return { id: `fnd-${i + 1}`, cve, asset, matched, status: status as T.Finding['status'], seen, assignee: who, closed_at, history }
  })
  s.alerts = seed.ALERTS.map((a, i) => ({
    id: `alt-${i + 1}`, origin: a.origin, rule_code: a.rule, certainty: a.origin === 'anomaly' ? 'potential' : 'confirmed', title: a.title, explanation: a.why, severity: a.severity, status: a.status as T.Alert['status'],
    entity: a.entity, techniques: techniques(a.tech), asset: a.asset ? { id: a.asset, name: s.assets.find((x) => x.id === a.asset)?.name ?? '' } : null, incident_id: a.incident ? `inc-${a.incident}` : null, incident_number: a.incident,
    event_count: a.events, first_seen_at: past(0, 0, a.minutes + 8), last_seen_at: past(0, 0, a.minutes), assignee: a.incident === 12 ? person('daniel') : null, next_steps: a.next, closed_reason: a.status === 'resolved' ? 'The firewall refused every attempt.' : a.status === 'false_positive' ? 'Kiran was on call.' : null,
  }))
  s.events = seed.buildEvents()
  s.incidents = seed.INCIDENTS.map((x) => {
    const at = (minutes: number) => past(0, 0, Math.max(1, minutes))
    const timeline: T.TimelineEntry[] = [{ id: `t-${x.number}-1`, at: at(x.created), kind: 'created', actor: x.origin === 'correlation' ? null : 'Kiran Banerjee', body: x.origin === 'correlation' ? 'Opened automatically: several detection rules agree.' : 'Opened by hand.' }]
    if (x.who) timeline.push({ id: `t-${x.number}-2`, at: at(x.created - 6), kind: 'assignment', actor: 'Asha Rao', body: `Assigned to ${person(x.who)?.full_name}.` })
    if (x.number === 12) timeline.push({ id: 't-12-3', at: at(38), kind: 'note', actor: 'Daniel Fernandes', body: 'Nobody on the team created support2. Treating this as a real break-in.' })
    if (x.number === 11) timeline.push({ id: 't-11-3', at: at(290), kind: 'action', actor: 'Asha Rao', body: 'Approved: isolate ws-finance-03. Done.' })
    if (x.resolution) timeline.push({ id: `t-${x.number}-9`, at: at(x.resolved ?? 1), kind: 'status', actor: person(x.who)?.full_name ?? null, body: `Resolved. ${x.resolution}` })
    return {
      id: `inc-${x.number}`, number: x.number, title: x.title, summary: x.summary, severity: x.severity, status: x.status as T.IncidentStatus, origin: x.origin, assignee: person(x.who), alert_count: 0, created_at: at(x.created), updated_at: timeline.at(-1)?.at ?? at(x.created),
      resolved_at: x.resolved ? at(x.resolved) : null, resolution: x.resolution ?? null, alerts: [], timeline, evidence: [], playbook: seed.PLAYBOOKS[x.number === 11 ? 1 : 0] ?? null,
      actions: x.number === 12 ? [{ id: 'act-1', action_type: 'disable_user', title: 'Disable an account', target: 'support2', impact: 'support2 is signed out everywhere. No known service uses it.', status: 'proposed', proposed_by: 'AEGIS ONE', proposed_at: at(60), decided_by: null, decided_at: null, expires_at: ahead(1), result: null }]
        : x.number === 11 ? [{ id: 'act-0', action_type: 'isolate_host', title: 'Isolate a computer', target: 'ws-finance-03', impact: 'The computer loses its network.', status: 'succeeded', proposed_by: 'AEGIS ONE', proposed_at: at(312), decided_by: 'Asha Rao', decided_at: at(290), expires_at: ahead(0), result: 'Sample record: ws-finance-03 isolated.' }] : [],
    }
  })
  s.graph = { nodes: seed.NODES, edges: seed.EDGES, collected_at: past(0, 6) }
  s.cloud = [{ id: 'aws-1', account_ref: '123456789012', display_name: 'Production', role_arn: 'arn:aws:iam::123456789012:role/aegis-one-readonly', regions: ['ap-south-1'], status: 'connected', last_assessed_at: past(0, 6), external_id: 'b7e0c1f4-3f0e-4a51-9b1c-52b0ad2f6f10', score: null, resources: 43 }]
  s.cloudFindings = seed.CLOUD.flatMap(([code, category, title, severity, , failed, remediation]) => failed.map(([resource, region, evidence], i): T.CloudFinding => ({ id: `cf-${code}-${i}`, check_code: code, category, severity, status: 'open', title: seed.CLOUD_PROBLEM[code] ?? title, resource, region, evidence, remediation, first_seen_at: past(20), last_seen_at: past(0, 6) })))
  s.controls = seed.CONTROLS.map(([framework, reference, area, summary, verification, , human_result, note], i) => ({
    id: `ctl-${i + 1}`, framework, reference, area, summary, verification, automated_result: null, automated_detail: null, human_result, reviewed_by: human_result ? 'Daniel Fernandes' : null, reviewed_at: human_result ? past(30 + i) : null, note, status: 'to_review', evidence: [], fix_link: null,
  }))
  s.reports = [{ id: 'rep-1', kind: 'executive', title: 'Executive summary', status: 'ready', requested_by: 'Asha Rao', created_at: past(7) }]
  s.sources = [['linux', 'Linux servers', 4120], ['windows', 'Office computers', 2210], ['json', 'VPN gateway', 860], ['app', 'Web shop access log', 15230]].map(([kind, name, n], i) => ({ id: `src-${i}`, name: String(name), kind: String(kind), key_prefix: `aeg_${token(6)}`, is_active: true, last_seen_at: past(0, 0, i + 1), events_24h: Number(n) }))
  s.notices = [
    { id: 'n1', kind: 'incident', title: 'Critical incident: possible break-in on web-01', link: '/incidents/inc-12', created_at: past(0, 0, 61), read_at: null },
    { id: 'n2', kind: 'action', title: 'Waiting for your approval: disable support2', link: '/incidents/inc-12', created_at: past(0, 0, 60), read_at: null },
    { id: 'n3', kind: 'certificate', title: 'Certificate of shop.kestrelfoods.example expires in 9 days', link: '/attack-surface/shop', created_at: past(0, 9), read_at: null },
    { id: 'n4', kind: 'incident', title: 'INC-11 is contained', link: '/incidents/inc-11', created_at: past(0, 5), read_at: past(0, 2) },
  ]
  ;([[0, 0, 4, 'Asha Rao', 'session.started', null], [0, 0, 38, 'Daniel Fernandes', 'incident.note_added', 'INC-12'], [0, 0, 55, 'Asha Rao', 'incident.assigned', 'INC-12'], [0, 1, 2, 'Daniel Fernandes', 'session.started', null], [0, 4, 50, 'Asha Rao', 'action.approved', 'ws-finance-03'], [0, 5, 2, 'Meera Iyer', 'incident.status_changed', 'INC-11'], [1, 0, 0, 'Daniel Fernandes', 'vulnerability.status_changed', 'CVE-2023-44487'], [2, 0, 0, 'Asha Rao', 'member.role_changed', 'Lena Vogt'], [6, 0, 0, 'Lena Vogt', 'rule.changed', 'AUTH-001']] as const)
    .forEach(([d, h, m, actor, action, target], i) => s.audit.push({ id: 900 - i, occurred_at: past(d, h, m), actor, action, target_id: target, outcome: action === 'rule.changed' ? 'denied' : 'success', ip: '10.20.1.14' }))
  return s
}

let stores: Record<string, Store> = { kestrel: kestrel(), labs: { ...empty(), name: 'Kestrel Labs (new, empty)' } }
let current = 'kestrel', role: T.Role = 'OWNER', serial = 1000
export function resetDemo() { stores = { kestrel: kestrel(), labs: { ...empty(), name: 'Kestrel Labs (new, empty)' } }; current = 'kestrel'; role = 'OWNER' }
const nextId = (prefix: string) => `${prefix}-${++serial}`
const now = () => new Date().toISOString()

export const demoSession = (): T.Session => ({ access_token: 'demo', expires_in: 600, user: me, organization: org(), role, permissions: ROLE_PERMISSIONS[role], organizations: ORGS.map((o) => ({ ...o, name: stores[o.id]?.name ?? o.name })) })
const org = (): T.Organization => { const o = ORGS.find((x) => x.id === current) ?? ORGS[0] as T.Organization; return { ...o, name: stores[current]?.name ?? o.name } }

// --- Derived views: nothing below is stored, so numbers on different pages always agree. ---

const asset = (s: Store, id: string) => found(s.assets.find((a) => a.id === id && !a.archived), 'Asset')
function found<X>(value: X | undefined, what: string): X {
  if (value === undefined) throw new ApiError(404, `${what} not found.`, 'not_found')
  return value
}
export function viewFinding(s: Store, f: Finding): T.Finding {
  const cve = seed.CVES[f.cve], a = s.assets.find((x) => x.id === f.asset)
  if (!cve || !a) throw new ApiError(500, 'Broken sample data')
  const p = priority({ cvss: cve.cvss, epss: cve.epss, known_exploited: cve.kev, criticality: a.criticality, exposed: a.internet_exposed, impact: a.business_impact })
  const due = new Date(new Date(f.seen).getTime() + p.due_in_days * 86_400_000).toISOString()
  return { id: f.id, cve_id: f.cve, title: cve.title, asset: { id: a.id, name: a.name, internet_exposed: a.internet_exposed }, matched_on: f.matched, confidence: 'confirmed', status: f.status, priority: p, cvss_score: cve.cvss, epss: cve.epss, known_exploited: cve.kev, assignee: person(f.assignee), due_on: due, overdue: !CLOSED.includes(f.status) && due < now(), first_seen_at: f.seen, closed_at: f.closed_at }
}
export const openFindings = (s: Store) => s.findings.filter((f) => !CLOSED.includes(f.status)).map((f) => viewFinding(s, f)).sort((a, b) => b.priority.score - a.priority.score)
const count = <X,>(items: X[], key: (x: X) => string) => items.reduce<Record<string, number>>((t, x) => ({ ...t, [key(x)]: (t[key(x)] ?? 0) + 1 }), {})
const bands = (c: Record<string, number>) => Object.fromEntries([...SEVERITIES, 'informational'].map((k) => [k, c[k] ?? 0])) as Record<T.Severity, number>

function checksOf(id: string): T.AssetCheck[] {
  const surface = seed.SURFACE[id]
  return surface ? Object.values(seed.CHECKS).map((c) => ({ ...c, title: c.code === 'tls_valid' && !surface.failed.includes('tls_valid') ? 'Certificate is valid for more than 21 days' : c.title, passed: !surface.failed.includes(c.code as keyof typeof seed.CHECKS) })) : []
}
export function viewAsset(s: Store, a: Asset): T.Asset {
  const mine = openFindings(s).filter((f) => f.asset.id === a.id), failed = checksOf(a.id).filter((c) => !c.passed)
  const hot = s.alerts.some((x) => x.asset?.id === a.id && OPEN_ALERT.includes(x.status) && ['critical', 'high'].includes(x.severity))
  const risk = Math.min(100, Math.max(mine[0]?.priority.score ?? 0, hot ? 85 : 0, failed.length * 12))
  return { ...a, open_findings: mine.length, risk_score: risk, status: a.last_scanned_at === null ? 'unknown' : risk >= 80 ? 'at_risk' : risk >= 35 ? 'attention' : 'healthy' }
}
const liveAssets = (s: Store) => s.assets.filter((a) => !a.archived).map((a) => viewAsset(s, a))

function cloudChecks(s: Store): T.CloudCheck[] {
  return s.cloud.length ? seed.CLOUD.map(([code, category, title, severity, passed, failed]) => { const open = s.cloudFindings.filter((f) => f.check_code === code && f.status !== 'resolved').length; return { code, category, title, severity, passed: passed + failed.length - open, failed: open } }) : []
}
const weigh = (checks: { severity: T.Severity; passed: number; failed: number }[]) =>
  checkFactor(checks.reduce<Record<string, number>>((t, c) => ({ ...t, [c.severity]: (t[c.severity] ?? 0) + c.passed }), {}), checks.reduce<Record<string, number>>((t, c) => ({ ...t, [c.severity]: (t[c.severity] ?? 0) + c.failed }), {}))

export function score(s: Store): T.Score {
  const open = openFindings(s), assets = liveAssets(s)
  const incidents = s.incidents.filter((i) => OPEN_INCIDENT.includes(i.status))
  const loose = s.alerts.filter((a) => OPEN_ALERT.includes(a.status) && a.certainty === 'confirmed' && !a.incident_id)
  const surface = assets.flatMap((a) => checksOf(a.id)).map((c) => ({ severity: c.severity, passed: c.passed ? 1 : 0, failed: c.passed ? 0 : 1 }))
  const active = s.members.filter((m) => m.status === 'active'), admins = active.filter((m) => RANK[m.role] >= 2)
  const share = (list: T.Member[], test: (m: T.Member) => boolean) => (list.length ? list.filter(test).length / list.length : 1)
  const mfa = share(active, (m) => m.user.mfa_enabled)
  const factors: T.Score['factors'] = {
    vulnerabilities: s.assets.some((a) => seed.SOFTWARE[a.id]) ? vulnerabilityFactor(count(open, (f) => f.priority.band), count(open.filter((f) => f.overdue), (f) => f.priority.band), assets.length) : null,
    threats: s.sources.length ? threatFactor({ ...Object.fromEntries(SEVERITIES.map((v) => [`incident_${v}`, incidents.filter((i) => i.severity === v).length])), ...Object.fromEntries(SEVERITIES.map((v) => [`alert_${v}`, loose.filter((a) => a.severity === v).length])) }) : null,
    exposure: weigh(surface), cloud: weigh(cloudChecks(s)),
    access: 60 * mfa + 20 * share(admins, (m) => m.user.mfa_enabled) + 20 * share(active, (m) => !!m.user.last_login_at && m.user.last_login_at > past(90)),
  }
  const failed = surface.filter((c) => c.failed).length
  return {
    ...posture(factors, incidents.some((i) => i.severity === 'critical'), s.weights), factors, weights: s.weights,
    explain: {
      vulnerabilities: factors.vulnerabilities === null ? 'Not measured. Add the software your systems use.' : `${plural(open.length, 'open vulnerability', 'open vulnerabilities')}, ${open.filter((f) => f.overdue).length} overdue.`,
      threats: factors.threats === null ? 'Not measured. Connect a log source.' : `${plural(incidents.length, 'open incident')} and ${plural(loose.length, 'other confirmed alert')}.`,
      exposure: factors.exposure === null ? 'Not measured. Add and verify a domain.' : `${surface.length - failed} of ${surface.length} checks passed on internet-facing systems.`,
      cloud: factors.cloud === null ? 'Not measured. Connect an AWS account.' : `${plural(cloudChecks(s).reduce((t, c) => t + c.failed, 0), 'problem')} found in AWS.`,
      access: `${Math.round(mfa * 100)}% of members use two-step sign-in.`,
    },
  }
}

function nextSteps(s: Store): T.NextStep[] {
  const out: T.NextStep[] = []
  const action = s.incidents.flatMap((i) => i.actions.filter((a) => a.status === 'proposed').map((a) => ({ i, a })))[0]
  if (action) out.push({ id: 'action', title: `Decide: ${action.a.title.toLowerCase()} (${action.a.target})`, why: action.a.impact, link: `/incidents/${action.i.id}`, severity: action.i.severity })
  const f = openFindings(s)[0]
  if (f) out.push({ id: f.id, title: `Fix ${f.title} on ${f.asset.name}`, why: seed.CVES[f.cve_id]?.fix ?? '', link: `/vulnerabilities/${f.id}`, severity: f.priority.band })
  const cert = s.assets.map((a) => ({ a, c: checksOf(a.id).find((c) => c.code === 'tls_valid' && !c.passed) })).find((x) => x.c)
  if (cert) out.push({ id: 'cert', title: `Renew the certificate of ${cert.a.name}`, why: `It expires in ${seed.SURFACE[cert.a.id]?.days} days. After that, visitors see a warning.`, link: `/attack-surface/${cert.a.id}`, severity: 'high' })
  const cloud = s.cloudFindings.find((x) => x.status === 'open' && x.severity === 'high')
  if (cloud) out.push({ id: cloud.id, title: `Close remote access to ${cloud.resource}`, why: cloud.remediation, link: '/cloud', severity: 'high' })
  if (!s.assets.length) out.push({ id: 'a', title: 'Add your first system', why: 'Start with the domain your customers use.', link: '/attack-surface', severity: 'low' })
  if (!s.sources.length) out.push({ id: 'b', title: 'Connect a log source', why: 'AEGIS ONE can then watch for attacks.', link: '/settings/sources', severity: 'low' })
  if (!s.cloud.length) out.push({ id: 'c', title: 'Connect your AWS account', why: 'Read-only access is enough.', link: '/cloud', severity: 'low' })
  return out.slice(0, 3)
}

const ACTIVITY: Record<string, string> = {
  'session.started': 'signed in', 'incident.note_added': 'added a note to', 'incident.assigned': 'assigned', 'incident.status_changed': 'changed the status of', 'action.approved': 'approved an action on', 'action.rejected': 'rejected an action on',
  'vulnerability.status_changed': 'updated', 'member.role_changed': 'changed the role of', 'rule.changed': 'tried to change',
}
const incidentView = (s: Store, i: T.IncidentDetail): T.IncidentDetail => { const alerts = s.alerts.filter((a) => a.incident_id === i.id); return { ...i, alerts, alert_count: alerts.length, timeline: [...i.timeline].sort((a, b) => b.at.localeCompare(a.at)) } }
export const incidents = (s: Store) => s.incidents.map((i) => incidentView(s, i)).sort((a, b) => b.number - a.number)

function overview(s: Store): T.Overview {
  const open = openFindings(s), assets = liveAssets(s), active = s.incidents.filter((i) => OPEN_INCIDENT.includes(i.status))
  return {
    updated_at: now(), score: score(s), previous_score: s.assets.length ? 71 : null, active_threats: s.alerts.filter((a) => OPEN_ALERT.includes(a.status) && ['critical', 'high'].includes(a.severity)).length,
    open_vulnerabilities: open.length, overdue_vulnerabilities: open.filter((f) => f.overdue).length, monitored_assets: assets.length, critical_incidents: active.filter((i) => i.severity === 'critical').length, open_incidents: active.length,
    vulnerabilities_by_band: bands(count(open, (f) => f.priority.band)), assets_by_status: { healthy: 0, attention: 0, at_risk: 0, unknown: 0, ...count(assets, (a) => a.status) },
    recent_incidents: incidents(s).slice(0, 4), recent_alerts: [...s.alerts].sort((a, b) => b.last_seen_at.localeCompare(a.last_seen_at)).slice(0, 5), next_steps: nextSteps(s),
    activity: s.audit.slice(0, 5).map((e) => ({ id: String(e.id), at: e.occurred_at, actor: e.actor, text: `${ACTIVITY[e.action] ?? words(e.action.replace('.', ' ')).toLowerCase()}${e.target_id ? ` ${e.target_id}` : ''}` })),
  }
}

function trends(s: Store, days: number): T.TrendPoint[] {
  const slots = days === 1 ? 24 : days, size = days === 1 ? 3_600_000 : 86_400_000, start = Math.floor(Date.now() / size) * size - (slots - 1) * size
  return Array.from({ length: slots }, (_, i) => {
    const from = start + i * size, wave = Math.abs(Math.sin(from / size * 12.9898) * 43758.5453) % 1
    const inSlot = (v: string) => { const t = new Date(v).getTime(); return t >= from && t < from + size }
    const real = count(s.alerts.filter((a) => inSlot(a.first_seen_at)), (a) => a.severity)
    const older = days > 1 && i < slots - 2 && s.alerts.length ? 1 : 0
    return { at: new Date(from).toISOString(), events: s.events.length ? Math.round((days === 1 ? 900 : 21_000) * (0.75 + wave * 0.5)) : 0, critical: (real.critical ?? 0) + older * (wave > 0.94 ? 1 : 0), high: (real.high ?? 0) + older * Math.floor(wave * 2.2), medium: (real.medium ?? 0) + older * Math.floor(wave * 7 % 3), low: (real.low ?? 0) + older * Math.floor(wave * 13 % 4) }
  })
}

const AUTO: Record<string, (s: Store) => [boolean | null, string, string]> = {
  mfa: (s) => { const without = s.members.filter((m) => m.status === 'active' && !m.user.mfa_enabled).length; return [without === 0, without ? `${plural(without, 'member')} without two-step sign-in.` : 'Every member uses two-step sign-in.', '/settings/members'] },
  cloud_iam: (s) => [s.cloud.length ? !s.cloudFindings.some((f) => f.check_code === 'IAM_WILDCARD' && f.status === 'open') : null, 'AWS roles compared with the rule "no role may do everything".', '/cloud'],
  surface: (s) => [s.assets.length ? !s.assets.some((a) => checksOf(a.id).some((c) => c.code === 'services' && !c.passed)) : null, 'Open ports on internet-facing systems, last scan.', '/attack-surface'],
  tls: (s) => [s.assets.length ? !s.assets.some((a) => checksOf(a.id).some((c) => c.code === 'tls_modern' && !c.passed)) : null, 'TLS versions accepted by internet-facing systems.', '/attack-surface'],
  vulns: (s) => { const late = openFindings(s).filter((f) => f.overdue).length; return [s.assets.length ? late === 0 : null, late ? `${plural(late, 'vulnerability', 'vulnerabilities')} past the due date.` : 'Nothing is past its due date.', '/vulnerabilities'] },
  logs: (s) => [s.sources.length ? s.sources.every((x) => !x.is_active || (x.last_seen_at ?? '') > past(0, 1)) : null, 'Every log source sent something in the last hour.', '/settings/sources'],
  incidents: (s) => [s.incidents.length ? s.incidents.every((i) => !!i.assignee || !OPEN_INCIDENT.includes(i.status)) : null, 'Every open incident has someone responsible.', '/incidents'],
  owners: (s) => { const none = s.assets.filter((a) => !a.archived && !a.owner).length; return [s.assets.length ? none === 0 : null, none ? `${plural(none, 'system')} without an owner.` : 'Every system has an owner.', '/attack-surface'] },
  trail: (s) => [s.cloud.length ? !s.cloudFindings.some((f) => f.check_code.startsWith('CLOUDTRAIL') && f.status === 'open') : null, 'AWS activity logging and its protection.', '/cloud'],
}
export function controls(s: Store): T.Control[] {
  return s.controls.map((c, i) => {
    const key = seed.CONTROLS[i]?.[5], auto = key ? AUTO[key]?.(s) : undefined
    const automated_result = auto ? (auto[0] === null ? 'no_data' : auto[0] ? 'pass' : 'fail') : null
    // An automatic failure always counts. A pass alone is enough only where no person has to judge.
    const status: T.Control['status'] = c.human_result === 'not_applicable' ? 'not_applicable' : automated_result === 'fail' || c.human_result === 'not_met' ? 'not_met'
      : c.verification === 'automated' ? (automated_result === 'pass' ? 'met' : 'to_review') : c.human_result === 'met' ? 'met' : 'to_review'
    return { ...c, automated_result, automated_detail: auto?.[1] ?? null, fix_link: automated_result === 'fail' ? auto?.[2] ?? null : null, status }
  })
}
function frameworks(s: Store): T.Framework[] {
  const all = controls(s)
  const of = (code: string) => { const mine = all.filter((c) => c.framework === code), n = (x: string) => mine.filter((c) => c.status === x).length; return { met: n('met'), not_met: n('not_met'), to_review: n('to_review'), not_applicable: n('not_applicable') } }
  return [
    { code: 'SOC2', name: 'SOC 2', version: 'Trust Services Criteria', available: true, note: 'A selection of the security and availability criteria, in our own words.', ...of('SOC2') },
    { code: 'ISO27001', name: 'ISO 27001', version: '2022, Annex A', available: true, note: 'A selection of the Annex A controls, in our own words.', ...of('ISO27001') },
    { code: 'CIS', name: 'CIS Controls', version: '8.1', available: false, note: 'Needs a licence from the Center for Internet Security before it can be offered.', ...of('CIS') },
  ]
}

// --- Requests ---

type Args = { s: Store; id: string; id2: string; query: Record<string, string>; body: Record<string, unknown> }
type Route = [method: string, path: RegExp, permission: string | null, run: (a: Args) => unknown]
const text = (v: unknown, label: string, max = 500): string => { const t = typeof v === 'string' ? v.trim() : ''; if (!t) throw new ApiError(400, `${label} is required.`); if (t.length > max) throw new ApiError(400, `${label} is too long.`); return t }
const oneOf = <X extends string>(v: unknown, list: readonly X[], label: string): X => { if (!list.includes(v as X)) throw new ApiError(400, `${label} is not valid.`); return v as X }
const log = (s: Store, action: string, target: string | null = null, outcome: T.AuditEntry['outcome'] = 'success') => { s.audit.unshift({ id: (s.audit[0]?.id ?? 0) + 1, occurred_at: now(), actor: me.full_name, action, target_id: target, outcome, ip: '10.20.1.14' }) }
const off = (what: string) => { throw new ApiError(409, `${DEMO_OFF} ${what}`, 'demo') }
const contains = (q: string | undefined, ...fields: (string | null | undefined)[]) => !q || fields.some((f) => f?.toLowerCase().includes(q.toLowerCase()))
const is = (q: string | undefined, v: string | null | undefined) => !q || q.split(',').includes(v ?? '')
function page<X>(items: X[], q: Record<string, string>): T.Page<X> {
  const limit = Math.min(200, Number(q.limit ?? 50)), from = Number(q.cursor ?? 0)
  return { items: items.slice(from, from + limit), next_cursor: from + limit < items.length ? String(from + limit) : null, total: items.length }
}
const incident = (s: Store, id: string) => found(s.incidents.find((i) => i.id === id), 'Incident')
const note = (i: T.IncidentDetail, kind: string, body: string, actor: string | null = me.full_name) => { i.timeline.push({ id: nextId('t'), at: now(), kind, actor, body }); i.updated_at = now() }
const member = (s: Store, id: string) => { const m = found(s.members.find((x) => x.user.id === id), 'Member'); if (RANK[m.role] > RANK[role]) throw new ApiError(403, 'You cannot change someone with a higher role than yours.'); return m }
const keepOwner = (s: Store, m: T.Member) => { if (m.role === 'OWNER' && s.members.filter((x) => x.role === 'OWNER' && x.status === 'active').length === 1) throw new ApiError(409, 'An organization needs at least one active owner.') }

const ROUTES: Route[] = [
  ['POST', /^\/auth\/logout$/, null, () => undefined],
  ['POST', /^\/auth\/switch-organization$/, null, ({ body }) => { current = oneOf(body.organization_id, ORGS.map((o) => o.id), 'Organization'); return demoSession() }],
  ['POST', /^\/demo\/role$/, null, ({ body }) => { role = oneOf(body.role, ['OWNER', 'SECURITY_ADMIN', 'ANALYST', 'VIEWER'] as const, 'Role'); return demoSession() }],
  ['GET', /^\/me\/sessions$/, null, () => [{ id: 'this', current: true, issued_at: past(0, 0, 4), ip: '10.20.1.14', user_agent: 'This browser' }, { id: 'phone', current: false, issued_at: past(3), ip: '10.20.1.90', user_agent: 'Safari on iPhone' }]],

  ['DELETE', /^\/me\/sessions\/([\w-]+)$/, null, () => undefined],
  ['GET', /^\/dashboard\/overview$/, 'dashboard:read', ({ s }) => overview(s)],
  ['GET', /^\/dashboard\/security-score$/, 'dashboard:read', ({ s }) => score(s)],
  ['GET', /^\/dashboard\/threat-trends$/, 'dashboard:read', ({ s, query }) => trends(s, Number(query.days ?? 30))],
  ['PUT', /^\/dashboard\/security-score\/weights$/, 'score:configure', ({ s, body }) => {
    const w = Object.fromEntries((Object.keys(WEIGHTS) as T.FactorKey[]).map((k) => [k, Number(body[k])])) as Record<T.FactorKey, number>
    if (Object.values(w).some((v) => !Number.isInteger(v) || v < 0 || v > 100) || Object.values(w).reduce((a, b) => a + b, 0) !== 100) throw new ApiError(400, 'The weights must be whole numbers that add up to 100.')
    s.weights = w; log(s, 'score.weights_changed'); return score(s)
  }],

  ['GET', /^\/assets$/, 'assets:read', ({ s, query: q }) => page(liveAssets(s).filter((a) => contains(q.q, a.name, a.address, a.tags.join(' ')) && is(q.kind, a.kind) && is(q.status, a.status) && (!q.exposed || String(a.internet_exposed) === q.exposed)).sort((a, b) => b.risk_score - a.risk_score || a.name.localeCompare(b.name)), q)],
  ['POST', /^\/assets$/, 'assets:write', ({ s, body }) => {
    const name = text(body.name, 'Name', 255)
    if (s.assets.some((a) => !a.archived && a.name.toLowerCase() === name.toLowerCase())) throw new ApiError(409, 'This system is already in the list.')
    const a: Asset = { id: nextId('ast'), kind: oneOf(body.kind, ['domain', 'ip', 'server', 'application', 'database', 'storage', 'cloud_resource'] as const, 'Type'), name, address: null, environment: oneOf(body.environment ?? 'production', ['production', 'staging', 'development', 'other'] as const, 'Environment'), criticality: Number(body.criticality ?? 3), business_impact: Number(body.business_impact ?? 3), internet_exposed: null, owner: person(body.owner_id as string), authorization_id: s.authorizations.find((x) => x.status === 'verified' && (name === x.scope_value || name.endsWith(`.${x.scope_value}`)))?.id ?? null, source: 'manual', tags: [], last_scanned_at: null }
    s.assets.push(a); log(s, 'asset.created', name); return viewAsset(s, a)
  }],
  ['GET', /^\/assets\/([\w-]+)$/, 'assets:read', ({ s, id }): T.AssetDetail => {
    const a = asset(s, id), surface = seed.SURFACE[id]
    return { ...viewAsset(s, a), checks: checksOf(id), findings: openFindings(s).filter((f) => f.asset.id === id), software: a.software ?? (seed.SOFTWARE[id] ?? []).map(([ecosystem, name, version]) => ({ ecosystem, name, version })), expected_ports: a.expected_ports ?? [], software_checked_at: a.last_scanned_at, scans: [],
      links: s.links.filter((l) => l.from === id || l.to === id).map((l) => { const other = s.assets.find((x) => x.id === (l.from === id ? l.to : l.from)); return { ...l, outgoing: l.from === id, asset_id: other?.id ?? '', asset_name: other?.name ?? '' } }),
      services: surface?.ports.map(([port, name, expected]) => ({ port, name, expected: expected || !!a.expected_ports?.includes(port) })) ?? [], tls: surface ? { issuer: "Let's Encrypt", subject: a.name, expires_at: ahead(surface.days), protocols: surface.old ? ['TLS 1.0', 'TLS 1.2'] : ['TLS 1.2', 'TLS 1.3'] } : null,
      dns: surface && a.address ? [{ type: 'A', value: a.address }, ...(id === 'mail' ? [{ type: 'MX', value: '10 mail.kestrelfoods.example' }] : [])] : [],
      changes: [...(id === 'staging' ? [{ at: past(0, 4), field: 'Open port', from: null, to: '5432 postgresql' }] : []), ...(surface ? [{ at: past(20), field: 'Certificate', from: 'expires in 11 days', to: 'renewed' }] : []), { at: past(48), field: 'System', from: null, to: 'added' }] }
  }],
  ['PATCH', /^\/assets\/([\w-]+)$/, 'assets:write', ({ s, id, body }) => { const a = asset(s, id); if ('owner_id' in body) a.owner = person(body.owner_id as string); if (body.criticality) a.criticality = Number(body.criticality); if (body.business_impact) a.business_impact = Number(body.business_impact); if (Array.isArray(body.expected_ports)) a.expected_ports = body.expected_ports as number[]; log(s, 'asset.changed', a.name); return viewAsset(s, a) }],
  ['DELETE', /^\/assets\/([\w-]+)$/, 'assets:write', ({ s, id }) => { const a = asset(s, id); a.archived = true; s.findings = s.findings.filter((f) => f.asset !== id); log(s, 'asset.removed', a.name) }],
  ['PUT', /^\/assets\/([\w-]+)\/software$/, 'assets:write', ({ s, id, body }) => {
    const a = asset(s, id), found = [...String(body.content ?? '').matchAll(/^([A-Za-z0-9][\w.-]*)==([\w.!+-]+)/gm)].map((m) => ({ ecosystem: 'PyPI', name: m[1] ?? '', version: m[2] ?? '' }))
    if (!found.length) throw new ApiError(400, 'The demo reads lists such as django==5.2.1 only.')
    a.software = found; log(s, 'asset.software_changed', a.name); return { packages: found.length }
  }],
  ['POST', /^\/assets\/([\w-]+)\/links$/, 'assets:write', ({ s, id, body }) => { const a = asset(s, id), to = asset(s, String(body.to_asset_id)); s.links.push({ id: nextId('lnk'), from: id, to: to.id, relation: String(body.relation), weakness: (body.weakness as T.AssetLink['weakness']) ?? null, note: String(body.note ?? ''), fix: String(body.fix ?? '') }); log(s, 'asset.connected', a.name) }],
  ['DELETE', /^\/asset-links\/([\w-]+)$/, 'assets:write', ({ s, id }) => { s.links = s.links.filter((l) => l.id !== id); log(s, 'asset.disconnected') }],
  ['POST', /^\/assets\/([\w-]+)\/scan$/, 'scans:run', ({ s, id }) => { if (!asset(s, id).authorization_id) throw new ApiError(409, 'Prove that you own this system before scanning it.'); return off('Scans are switched off.') }],
  ['GET', /^\/scan-authorizations$/, 'assets:read', ({ s }) => s.authorizations],
  ['POST', /^\/scan-authorizations$/, 'domains:manage', ({ s, body }) => {
    const scope_value = text(body.scope_value, 'Domain', 253).toLowerCase()
    if (!/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/.test(scope_value)) throw new ApiError(400, 'Enter a domain such as example.com, without https:// or a path.')
    if (s.authorizations.some((x) => x.scope_value === scope_value)) throw new ApiError(409, 'This domain is already in the list.')
    const x: T.Authorization = { id: nextId('auth'), scope_kind: 'domain', scope_value, method: 'dns_txt', status: 'pending', challenge: `aegis-verify=${token(24)}`, verified_at: null, expires_at: null }
    s.authorizations.push(x); log(s, 'domain.added', scope_value); return x
  }],
  ['POST', /^\/scan-authorizations\/([\w-]+)\/verify$/, 'domains:manage', () => off('It cannot look up the DNS record.')],
  ['GET', /^\/scan-quiet-hours$/, 'assets:read', ({ s }) => s.quiet],
  ['PUT', /^\/scan-quiet-hours$/, 'domains:manage', ({ s, body }) => {
    const q: T.QuietHours = { enabled: body.enabled === true, start_hour: Number(body.start_hour), end_hour: Number(body.end_hour), timezone: text(body.timezone, 'Time zone', 60) }
    if (q.enabled && q.start_hour === q.end_hour) throw new ApiError(400, 'Start and end must differ, or nothing would ever be checked.')
    s.quiet = q; log(s, 'scans.quiet_hours_changed', q.enabled ? `${q.start_hour}:00 to ${q.end_hour}:00 ${q.timezone}` : 'off'); return q
  }],
  ['DELETE', /^\/scan-authorizations\/([\w-]+)$/, 'domains:manage', ({ s, id }) => { const x = found(s.authorizations.find((y) => y.id === id), 'Domain'); s.authorizations = s.authorizations.filter((y) => y !== x); for (const a of s.assets) if (a.authorization_id === id) a.authorization_id = null; log(s, 'domain.removed', x.scope_value) }],

  ['GET', /^\/vulnerabilities$/, 'vulns:read', ({ s, query: q }) => page(s.findings.map((f) => viewFinding(s, f)).filter((f) => contains(q.q, f.cve_id, f.title, f.asset.name) && is(q.band, f.priority.band) && (q.status === 'all' || (q.status ? is(q.status, f.status) : !CLOSED.includes(f.status))) && (!q.exploited || f.known_exploited) && (!q.overdue || f.overdue)).sort((a, b) => q.sort === 'due' ? a.due_on.localeCompare(b.due_on) : q.sort === 'cvss' ? (b.cvss_score ?? 0) - (a.cvss_score ?? 0) : q.sort === 'newest' ? b.first_seen_at.localeCompare(a.first_seen_at) : b.priority.score - a.priority.score), q)],
  ['GET', /^\/vulnerabilities\/summary$/, 'vulns:read', ({ s }): T.FindingSummary => { const open = openFindings(s); return { by_band: bands(count(open, (f) => f.priority.band)), overdue: open.filter((f) => f.overdue).length, known_exploited: open.filter((f) => f.known_exploited).length, fixed_30_days: s.findings.filter((f) => f.status === 'remediated' && (f.closed_at ?? '') > past(30)).length } }],
  ['GET', /^\/vulnerabilities\/([\w-]+)$/, 'vulns:read', ({ s, id }): T.FindingDetail => { const f = found(s.findings.find((x) => x.id === id), 'Vulnerability'), c = found(seed.CVES[f.cve], 'CVE'); return { ...viewFinding(s, f), description: c.text, cvss_vector: `CVSS:3.1/${c.vector}`, cvss_source: 'NVD', published_at: c.published, fix: c.fix, references: [`https://nvd.nist.gov/vuln/detail/${f.cve}`, `https://www.cve.org/CVERecord?id=${f.cve}`], history: [...f.history].reverse() } }],
  ['PATCH', /^\/vulnerabilities\/([\w-]+)$/, 'vulns:write', ({ s, id, body }) => {
    const f = found(s.findings.find((x) => x.id === id), 'Vulnerability')
    if ('assignee_id' in body) { f.assignee = (body.assignee_id as string) || null; log(s, 'vulnerability.assigned', f.cve) }
    if (body.status && body.status !== f.status) {
      const to = oneOf(body.status, ['open', 'in_progress', 'remediated', 'accepted_risk', 'false_positive'] as const, 'Status')
      const why = ['accepted_risk', 'false_positive'].includes(to) ? text(body.note, 'A reason') : String(body.note ?? '')
      f.history.push({ at: now(), actor: me.full_name, from: f.status, to, note: why }); f.status = to; f.closed_at = CLOSED.includes(to) ? now() : null; log(s, 'vulnerability.status_changed', f.cve)
    }
    return viewFinding(s, f)
  }],

  ['GET', /^\/alerts$/, 'alerts:read', ({ s, query: q }) => page(s.alerts.filter((a) => contains(q.q, a.title, a.entity, a.asset?.name) && is(q.severity, a.severity) && is(q.origin, a.origin) && (q.status === 'all' || (q.status ? is(q.status, a.status) : OPEN_ALERT.includes(a.status)))).sort((a, b) => b.last_seen_at.localeCompare(a.last_seen_at)), q)],
  ['GET', /^\/alerts\/([\w-]+)$/, 'alerts:read', ({ s, id }): T.AlertDetail => {
    const a = found(s.alerts.find((x) => x.id === id), 'Alert'), key = a.entity.split(':')[1]?.split('@')[0] ?? ''
    const related = s.events.filter((e) => (e.source_ip === key || e.username === key || (a.entity.startsWith('host:') && e.host === key)) && e.occurred_at >= new Date(new Date(a.first_seen_at).getTime() - 900_000).toISOString() && e.occurred_at <= new Date(new Date(a.last_seen_at).getTime() + 900_000).toISOString()
      && (a.origin !== 'anomaly' || Math.abs(new Date(e.occurred_at).getTime() - new Date(a.last_seen_at).getTime()) < 60_000) && (a.rule_code !== 'NET-002' || e.category === 'network') && (a.rule_code !== 'PROC-001' || e.category === 'process'))
    return { ...a, events: related.slice(0, 30), false_positives: s.rules.find((r) => r.code === a.rule_code)?.false_positives ?? null, anomaly: a.origin === 'anomaly' ? { model: 'sample', score: 0.91, uncertainty: 'medium', contributions: [{ feature: 'Country', value: 'Brazil', usual: 'India', share: 0.52 }, { feature: 'Network', value: '203.0.113.9', usual: '10.20.2.8', share: 0.27 }, { feature: 'Hour', value: 'outside her usual hours', usual: '09:00 to 18:00', share: 0.21 }] } : null }
  }],
  ['PATCH', /^\/alerts\/([\w-]+)$/, 'alerts:write', ({ s, id, body }) => { const a = found(s.alerts.find((x) => x.id === id), 'Alert'); const to = oneOf(body.status, ['open', 'acknowledged', 'resolved', 'false_positive'] as const, 'Status'); a.closed_reason = ['resolved', 'false_positive'].includes(to) ? text(body.reason, 'A reason') : null; a.status = to; log(s, 'alert.status_changed', a.title); return a }],
  ['GET', /^\/events$/, 'events:read', ({ s, query: q }) => page(s.events.filter((e) => contains(q.q, e.message, e.host, e.username, e.source_ip) && is(q.outcome, e.outcome) && is(q.category, e.category)), q)],
  ['GET', /^\/detection-rules$/, 'rules:read', ({ s }) => s.rules],
  ['PATCH', /^\/detection-rules\/([\w-]+)$/, 'rules:write', ({ s, id, body }) => {
    const r = found(s.rules.find((x) => x.code === id), 'Rule')
    if (typeof body.enabled === 'boolean') r.enabled = body.enabled
    for (const [k, v] of Object.entries((body.parameters ?? {}) as Record<string, number>)) { const p = found(r.parameters.find((x) => x.name === k), 'Setting'); if (!Number.isInteger(v) || v < p.minimum || v > p.maximum) throw new ApiError(400, `${p.label} must be a whole number from ${p.minimum} to ${p.maximum}.`); p.value = v }
    log(s, 'rule.updated', r.code); return r
  }],
  ['GET', /^\/detection-suppressions$/, 'rules:read', ({ s }) => s.suppressions],
  ['POST', /^\/detection-rules\/([\w-]+)\/suppressions$/, 'rules:write', ({ s, id, body }) => { const x: T.Suppression = { id: nextId('sup'), rule_code: found(s.rules.find((r) => r.code === id), 'Rule').code, field: oneOf(body.field, ['source_ip', 'username', 'host'] as const, 'Field'), value: text(body.value, 'Value', 255), reason: text(body.reason, 'A reason'), created_at: now() }; s.suppressions.unshift(x); log(s, 'rule.exception_added', id); return x }],
  ['DELETE', /^\/detection-suppressions\/([\w-]+)$/, 'rules:write', ({ s, id }) => { s.suppressions = s.suppressions.filter((x) => x.id !== id); log(s, 'rule.exception_removed') }],
  // Real results of intelligence/evaluation/signin.py. The model lost to a plain rule, so it is not in use.
  ['GET', /^\/models$/, 'rules:read', (): T.Model[] => [{ name: 'sign-in', version: '0.1', algorithm: 'Isolation Forest', status: 'candidate', dataset: 'Generated data, not real customers.', trained_at: '2026-12-23T00:00:00Z', metrics: { precision: 0.2928, recall: 0.6403, f1: 0.4018, false_positive_rate: 0.00492, test_events: 43882 }, limits: 'It does not raise alerts: the plain rule "first sign-in from a country" did better (F1 0.507).' }]],

  ['GET', /^\/attack-graph$/, 'graph:read', ({ s }) => s.graph],
  ['GET', /^\/attack-paths$/, 'graph:read', ({ s, query }) => attackPaths(s.graph, new Set(query.without?.split(',') ?? []))],

  ['GET', /^\/ai\/conversations$/, 'ai:use', ({ s }) => s.conversations],
  ['GET', /^\/ai\/usage$/, 'ai:use', ({ s }): T.AiUsage => ({ provider: 'Offline analyst', external: false, consent: s.consent, questions_today: s.questions, daily_limit: 200, tokens_month: 0 })],
  ['POST', /^\/ai\/chat$/, 'ai:use', ({ s, body }) => {
    const question = text(body.question, 'A question', 1000)
    let c = s.conversations.find((x) => x.id === body.conversation_id)
    if (!c) { c = { id: nextId('chat'), title: question.slice(0, 80), updated_at: now(), messages: [] }; s.conversations.unshift(c) }
    c.messages.push({ id: nextId('msg'), author: 'person', text: question, statements: [], provider: null, created_at: now() }, { id: nextId('msg'), author: 'analyst', text: null, statements: answer(s, question, ROLE_PERMISSIONS[role]), provider: 'Offline analyst', created_at: now() })
    c.updated_at = now(); s.questions++; return c
  }],
  ['PUT', /^\/ai\/consent$/, 'org:manage', ({ s, body }) => { s.consent = body.allowed === true }],
  ['DELETE', /^\/ai\/conversations\/([\w-]+)$/, 'ai:use', ({ s, id }) => { s.conversations = s.conversations.filter((c) => c.id !== id) }],

  ['GET', /^\/cloud\/accounts$/, 'cloud:read', ({ s }) => s.cloud.map((c) => ({ ...c, score: c.status === 'connected' ? Math.round(weigh(cloudChecks(s)) ?? 0) : null }))],
  ['POST', /^\/cloud\/accounts$/, 'cloud:manage', ({ s, body }) => {
    const arn = text(body.role_arn, 'Role', 200), m = /^arn:aws[a-z-]*:iam::(\d{12}):role\/.+/.exec(arn)
    if (!m?.[1]) throw new ApiError(400, 'Enter the full name of a role, such as arn:aws:iam::123456789012:role/aegis-one-readonly. Users and root accounts are not accepted.')
    if (s.cloud.some((c) => c.account_ref === m[1])) throw new ApiError(409, 'This account is already connected.')
    const c: T.CloudAccount = { id: nextId('aws'), account_ref: m[1], display_name: text(body.display_name, 'Name', 120), role_arn: arn, regions: Array.isArray(body.regions) ? (body.regions as string[]) : ['ap-south-1'], status: 'pending', last_assessed_at: null, external_id: crypto.randomUUID(), score: null, resources: 0 }
    s.cloud.push(c); log(s, 'cloud.account_added', m[1]); return c
  }],
  ['POST', /^\/cloud\/accounts\/([\w-]+)\/(?:verify|assess)$/, 'cloud:manage', () => off('It cannot connect to AWS.')],
  ['DELETE', /^\/cloud\/accounts\/([\w-]+)$/, 'cloud:manage', ({ s, id }) => { const c = found(s.cloud.find((x) => x.id === id), 'Account'); s.cloud = s.cloud.filter((x) => x !== c); if (c.status === 'connected') s.cloudFindings = []; log(s, 'cloud.account_removed', c.account_ref) }],
  ['GET', /^\/cloud\/checks$/, 'cloud:read', ({ s }) => cloudChecks(s)],
  ['GET', /^\/cloud\/findings$/, 'cloud:read', ({ s, query: q }) => page(s.cloudFindings.filter((f) => is(q.status ?? 'open', f.status) && is(q.severity, f.severity)).sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)), q)],
  ['PATCH', /^\/cloud\/findings\/([\w-]+)$/, 'cloud:manage', ({ s, id, body }) => { const f = found(s.cloudFindings.find((x) => x.id === id), 'Finding'); f.status = oneOf(body.status, ['open', 'accepted'] as const, 'Status'); log(s, 'cloud.finding_changed', f.resource); return f }],

  ['GET', /^\/incidents$/, 'incidents:read', ({ s, query: q }) => page(incidents(s).filter((i) => contains(q.q, i.title, i.summary, `INC-${i.number}`) && is(q.severity, i.severity) && (q.status === 'all' || (q.status ? is(q.status, i.status) : OPEN_INCIDENT.includes(i.status)))), q)],
  ['POST', /^\/incidents$/, 'incidents:write', ({ s, body }) => {
    const number = Math.max(0, ...s.incidents.map((i) => i.number)) + 1
    const i: T.IncidentDetail = { id: `inc-${number}`, number, title: text(body.title, 'Title', 200), summary: String(body.summary ?? ''), severity: oneOf(body.severity, SEVERITIES, 'Severity'), status: 'open', origin: 'manual', assignee: null, alert_count: 0, created_at: now(), updated_at: now(), resolved_at: null, resolution: null, alerts: [], timeline: [], evidence: [], actions: [], playbook: seed.PLAYBOOKS.find((p) => p.code === body.playbook) ?? null }
    note(i, 'created', 'Opened by hand.'); s.incidents.push(i)
    const a = s.alerts.find((x) => x.id === body.alert_id); if (a) { a.incident_id = i.id; a.incident_number = number; if (a.status === 'open') a.status = 'acknowledged'; note(i, 'alert', `Linked: ${a.title}`) }
    log(s, 'incident.created', `INC-${number}`); return incidentView(s, i)
  }],
  ['GET', /^\/incidents\/([\w-]+)$/, 'incidents:read', ({ s, id }) => incidentView(s, incident(s, id))],
  ['PATCH', /^\/incidents\/([\w-]+)$/, 'incidents:write', ({ s, id, body }) => { const i = incident(s, id); if ('assignee_id' in body) { i.assignee = person(body.assignee_id as string); note(i, 'assignment', i.assignee ? `Assigned to ${i.assignee.full_name}.` : 'Nobody is assigned now.') } if (body.severity) { i.severity = oneOf(body.severity, SEVERITIES, 'Severity'); note(i, 'status', `Severity set to ${i.severity}.`) } log(s, 'incident.assigned', `INC-${i.number}`); return incidentView(s, i) }],
  ['PATCH', /^\/incidents\/([\w-]+)\/status$/, 'incidents:write', ({ s, id, body }) => {
    const i = incident(s, id), to = oneOf(body.status, ['open', 'investigating', 'contained', 'resolved', 'closed'] as const, 'Status')
    if (['resolved', 'closed'].includes(to)) { i.resolution = i.resolution ?? text(body.resolution, 'What solved it', 2000); i.resolved_at ??= now(); for (const a of s.alerts) if (a.incident_id === id && OPEN_ALERT.includes(a.status)) { a.status = 'resolved'; a.closed_reason = `Resolved with INC-${i.number}.` } } else { i.resolution = null; i.resolved_at = null }
    i.status = to; note(i, 'status', `Status set to ${to}.${i.resolution && to === 'resolved' ? ` ${i.resolution}` : ''}`); log(s, 'incident.status_changed', `INC-${i.number}`); return incidentView(s, i)
  }],
  ['POST', /^\/incidents\/([\w-]+)\/notes$/, 'incidents:write', ({ s, id, body }) => { const i = incident(s, id); note(i, 'note', text(body.body, 'A note', 4000)); log(s, 'incident.note_added', `INC-${i.number}`); return incidentView(s, i) }],
  ['POST', /^\/incidents\/([\w-]+)\/evidence$/, 'incidents:write', async ({ s, id, body }) => {
    const i = incident(s, id), file = body.file
    if (!(file instanceof File) || !file.size) throw new ApiError(400, 'Choose a file that is not empty.')
    if (file.size > 10 * 1024 * 1024) throw new ApiError(400, 'Files can be up to 10 MB.')
    const sha256 = [...new Uint8Array(await crypto.subtle.digest('SHA-256', await file.arrayBuffer()))].map((b) => b.toString(16).padStart(2, '0')).join('')
    const evidence = nextId('evd'); s.files.set(evidence, file)
    i.evidence.push({ id: evidence, filename: file.name, size_bytes: file.size, sha256, description: String(body.description ?? ''), added_by: me.full_name, added_at: now() })
    note(i, 'evidence', `Added ${file.name}.`); log(s, 'incident.evidence_added', `INC-${i.number}`); return incidentView(s, i)
  }],
  ['POST', /^\/incidents\/([\w-]+)\/actions$/, 'incidents:write', ({ s, id, body }) => {
    const i = incident(s, id), t = found(i.playbook?.actions.find((a) => a.type === body.action_type && a.target === body.target), 'Action')
    if (i.actions.some((a) => a.target === t.target && a.action_type === t.type && ['proposed', 'approved', 'running'].includes(a.status))) throw new ApiError(409, 'This action is already waiting for a decision.')
    i.actions.unshift({ id: nextId('act'), action_type: t.type, title: t.title, target: t.target, impact: t.impact, status: 'proposed', proposed_by: me.full_name, proposed_at: now(), decided_by: null, decided_at: null, expires_at: ahead(1), result: null })
    note(i, 'action', `Proposed: ${t.title.toLowerCase()} (${t.target}).`); log(s, 'action.proposed', t.target); return incidentView(s, i)
  }],
  ['POST', /^\/response-actions\/([\w-]+)\/(approve|reject)$/, 'actions:approve', ({ s, id, id2, body }) => {
    const i = found(s.incidents.find((x) => x.actions.some((a) => a.id === id)), 'Action'), a = found(i.actions.find((x) => x.id === id), 'Action')
    if (a.status !== 'proposed') throw new ApiError(409, 'Someone has already decided this.')
    if (id2 === 'approve' && !/^\d{6}$/.test(String(body.code ?? ''))) throw new ApiError(400, 'Enter the 6 digits from your authenticator app.')
    a.decided_by = me.full_name; a.decided_at = now(); a.status = id2 === 'approve' ? 'approved' : 'rejected'
    note(i, 'action', `${id2 === 'approve' ? 'Approved' : 'Rejected'}: ${a.title.toLowerCase()} (${a.target}).`); log(s, id2 === 'approve' ? 'action.approved' : 'action.rejected', a.target); return incidentView(s, i)
  }],
  ['POST', /^\/response-actions\/([\w-]+)\/complete$/, 'incidents:write', ({ s, id, body }) => {
    const i = found(s.incidents.find((x) => x.actions.some((a) => a.id === id)), 'Action'), a = found(i.actions.find((x) => x.id === id), 'Action')
    if (a.status !== 'approved') throw new ApiError(409, 'Only an approved response can be marked as done.')
    a.status = 'succeeded'; a.result = `Done by ${me.full_name}${body.result ? `: ${String(body.result)}` : '.'}`; note(i, 'action', `Done: ${a.title.toLowerCase()} (${a.target}).`); log(s, 'action.completed', a.target); return incidentView(s, i)
  }],
  ['GET', /^\/(?:compliance\/)?evidence\/([\w-]+)\/download$/, 'incidents:read', ({ s, id }) => found(s.files.get(id), 'File')],
  ['GET', /^\/playbooks$/, 'incidents:read', () => seed.PLAYBOOKS],

  ['GET', /^\/compliance\/frameworks$/, 'compliance:read', ({ s }) => frameworks(s)],
  ['GET', /^\/compliance\/controls$/, 'compliance:read', ({ s, query: q }) => controls(s).filter((c) => is(q.framework, c.framework) && is(q.status, c.status))],
  ['PUT', /^\/compliance\/controls\/([\w-]+)\/review$/, 'compliance:write', ({ s, id, body }) => { const c = found(s.controls.find((x) => x.id === id), 'Control'); c.human_result = oneOf(body.result, ['met', 'not_met', 'not_applicable'] as const, 'Result'); c.note = text(body.note, 'A short note'); c.reviewed_by = me.full_name; c.reviewed_at = now(); log(s, 'compliance.reviewed', c.reference); return controls(s).find((x) => x.id === id) }],
  ['POST', /^\/compliance\/controls\/([\w-]+)\/evidence$/, 'compliance:write', ({ s, id, body }) => { const c = found(s.controls.find((x) => x.id === id), 'Control'); const file = body.file; if (!(file instanceof File) || !file.size) throw new ApiError(400, 'Choose a file that is not empty.'); const evidence = nextId('ev'); s.files.set(evidence, file); c.evidence.push({ id: evidence, title: file.name, origin: 'uploaded', collected_at: now() }); log(s, 'compliance.evidence_added', c.reference); return controls(s).find((x) => x.id === id) }],

  ['GET', /^\/reports$/, 'reports:read', ({ s, query }) => page(s.reports, query)],
  ['POST', /^\/reports$/, 'reports:create', ({ s, body }) => { const kind = oneOf(body.kind, ['executive', 'vulnerability', 'incident', 'cloud', 'compliance'] as const, 'Report'); const r: T.Report = { id: nextId('rep'), kind, title: reportBody(s, kind).title, status: 'ready', requested_by: me.full_name, created_at: now() }; s.reports.unshift(r); log(s, 'report.created', r.title); return r }],
  ['GET', /^\/reports\/([\w-]+)\/content$/, 'reports:read', ({ s, id }) => reportBody(s, found(s.reports.find((r) => r.id === id), 'Report').kind)],

  ['PATCH', /^\/organization$/, 'org:manage', ({ s, body }) => { s.name = text(body.name, 'Name', 160); log(s, 'organization.renamed', s.name); return org() }],
  ['GET', /^\/organization\/members$/, 'members:read', ({ s, query }) => page(s.members, query)],
  ['PATCH', /^\/organization\/members\/([\w-]+)$/, 'members:manage', ({ s, id, body }) => {
    const m = member(s, id)
    if (body.role) { const to = oneOf(body.role, Object.keys(ROLE_NAMES) as T.Role[], 'Role'); if (RANK[to] > RANK[role]) throw new ApiError(403, 'You cannot give a role above your own.'); if (to !== 'OWNER') keepOwner(s, m); m.role = to; log(s, 'member.role_changed', m.user.full_name) }
    if (body.status) { const to = oneOf(body.status, ['active', 'suspended'] as const, 'Status'); if (to === 'suspended') keepOwner(s, m); m.status = to; log(s, `member.${to === 'active' ? 'reactivated' : 'suspended'}`, m.user.full_name) }
    return m
  }],
  ['DELETE', /^\/organization\/members\/([\w-]+)$/, 'members:manage', ({ s, id }) => { const m = member(s, id); keepOwner(s, m); s.members = s.members.filter((x) => x !== m); log(s, 'member.removed', m.user.full_name) }],
  ['GET', /^\/organization\/invitations$/, 'members:read', ({ s }) => s.invitations],
  ['POST', /^\/organization\/invitations$/, 'members:manage', ({ s, body }) => {
    const email = text(body.email, 'Email', 254).toLowerCase(), to = oneOf(body.role, Object.keys(ROLE_NAMES) as T.Role[], 'Role')
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new ApiError(400, 'Enter a full email address.')
    if (RANK[to] > RANK[role]) throw new ApiError(403, 'You cannot give a role above your own.')
    if (s.members.some((m) => m.user.email === email) || s.invitations.some((x) => x.email === email)) throw new ApiError(409, 'This person is already a member or invited.')
    const x: T.Invitation = { id: nextId('inv'), email, role: to, expires_at: ahead(7) }; s.invitations.push(x); log(s, 'member.invited', email); return x
  }],
  ['DELETE', /^\/organization\/invitations\/([\w-]+)$/, 'members:manage', ({ s, id }) => { s.invitations = s.invitations.filter((x) => x.id !== id); log(s, 'member.invitation_cancelled') }],
  ['GET', /^\/audit-logs$/, 'audit:read', ({ s, query: q }) => page(s.audit.filter((e) => contains(q.q, e.actor, e.action, e.target_id) && is(q.outcome, e.outcome)), q)],
  ['POST', /^\/audit-logs\/verify$/, 'audit:read', ({ s }) => ({ intact: true, checked: s.audit.length })],
  ['PATCH', /^\/log-sources\/([\w-]+)$/, 'sources:manage', ({ s, id, body }) => { const x = found(s.sources.find((y) => y.id === id), 'Source'); x.is_active = body.is_active === true; log(s, x.is_active ? 'source.switched_on' : 'source.switched_off', x.name) }],
  ['GET', /^\/log-sources$/, 'sources:manage', ({ s }) => s.sources],
  ['POST', /^\/log-sources$/, 'sources:manage', ({ s, body }) => { const name = text(body.name, 'Name', 100); if (s.sources.some((x) => x.name === name)) throw new ApiError(409, 'There is already a source with this name.'); const key = `aeg_${token(40)}`; const source: T.LogSource = { id: nextId('src'), name, kind: oneOf(body.kind, ['linux', 'windows', 'json', 'app', 'wazuh'] as const, 'Type'), key_prefix: key.slice(0, 10), is_active: true, last_seen_at: null, events_24h: 0 }; s.sources.push(source); log(s, 'source.created', name); return { source, key } }],
  ['POST', /^\/log-sources\/([\w-]+)\/rotate-key$/, 'sources:manage', ({ s, id }) => { const x = found(s.sources.find((y) => y.id === id), 'Source'); const key = `aeg_${token(40)}`; x.key_prefix = key.slice(0, 10); log(s, 'source.key_replaced', x.name); return { source: x, key } }],
  ['GET', /^\/notifications$/, null, ({ s }) => s.notices],
  ['POST', /^\/notifications\/read$/, null, ({ s }) => { for (const n of s.notices) n.read_at ??= now() }],
  ['GET', /^\/search$/, null, ({ s, query: { q } }): T.SearchHit[] => {
    const can = (p: string) => ROLE_PERMISSIONS[role].includes(p)
    if (!q) return []
    return [
      ...(can('assets:read') ? s.assets.filter((a) => !a.archived && contains(q, a.name, a.address)).map((a) => ({ type: 'System', title: a.name, detail: words(a.kind), link: `/attack-surface/${a.id}` })) : []),
      ...(can('vulns:read') ? s.findings.map((f) => viewFinding(s, f)).filter((f) => contains(q, f.cve_id, f.title)).map((f) => ({ type: 'Vulnerability', title: f.title, detail: `${f.cve_id} on ${f.asset.name}`, link: `/vulnerabilities/${f.id}` })) : []),
      ...(can('incidents:read') ? incidents(s).filter((i) => contains(q, i.title, i.summary, `INC-${i.number}`)).map((i) => ({ type: 'Incident', title: i.title, detail: `INC-${i.number}`, link: `/incidents/${i.id}` })) : []),
      ...(can('alerts:read') ? s.alerts.filter((a) => contains(q, a.title, a.entity)).map((a) => ({ type: 'Alert', title: a.title, detail: words(a.severity), link: `/threats/${a.id}` })) : []),
    ].slice(0, 12)
  }],
]

export async function handle(method: string, path: string, query: Record<string, string> = {}, body: unknown = {}): Promise<unknown> {
  if (import.meta.env.MODE !== 'test') await new Promise((r) => setTimeout(r, 90))
  const s = stores[current] as Store
  for (const [m, pattern, permission, run] of ROUTES) {
    const match = m === method ? pattern.exec(path) : null
    if (!match) continue
    if (permission && !ROLE_PERMISSIONS[role].includes(permission)) { log(s, `${permission.replace(':', '.')}_refused`, null, 'denied'); throw new ApiError(403, 'Your role does not allow this.', 'forbidden') }
    const fields = body instanceof FormData ? Object.fromEntries(body) : ((body ?? {}) as Record<string, unknown>)
    const result = await run({ s, id: match[1] ?? '', id2: match[2] ?? '', query, body: fields })
    return result instanceof Blob || result === undefined ? result : structuredClone(result) // callers never hold the stored object
  }
  throw new ApiError(404, `No such endpoint: ${method} ${path}`)
}
