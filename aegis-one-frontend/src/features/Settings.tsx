import { useState, type ReactNode } from 'react'
import { Outlet } from 'react-router'
import { Meter, ScoreRing } from '../components/charts'
import { Button, Card, Dialog, Empty, Facts, Field, Filters, Input, Loaded, Mono, More, PageHead, Pick, Problem, SearchBox, Secret, Select, Status, Table, Tabs } from '../components/ui'
import { api } from '../lib/api'
import { ago, csv, dateTime, number, ROLE_NAMES, words } from '../lib/format'
import { useApi, useChange, useSession } from '../lib/session'
import type { AuditEntry, FactorKey, Invitation, LogSource, Member, Page, Role, Score } from '../lib/types'
import { ExportButton } from './Threats'
import { TwoStepOff, TwoStepSetup } from './TwoStep'

const RANK: Record<Role, number> = { VIEWER: 0, ANALYST: 1, SECURITY_ADMIN: 2, OWNER: 3 }
const ROLES = Object.entries(ROLE_NAMES) as [Role, string][]

export function SettingsLayout() {
  const { can } = useSession()
  const tabs: [string, string, string | null][] = [['/settings', 'Organization', 'org:read'], ['/settings/members', 'Members', 'members:read'], ['/settings/score', 'Security score', 'dashboard:read'], ['/settings/sources', 'Log sources', 'sources:manage'], ['/settings/audit', 'Audit trail', 'audit:read'], ['/settings/account', 'My account', null]]
  return <><PageHead title="Settings" /><Tabs label="Settings" items={tabs.filter(([, , p]) => !p || can(p)).map(([to, label]) => [to, label])} /><Outlet /></>
}

export function OrganizationSettings() {
  const { session, can, accept } = useSession(), org = session?.organization
  const [name, setName] = useState(org?.name ?? '')
  const save = useChange(() => api.patch<NonNullable<typeof org>>('/organization', { name }), 'Name saved.', { onSuccess: (o) => { if (session) accept({ ...session, organization: o, organizations: session.organizations?.map((x) => x.id === o.id ? o : x) }) } })
  return <Card title="Organization" className="max-w-2xl"><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate() }}><Field label="Name" hint={can('org:manage') ? 'Shown on reports.' : 'Only an owner can change this.'}><Input required maxLength={160} disabled={!can('org:manage')} value={name} onChange={(e) => setName(e.target.value)} /></Field><Problem error={save.error} />{can('org:manage') && <Button kind="primary" type="submit" busy={save.isPending} disabled={name === org?.name}>Save</Button>}</form></Card>
}

export function Members() {
  const { session, can } = useSession(), write = can('members:manage'), mine = RANK[session?.role ?? 'VIEWER']
  const members = useApi<Page<Member>>('/organization/members'), invitations = useApi<Invitation[]>('/organization/invitations')
  const [adding, setAdding] = useState(false), [removing, setRemoving] = useState<Member | null>(null)
  const change = useChange((v: { id: string; role?: string; status?: string }) => api.patch(`/organization/members/${v.id}`, v), 'Saved.')
  const remove = useChange((id: string) => api.remove(`/organization/members/${id}`), 'Member removed and signed out.', { onSuccess: () => setRemoving(null) })
  const cancel = useChange((id: string) => api.remove(`/organization/invitations/${id}`), 'Invitation cancelled.')
  return <div className="space-y-4"><Problem error={change.error ?? cancel.error} />
    <Card title="Members" actions={write && <Button kind="primary" onClick={() => setAdding(true)}>Invite someone</Button>} flush><Loaded query={members}>{(p) => <Table label="Members" rows={p.items} rowKey={(m) => m.user.id} columns={[
      { head: 'Name', cell: (m) => <><span className="block font-medium">{m.user.full_name}{m.user.id === session?.user.id && <span className="font-normal text-muted"> (you)</span>}</span><span className="text-[14px] text-muted">{m.user.email}</span></> },
      { head: 'Role', cell: (m) => write && RANK[m.role] <= mine ? <Pick label={`Role of ${m.user.full_name}`} value={m.role} disabled={change.isPending} onChange={(role) => change.mutate({ id: m.user.id, role })} options={ROLES.filter(([r]) => RANK[r] <= mine)} /> : ROLE_NAMES[m.role] },
      { head: 'Two-step sign-in', cell: (m) => <span className={m.user.mfa_enabled ? '' : 'text-medium'}>{m.user.mfa_enabled ? 'On' : 'Off'}</span> }, { head: 'Last sign-in', cell: (m) => ago(m.user.last_login_at) }, { head: 'Status', cell: (m) => <Status value={m.status} /> },
      ...(write ? [{ head: 'Actions', cell: (m: Member): ReactNode => RANK[m.role] <= mine && m.user.id !== session?.user.id ? <span className="flex gap-1"><Button kind="quiet" onClick={() => change.mutate({ id: m.user.id, status: m.status === 'active' ? 'suspended' : 'active' })}>{m.status === 'active' ? 'Suspend' : 'Reactivate'}<span className="sr-only"> {m.user.full_name}</span></Button><Button kind="quiet" onClick={() => setRemoving(m)}>Remove<span className="sr-only"> {m.user.full_name}</span></Button></span> : null }] : []),
    ]} />}</Loaded></Card>
    {!!invitations.data?.length && <Card title="Open invitations" flush><Table label="Invitations" rows={invitations.data} rowKey={(i) => i.id} columns={[{ head: 'Email', cell: (i) => i.email }, { head: 'Role', cell: (i) => ROLE_NAMES[i.role] }, { head: 'Expires', cell: (i) => ago(i.expires_at) }, { head: 'Actions', cell: (i) => write && <Button kind="quiet" onClick={() => cancel.mutate(i.id)}>Cancel<span className="sr-only"> invitation for {i.email}</span></Button> }]} /></Card>}
    <Card title="What each role may do"><Facts items={[['Read-only Viewer', 'Sees security information and changes nothing.'], ['Security Analyst', 'Also works on alerts, vulnerabilities and incidents, and creates reports.'], ['Security Administrator', 'Also manages systems, rules, cloud accounts and members, and approves responses.'], ['Organization Owner', 'Everything, including the organization itself.']]} /></Card>
    {adding && <Invite roles={ROLES.filter(([r]) => RANK[r] <= mine)} onClose={() => setAdding(false)} />}
    {removing && <Dialog title={`Remove ${removing.user.full_name}?`} onClose={() => setRemoving(null)}><p className="text-soft">They are signed out at once and lose access. What they did stays in the audit trail.</p><Problem error={remove.error} /><div className="mt-5 flex justify-end gap-2"><Button onClick={() => setRemoving(null)}>Keep</Button><Button kind="danger" busy={remove.isPending} onClick={() => remove.mutate(removing.user.id)}>Remove</Button></div></Dialog>}
  </div>
}
function Invite({ roles, onClose }: { roles: [Role, string][]; onClose: () => void }) {
  const demo = useSession().session?.organization?.is_demo
  const [v, setV] = useState({ email: '', role: 'ANALYST' })
  const add = useChange(() => api.post('/organization/invitations', v), demo ? 'Invitation recorded. The demo sends no email.' : 'Invitation sent.', { onSuccess: onClose })
  return <Dialog title="Invite someone" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); add.mutate() }}><Field label="Email"><Input type="email" required autoFocus value={v.email} onChange={(e) => setV({ ...v, email: e.target.value })} /></Field><Field label="Role"><Select value={v.role} onChange={(e) => setV({ ...v, role: e.target.value })}>{roles.map(([k, t]) => <option key={k} value={k}>{t}</option>)}</Select></Field><Problem error={add.error} /><div className="flex justify-end gap-2"><Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={add.isPending}>Invite</Button></div></form></Dialog>
}

const FACTORS: [FactorKey, string, string][] = [['vulnerabilities', 'Vulnerabilities', 'Open ones cost points, urgent and overdue ones more.'], ['threats', 'Threats', 'Open incidents and confirmed alerts cost points.'], ['exposure', 'Internet exposure', 'Share of passed checks on systems that outsiders can reach.'], ['cloud', 'Cloud', 'Share of passed AWS checks.'], ['access', 'Sign-in security', 'Two-step sign-in and unused accounts.']]
export function ScoreSettings() {
  return <Loaded query={useApi<Score>('/dashboard/security-score')} rows={6}>{(s) => <ScoreForm key={JSON.stringify(s.weights)} s={s} />}</Loaded>
}
function ScoreForm({ s }: { s: Score }) {
  const write = useSession().can('score:configure')
  const [w, setW] = useState(s.weights), total = Object.values(w).reduce((a, b) => a + b, 0)
  const save = useChange(() => api.put('/dashboard/security-score/weights', w), 'Weights saved. The score is recalculated.')
  return <div className="grid gap-4 xl:grid-cols-[300px_1fr]"><Card className="self-start"><div className="flex flex-col items-center text-center"><ScoreRing value={s.score} size={168} /><p className="title text-[22px]">{words(s.band)}</p><p className="mt-1 text-soft">{s.score === null ? 'At least half of the picture must be measured before there is a score.' : `Based on ${s.coverage}% of the full picture.`}{s.capped && ' It cannot rise above 59 while a critical incident is open.'}</p></div></Card>
    <Card title="How the score is made" note="Each area gives 0 to 100 points. Its weight says how much it counts. Areas without data are left out."><form onSubmit={(e) => { e.preventDefault(); save.mutate() }}><ul className="space-y-5">{FACTORS.map(([k, label, why]) => <li key={k} className="grid items-center gap-x-6 gap-y-2 sm:grid-cols-[1fr_120px]"><div><div className="mb-1.5 flex justify-between"><span className="font-medium">{label}</span><span className="figure">{s.factors[k] === null ? <span className="font-normal text-muted">Not measured</span> : Math.round(s.factors[k])}</span></div><Meter value={s.factors[k]} label={label} /><p className="mt-1.5 text-[14px] text-soft">{s.explain[k]} {why}</p></div><label className="flex items-center gap-2 text-[14px] text-soft sm:flex-col sm:items-start">Weight<Input type="number" min={0} max={100} required disabled={!write} value={w[k]} onChange={(e) => setW({ ...w, [k]: Number(e.target.value) })} aria-label={`Weight of ${label}`} /></label></li>)}</ul>{write && <div className="mt-5 flex flex-wrap items-center gap-3 border-t border-line pt-4"><span className={total === 100 ? 'text-soft' : 'text-critical'}>The weights add up to {total}{total !== 100 && '. They must make 100'}.</span><Button kind="primary" type="submit" className="ml-auto" busy={save.isPending} disabled={total !== 100}>Save weights</Button></div>}<Problem error={save.error} /></form></Card></div>
}

const SOURCE_KINDS: [string, string][] = [['linux', 'Linux system log'], ['windows', 'Windows event log'], ['app', 'Web server or application log'], ['json', 'JSON events'], ['wazuh', 'Wazuh alerts']]
export function Sources() {
  const query = useApi<LogSource[]>('/log-sources'), [adding, setAdding] = useState(false), [key, setKey] = useState<{ source: LogSource; key: string } | null>(null)
  const flip = useChange((s: LogSource) => api.patch(`/log-sources/${s.id}`, { is_active: !s.is_active }), 'Saved.')
  const rotate = useChange((id: string) => api.post<{ source: LogSource; key: string }>(`/log-sources/${id}/rotate-key`), undefined, { onSuccess: setKey })
  return <><Problem error={rotate.error ?? flip.error} /><Card title="Log sources" note="Where events come from. Each source has its own key." actions={<Button kind="primary" onClick={() => setAdding(true)}>Add a source</Button>} flush><Loaded query={query}>{(list) => list.length ? <Table label="Log sources" rows={list} rowKey={(s) => s.id} columns={[{ head: 'Name', cell: (s) => <span className="font-medium">{s.name}{!s.is_active && <span className="font-normal text-muted"> (off)</span>}</span> }, { head: 'Type', cell: (s) => SOURCE_KINDS.find(([k]) => k === s.kind)?.[1] ?? s.kind }, { head: 'Key', cell: (s) => <Mono>{s.key_prefix}…</Mono> }, { head: 'Last event', cell: (s) => ago(s.last_seen_at) }, { head: 'Events in 24 h', cell: (s) => number(s.events_24h) }, { head: 'Actions', cell: (s) => <span className="flex gap-1"><Button kind="quiet" onClick={() => rotate.mutate(s.id)}>New key<span className="sr-only"> for {s.name}</span></Button><Button kind="quiet" onClick={() => flip.mutate(s)}>{s.is_active ? 'Switch off' : 'Switch on'}<span className="sr-only"> {s.name}</span></Button></span> }]} /> : <Empty title="No log sources yet">Without logs, AEGIS ONE cannot notice an attack while it happens.</Empty>}</Loaded></Card>
    {adding && <AddSource onClose={() => setAdding(false)} onDone={(k) => { setAdding(false); setKey(k) }} />}
    {key && <Dialog title={`Key for ${key.source.name}`} onClose={() => setKey(null)}><p className="mb-3">Copy it now. It is not shown again, and the previous key stops working.</p><Secret label="Key" value={key.key} /><p className="mt-3 text-soft">Give it to the program that sends the logs. The agent from the project does this on Linux and Windows:</p><p className="mt-2 rounded-control bg-raised px-3 py-2"><Mono>{`AEGIS_KEY=... python3 aegis_agent.py --url ${location.origin} --kind ${key.source.kind}${key.source.kind === 'windows' ? '' : ' --file /var/log/auth.log'}`}</Mono></p><div className="mt-5 flex justify-end"><Button kind="primary" onClick={() => setKey(null)}>I have copied it</Button></div></Dialog>}</>
}
function AddSource({ onClose, onDone }: { onClose: () => void; onDone: (k: { source: LogSource; key: string }) => void }) {
  const [v, setV] = useState({ name: '', kind: 'linux' })
  const add = useChange(() => api.post<{ source: LogSource; key: string }>('/log-sources', v), undefined, { onSuccess: onDone })
  return <Dialog title="Add a log source" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); add.mutate() }}><Field label="Name"><Input required autoFocus maxLength={100} value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field><Field label="Type"><Select value={v.kind} onChange={(e) => setV({ ...v, kind: e.target.value })}>{SOURCE_KINDS.map(([k, t]) => <option key={k} value={k}>{t}</option>)}</Select></Field><Problem error={add.error} /><div className="flex justify-end gap-2"><Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={add.isPending}>Create key</Button></div></form></Dialog>
}

export function Audit() {
  const [q, setQ] = useState(''), [outcome, setOutcome] = useState(''), [limit, setLimit] = useState(50)
  const query = useApi<Page<AuditEntry>>('/audit-logs', { q, outcome, limit })
  const verify = useChange(() => api.post<{ intact: boolean; checked: number }>('/audit-logs/verify'))
  return <><Filters><SearchBox placeholder="Search by person or action" value={q} onChange={setQ} /><Pick label="Result" value={outcome} onChange={setOutcome} options={[['', 'Any result'], ['success', 'Done'], ['denied', 'Refused'], ['failure', 'Failed']]} /><ExportButton name="audit" disabled={!query.data?.items.length} build={() => csv(['time', 'who', 'action', 'about', 'result', 'address'], (query.data?.items ?? []).map((e) => [e.occurred_at, e.actor, e.action, e.target_id, e.outcome, e.ip]))} /></Filters>
    <Card title="Audit trail" note={verify.data ? verify.data.intact ? `Checked: all ${number(verify.data.checked)} entries are unchanged.` : 'Warning: entries were changed or removed. Find out who has access to the database.' : 'Who did what. Entries cannot be changed or deleted.'} actions={<Button busy={verify.isPending} onClick={() => verify.mutate()}>Check for changes</Button>} flush><Loaded query={query}>{(p) => p.items.length ? <><Table label="Audit trail" rows={p.items} rowKey={(e) => e.id} columns={[{ head: 'When', cell: (e) => dateTime(e.occurred_at) }, { head: 'Who', cell: (e) => e.actor }, { head: 'What', cell: (e) => words(e.action.replace('.', ' ')) }, { head: 'About', cell: (e) => e.target_id }, { head: 'Result', cell: (e) => <Status value={e.outcome} label={{ success: 'Done', denied: 'Refused', failure: 'Failed' }[e.outcome]} /> }, { head: 'From', cell: (e) => e.ip && <Mono>{e.ip}</Mono> }]} /><More shown={p.items.length} total={p.total} onMore={() => setLimit(limit + 50)} /></> : <Empty title="Nothing found" />}</Loaded></Card></>
}

export function Account() {
  const { session } = useSession(), demo = session?.organization?.is_demo
  const devices = useApi<{ id: string; current: boolean; issued_at: string; ip: string; user_agent: string }[]>('/me/sessions')
  const [v, setV] = useState({ current_password: '', new_password: '' })
  const [step, setStep] = useState<'on' | 'off' | null>(null)
  const end = useChange((id: string) => api.remove(`/me/sessions/${id}`), 'That device is signed out.')
  const save = useChange(() => api.post('/me/password', v), 'Password changed. Your other devices are signed out.', { onSuccess: () => setV({ current_password: '', new_password: '' }) })
  return <div className="grid max-w-4xl gap-4 lg:grid-cols-2"><Card title="Profile"><Facts items={[['Name', session?.user.full_name], ['Email', session?.user.email], ['Role', session?.role && ROLE_NAMES[session.role]], ['Two-step sign-in', <span key="m" className="flex flex-wrap items-center gap-3">{session?.user.mfa_enabled ? 'On' : 'Off'}{!demo && <button type="button" className="text-accent hover:underline" onClick={() => setStep(session?.user.mfa_enabled ? 'off' : 'on')}>{session?.user.mfa_enabled ? 'Turn off' : 'Turn on'}<span className="sr-only"> two-step sign-in</span></button>}</span>]]} />{step && <Dialog title="Two-step sign-in" onClose={() => setStep(null)}>{step === 'on' ? <TwoStepSetup onDone={() => setStep(null)} /> : <TwoStepOff onDone={() => setStep(null)} />}</Dialog>}</Card>
    <Card title="Signed-in devices"><Loaded query={devices} rows={2}>{(list) => <ul className="space-y-2.5">{list.map((d) => <li key={d.id} className="flex items-start justify-between gap-3"><span className="min-w-0"><span className="block font-medium break-words">{d.user_agent}{d.current && <span className="font-normal text-good"> this device</span>}</span><span className="text-[14px] text-muted">since {ago(d.issued_at)}, {d.ip}</span></span>{!d.current && <Button kind="quiet" busy={end.isPending && end.variables === d.id} onClick={() => end.mutate(d.id)}>Sign out<span className="sr-only"> {d.user_agent}</span></Button>}</li>)}</ul>}</Loaded></Card>
    <Card title="Password">{demo ? <p className="text-soft">The demo account has no password.</p> : <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate() }}><Field label="Current password"><Input type="password" required autoComplete="current-password" value={v.current_password} onChange={(e) => setV({ ...v, current_password: e.target.value })} /></Field><Field label="New password" hint="At least 12 characters."><Input type="password" required minLength={12} autoComplete="new-password" value={v.new_password} onChange={(e) => setV({ ...v, new_password: e.target.value })} /></Field><Problem error={save.error} /><Button kind="primary" type="submit" busy={save.isPending}>Change password</Button></form>}</Card></div>
}
