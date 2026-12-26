import { CircleCheck, CircleX, Plus } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router'
import { Button, Card, Dialog, Empty, Facts, Field, Filters, Input, Loaded, Mono, More, PageHead, Pick, Problem, SearchBox, Secret, Select, SeverityTag, Status, Table, Tabs, useToast } from '../components/ui'
import { api } from '../lib/api'
import { useFilters } from '../lib/filters'
import { ago, csv, date, plural, words } from '../lib/format'
import { useApi, useChange, useSession } from '../lib/session'
import type { Asset, AssetDetail, Authorization, Member, Page, QuietHours } from '../lib/types'
import { ExportButton } from './Threats'
import { Connections, SoftwareDialog } from './SurfaceDialogs'

export const STATUS_WORDS: Record<string, string> = { at_risk: 'At risk', attention: 'Needs attention', healthy: 'Healthy', unknown: 'Not checked yet' }
const KINDS: [string, string][] = [['domain', 'Domain'], ['application', 'Application'], ['server', 'Server'], ['database', 'Database'], ['storage', 'Storage'], ['ip', 'IP address'], ['cloud_resource', 'Cloud resource']]
const FIVE: [string, string][] = [['1', '1, hardly'], ['2', '2'], ['3', '3, normal'], ['4', '4'], ['5', '5, vital']]
const Head = ({ action }: { action?: React.ReactNode }) => <><PageHead title="Attack Surface" actions={action}>Everything you run, and what an outsider can see of it.</PageHead><Tabs label="Attack surface" items={[['/attack-surface', 'Systems'], ['/attack-surface/domains', 'Proof of ownership']]} /></>

export function Assets() {
  const { can } = useSession()
  const [f, set] = useFilters()
  const [limit, setLimit] = useState(50), [adding, setAdding] = useState(false)
  const query = useApi<Page<Asset>>('/assets', { ...f, limit })
  const add = can('assets:write') && <Button kind="primary" onClick={() => setAdding(true)}><Plus aria-hidden className="size-4" />Add a system</Button>
  const filtered = Object.values(f).some(Boolean)
  return (
    <><Head action={add} />
      {(filtered || !!query.data?.items.length) && <Filters><SearchBox placeholder="Search systems" value={f.q ?? ''} onChange={(v) => set('q', v)} /><Pick label="Type" value={f.kind ?? ''} onChange={(v) => set('kind', v)} options={[['', 'Any type'], ...KINDS]} /><Pick label="Status" value={f.status ?? ''} onChange={(v) => set('status', v)} options={[['', 'Any status'], ...Object.entries(STATUS_WORDS)]} /><Pick label="Reachable" value={f.exposed ?? ''} onChange={(v) => set('exposed', v)} options={[['', 'Anywhere'], ['true', 'On the internet'], ['false', 'Internal only']]} /><ExportButton name="systems" disabled={!query.data?.items.length} build={() => csv(['name', 'type', 'status', 'risk', 'internet', 'owner', 'last checked'], (query.data?.items ?? []).map((a) => [a.name, a.kind, a.status, a.risk_score, a.internet_exposed === null ? 'unknown' : String(a.internet_exposed), a.owner?.full_name ?? '', a.last_scanned_at]))} /></Filters>}
      <Card flush><Loaded query={query}>{(p) => p.items.length ? <>
        <Table label="Systems" rows={p.items} rowKey={(a) => a.id} to={(a) => `/attack-surface/${a.id}`} columns={[{ head: 'System', cell: (a) => a.name }, { head: 'Type', cell: (a) => words(a.kind) }, { head: 'Status', cell: (a) => <Status value={a.status} label={STATUS_WORDS[a.status]} /> }, { head: 'Risk', cell: (a) => (a.status === 'unknown' ? '' : <strong className="figure">{a.risk_score}</strong>) }, { head: 'Reachable', cell: (a) => (a.internet_exposed === null ? 'Unknown' : a.internet_exposed ? 'Internet' : 'Internal') }, { head: 'Open problems', cell: (a) => a.open_findings || '' }, { head: 'Owner', cell: (a) => a.owner?.full_name ?? <span className="text-muted">Nobody</span> }, { head: 'Checked', cell: (a) => <span className="whitespace-nowrap">{ago(a.last_scanned_at)}</span> }]} />
        <More shown={p.items.length} total={p.total} onMore={() => setLimit(limit + 50)} /></>
        : filtered ? <Empty title="No system matches">Change or clear the filters.</Empty> : <Empty title="No systems yet" action={add}>Start with the domain your customers use. You can add servers and databases afterwards.</Empty>}</Loaded></Card>
      {adding && <AddAsset onClose={() => setAdding(false)} />}
    </>
  )
}

function AddAsset({ onClose }: { onClose: () => void }) {
  const go = useNavigate(), members = useApi<Page<Member>>('/organization/members')
  const [v, setV] = useState({ name: '', kind: 'domain', environment: 'production', criticality: '3', business_impact: '3', owner_id: '' })
  const add = useChange(() => api.post<Asset>('/assets', { ...v, criticality: Number(v.criticality), business_impact: Number(v.business_impact) }), 'System added.', { onSuccess: (a) => { onClose(); void go(`/attack-surface/${a.id}`) } })
  const pick = (key: keyof typeof v, label: string, options: [string, string][], hint?: string) => <Field label={label} hint={hint}><Select value={v[key]} onChange={(e) => setV({ ...v, [key]: e.target.value })}>{options.map(([k, t]) => <option key={k} value={k}>{t}</option>)}</Select></Field>
  return (
    <Dialog title="Add a system" onClose={onClose}><form className="grid gap-4 sm:grid-cols-2" onSubmit={(e) => { e.preventDefault(); add.mutate() }}>
      <div className="sm:col-span-2"><Field label="Name" hint="A domain such as shop.example.com, or the name of a server."><Input required autoFocus maxLength={255} value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field></div>
      {pick('kind', 'Type', KINDS)}{pick('environment', 'Used for', [['production', 'Real work'], ['staging', 'Testing before release'], ['development', 'Development'], ['other', 'Something else']])}
      {pick('criticality', 'How important is it?', FIVE)}{pick('business_impact', 'How bad is it if it fails?', FIVE)}
      <div className="sm:col-span-2">{pick('owner_id', 'Who looks after it?', [['', 'Nobody yet'], ...(members.data?.items ?? []).map((m): [string, string] => [m.user.id, m.user.full_name])])}</div>
      <div className="sm:col-span-2"><Problem error={add.error} /><div className="flex justify-end gap-2"><Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={add.isPending}>Add</Button></div></div>
    </form></Dialog>
  )
}

export function AssetPage() {
  const { id = '' } = useParams()
  const { can, session } = useSession(), go = useNavigate(), toast = useToast()
  const query = useApi<AssetDetail>(`/assets/${id}`), members = useApi<Page<Member>>('/organization/members')
  const [removing, setRemoving] = useState(false), [listing, setListing] = useState(false)
  const change = useChange((v: Partial<{ criticality: number; business_impact: number; expected_ports: number[] }>) => api.patch(`/assets/${id}`, v), 'Saved.')
  const scan = useChange(() => api.post(`/assets/${id}/scan`), 'Check started.')
  const owner = useChange((owner_id: string) => api.patch(`/assets/${id}`, { owner_id }), 'Owner saved.')
  const remove = useChange(() => api.remove(`/assets/${id}`), undefined, { onSuccess: () => { toast('System removed.'); void go('/attack-surface') } })
  const demo = session?.organization?.is_demo
  return (
    <Loaded query={query}>
      {(a) => { const failed = a.checks.filter((c) => !c.passed), outside = ['domain', 'application', 'ip'].includes(a.kind); return <>
        <PageHead back={{ to: '/attack-surface', label: 'All systems' }} title={a.name} actions={<>{can('scans:run') && outside && a.authorization_id && <Button kind="primary" busy={scan.isPending} disabled={demo} title={demo ? 'Scans are off in the demo' : undefined} onClick={() => scan.mutate()}>Check now</Button>}{can('assets:write') && <Button onClick={() => setRemoving(true)}>Remove</Button>}</>}>
          {words(a.kind)}, {a.environment}. {a.last_scanned_at ? `Last checked ${ago(a.last_scanned_at)}.` : 'Not checked yet.'}{demo && outside && a.authorization_id && ' Checks are switched off in the demo.'}{a.scans[0] && ['queued', 'running'].includes(a.scans[0].status) && ' A check is running.'}{a.scans[0] && ['failed', 'refused'].includes(a.scans[0].status) && ` The last check did not work: ${a.scans[0].error}.`}{outside && !a.authorization_id && <> <Link className="text-accent underline" to="/attack-surface/domains">Prove that you own this domain</Link> to let AEGIS ONE check it.</>}
        </PageHead>
        <Problem error={scan.error ?? owner.error ?? change.error} />
        <div className="grid gap-4 xl:grid-cols-[1.7fr_1fr]">
          <div className="space-y-4">
            {a.checks.length > 0 && <Card title={failed.length ? `${plural(failed.length, 'thing')} to improve` : 'All checks passed'} note="What an outsider can see" flush><ul>{[...failed, ...a.checks.filter((c) => c.passed)].map((c) => <li key={c.code} className="flex gap-3 border-t border-line/60 px-5 py-3 first:border-0">{c.passed ? <CircleCheck aria-label="Passed" className="mt-0.5 size-5 shrink-0 text-good" /> : <CircleX aria-label="Not passed" className="mt-0.5 size-5 shrink-0 text-critical" />}<div className="min-w-0 flex-1"><p className={c.passed ? 'text-soft' : 'font-medium'}>{c.passed ? c.title : c.detail}</p>{!c.passed && <p className="mt-0.5 text-soft">{c.fix}</p>}</div>{!c.passed && <SeverityTag level={c.severity} />}</li>)}</ul></Card>}
            <Card title="Vulnerabilities" flush>{a.findings.length ? <Table label="Vulnerabilities" rows={a.findings} rowKey={(f) => f.id} to={(f) => `/vulnerabilities/${f.id}`} columns={[{ head: 'Vulnerability', cell: (f) => f.title }, { head: 'Priority', cell: (f) => <SeverityTag level={f.priority.band} /> }, { head: 'Due', cell: (f) => <span className={f.overdue ? 'text-critical' : ''}>{date(f.due_on)}</span> }]} /> : <p className="px-5 pb-4 text-soft">{a.software.length ? a.software_checked_at ? 'None known in the installed software.' : 'Not known yet. The software list is being compared with public sources. If they cannot be reached, AEGIS ONE tries again every 15 minutes.' : 'Not known. There is no software list for this system.'}</p>}</Card>
            <Card title="History" flush><ul className="pb-2">{a.changes.map((c) => <li key={c.at + c.field} className="flex flex-wrap gap-x-3 px-5 py-1.5"><span className="w-28 text-muted">{date(c.at)}</span><span>{c.field}: {c.from && <span className="text-muted">{c.from}, now </span>}{c.to}</span></li>)}</ul></Card>
          </div>
          <div className="space-y-4">
            <Card title="Details"><Facts items={[['Status', <Status key="s" value={a.status} label={STATUS_WORDS[a.status]} />], ['Risk', a.status === 'unknown' ? null : `${a.risk_score} of 100`], ['Reachable', a.internet_exposed === null ? 'Not known yet' : a.internet_exposed ? 'From the internet' : 'Internal only'], ['Address', a.address && <Mono>{a.address}</Mono>], ['Importance', can('assets:write') ? <Pick key="c" label="Importance" value={String(a.criticality)} disabled={change.isPending} onChange={(v) => change.mutate({ criticality: Number(v) })} options={FIVE} /> : `${a.criticality} of 5`], ['Impact if it fails', can('assets:write') ? <Pick key="b" label="Impact if it fails" value={String(a.business_impact)} disabled={change.isPending} onChange={(v) => change.mutate({ business_impact: Number(v) })} options={FIVE} /> : `${a.business_impact} of 5`], ['Owner', can('assets:write') ? <Pick key="o" label="Owner" value={a.owner?.id ?? ''} disabled={owner.isPending} onChange={(v) => owner.mutate(v)} options={[['', 'Nobody'], ...(members.data?.items ?? []).map((m) => [m.user.id, m.user.full_name] as const)]} /> : a.owner?.full_name ?? 'Nobody']]} /></Card>
            {a.tls && <Card title="Certificate"><Facts items={[['Valid until', date(a.tls.expires_at)], ['Issued by', a.tls.issuer], ['Accepts', a.tls.protocols.join(', ')]]} /></Card>}
            {a.services.length > 0 && <Card title="Open ports"><ul className="space-y-1.5">{a.services.map((s) => <li key={s.port} className="flex flex-wrap justify-between gap-x-3"><span>{s.port} {s.name}</span>{s.expected || a.expected_ports.includes(s.port) ? <span className="text-muted">expected</span> : <span><span className="text-critical">not expected</span>{can('assets:write') && <button type="button" className="ml-3 text-accent hover:underline" onClick={() => change.mutate({ expected_ports: [...a.expected_ports, s.port] })}>This is on purpose<span className="sr-only">, port {s.port}</span></button>}</span>}</li>)}</ul></Card>}
            {a.dns.length > 0 && <Card title="DNS"><Facts items={a.dns.map((d): [string, React.ReactNode] => [d.type, <Mono key={d.value}>{d.value}</Mono>])} /></Card>}
            <Card title="Software" note={a.software.length ? plural(a.software.length, 'package') : undefined} actions={can('assets:write') && <Button onClick={() => setListing(true)}>{a.software.length ? 'Update' : 'Add a list'}</Button>}>{!a.software.length ? <p className="text-soft">With a list of installed packages, AEGIS ONE can tell you which ones are known to be vulnerable.</p> : <ul className="max-h-80 space-y-1.5 overflow-y-auto" tabIndex={0} aria-label="Installed software">{a.software.map((s) => <li key={s.ecosystem + s.name + s.version} className="flex justify-between gap-3"><span>{s.name}</span><Mono>{s.version}</Mono></li>)}</ul>}</Card>
            <Connections asset={a} write={can('assets:write')} />
          </div>
        </div>
        {listing && <SoftwareDialog asset={a} onClose={() => setListing(false)} />}
        {removing && <Dialog title={`Remove ${a.name}?`} onClose={() => setRemoving(false)}><p className="text-soft">AEGIS ONE stops watching it, and its open vulnerabilities disappear from your lists. The system itself is not touched.</p><Problem error={remove.error} /><div className="mt-5 flex justify-end gap-2"><Button onClick={() => setRemoving(false)}>Keep it</Button><Button kind="danger" busy={remove.isPending} onClick={() => remove.mutate()}>Remove</Button></div></Dialog>}
      </> }}
    </Loaded>
  )
}

export function Domains() {
  const { can, session } = useSession(), write = can('domains:manage'), demo = session?.organization?.is_demo
  const query = useApi<Authorization[]>('/scan-authorizations'), quiet = useApi<QuietHours>('/scan-quiet-hours')
  const [value, setValue] = useState('')
  const add = useChange(() => api.post('/scan-authorizations', { scope_value: value }), 'Domain added. Now prove that it is yours.', { onSuccess: () => setValue('') })
  const verify = useChange((id: string) => api.post(`/scan-authorizations/${id}/verify`), 'Ownership proven. Checks can start.')
  const remove = useChange((id: string) => api.remove(`/scan-authorizations/${id}`), 'Removed. Nothing under it will be checked any more.')
  return (
    <><Head />
      <p className="mb-4 max-w-[72ch] text-soft">AEGIS ONE only checks systems that you have proven to own. The proof lasts 90 days and is tested again before each check.</p>
      {write && <Card className="mb-4"><form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); add.mutate() }}><div className="min-w-60 flex-1"><Field label="Add a domain"><Input required placeholder="example.com" value={value} onChange={(e) => setValue(e.target.value)} /></Field></div><Button kind="primary" type="submit" busy={add.isPending}>Add</Button></form><Problem error={add.error} /></Card>}
      <Problem error={verify.error ?? remove.error} />
      <Loaded query={query}>{(list) => list.length ? <div className="space-y-4">{list.map((x) => <Card key={x.id} title={x.scope_value} note={x.status === 'verified' ? `${x.method === 'cloud_account' ? 'Proven by your AWS account' : 'Proven by a DNS record'}. Valid until ${date(x.expires_at ?? '')}.` : 'Waiting for proof'} actions={<><Status value={x.status} />{write && <Button onClick={() => remove.mutate(x.id)}>Remove<span className="sr-only"> {x.scope_value}</span></Button>}</>}>{x.challenge ? <div className="space-y-3"><p>Add this TXT record to the DNS settings of <strong>{x.scope_value}</strong>. New records can take an hour to appear.</p><Secret label="TXT record" value={x.challenge} />{write && <Button kind="primary" busy={verify.isPending} disabled={demo} onClick={() => verify.mutate(x.id)}>Look for the record</Button>}{demo && <p className="text-[14px] text-muted">The demo cannot look up DNS records.</p>}</div> : undefined}</Card>)}</div> : <Card><Empty title="No proven domain yet">Add your main domain above. Everything under it is then covered.</Empty></Card>}</Loaded>
      <Loaded query={quiet} rows={3}>{(q) => <QuietCard key={JSON.stringify(q)} q={q} write={write} />}</Loaded>
    </>
  )
}

const HOURS = Array.from({ length: 24 }, (_, h): [string, string] => [String(h), `${String(h).padStart(2, '0')}:00`])
function QuietCard({ q, write }: { q: QuietHours; write: boolean }) {
  const [v, setV] = useState<QuietHours>(q.enabled ? q : { ...q, timezone: Intl.DateTimeFormat().resolvedOptions().timeZone })
  const save = useChange(() => api.put('/scan-quiet-hours', v), v.enabled ? 'Quiet hours saved. No check starts in this time.' : 'Quiet hours are off.')
  const hour = (label: string, key: 'start_hour' | 'end_hour') => <Field label={label}><Select disabled={!write || !v.enabled} value={v[key]} onChange={(e) => setV({ ...v, [key]: Number(e.target.value) })}>{HOURS.map(([k, t]) => <option key={k} value={k}>{t}</option>)}</Select></Field>
  return (
    <Card className="mt-4" title="Quiet hours" note="No check starts in this time, for example while your customers are busiest.">
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate() }}>
        <label className="flex items-center gap-2"><input type="checkbox" role="switch" className="size-4 accent-accent-fill" checked={v.enabled} disabled={!write} onChange={(e) => setV({ ...v, enabled: e.target.checked })} />Pause checks every day</label>
        <div className="grid gap-4 sm:grid-cols-3">{hour('From', 'start_hour')}{hour('Until', 'end_hour')}<Field label="Time zone"><Input required maxLength={60} disabled={!write || !v.enabled} value={v.timezone} onChange={(e) => setV({ ...v, timezone: e.target.value })} /></Field></div>
        <Problem error={save.error} />
        {write && <Button kind="primary" type="submit" busy={save.isPending} disabled={v.enabled === q.enabled && (!v.enabled || JSON.stringify(v) === JSON.stringify(q))}>Save</Button>}
      </form>
    </Card>
  )
}
