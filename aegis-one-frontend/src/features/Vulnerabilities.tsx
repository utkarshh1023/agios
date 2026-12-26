import { useState } from 'react'
import { Link, useParams } from 'react-router'
import { SeverityBars } from '../components/charts'
import { Button, Card, Empty, Facts, Filters, Loaded, Mono, More, PageHead, Pick, Problem, SearchBox, SeverityTag, Status, Table } from '../components/ui'
import { api } from '../lib/api'
import { useFilters } from '../lib/filters'
import { csv, date, dateTime, percent, words } from '../lib/format'
import { useApi, useChange, useSession } from '../lib/session'
import type { Finding, FindingDetail, FindingSummary, Member, Page } from '../lib/types'
import { ExportButton, ReasonDialog } from './Threats'

const PARTS: Record<string, [string, number]> = { severity: ['Severity', 35], exploitability: ['Used by attackers', 25], asset_importance: ['Importance of the system', 15], exposure: ['Reachable from the internet', 15], business_impact: ['Impact on the business', 10] }

export function Vulnerabilities() {
  const [f, set] = useFilters()
  const [limit, setLimit] = useState(50)
  const query = useApi<Page<Finding>>('/vulnerabilities', { ...f, limit }), summary = useApi<FindingSummary>('/vulnerabilities/summary')
  const filtered = ['q', 'band', 'status', 'exploited', 'overdue'].some((k) => f[k])
  return (
    <><PageHead title="Vulnerabilities">Known weaknesses in your software, in the order to fix them.</PageHead>
      <Loaded query={summary} rows={3}>{(s) => <div className="mb-5 grid gap-4 lg:grid-cols-[1.4fr_1fr_1fr_1fr]"><Card><SeverityBars counts={s.by_band} to={(b) => `/vulnerabilities?band=${b}`} /></Card>{([['Used by attackers', s.known_exploited, 'on the public list of exploited vulnerabilities', '?exploited=true'], ['Past the due date', s.overdue, 'critical 7 days, high 30, medium 90, low 180', '?overdue=true'], ['Fixed in 30 days', s.fixed_30_days, 'confirmed by a new check', '?status=remediated']] as const).map(([label, value, why, to]) => <Link key={label} to={to} className="rounded-panel border border-line bg-panel px-5 py-4 hover:bg-raised"><span className="text-soft">{label}</span><span className="figure mt-1 block text-[32px] leading-tight">{value}</span><span className="text-[14px] text-muted">{why}</span></Link>)}</div>}</Loaded>
      <Filters><SearchBox placeholder="Search by name, CVE or system" value={f.q ?? ''} onChange={(v) => set('q', v)} /><Pick label="Priority" value={f.band ?? ''} onChange={(v) => set('band', v)} options={[['', 'Any priority'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']]} /><Pick label="Status" value={f.status ?? ''} onChange={(v) => set('status', v)} options={[['', 'Not fixed'], ['all', 'Any status'], ['remediated', 'Fixed'], ['accepted_risk', 'Accepted risk'], ['false_positive', 'Not affected']]} /><Pick label="Order" value={f.sort ?? ''} onChange={(v) => set('sort', v)} options={[['', 'Most urgent first'], ['due', 'Due date'], ['cvss', 'CVSS score'], ['newest', 'Newest']]} />
        {(f.exploited || f.overdue) && <Button onClick={() => { set('exploited', ''); set('overdue', '') }}>{f.exploited ? 'Used by attackers' : 'Overdue'} ×<span className="sr-only"> remove filter</span></Button>}
        <ExportButton name="vulnerabilities" disabled={!query.data?.items.length} build={() => csv(['cve', 'name', 'system', 'priority', 'band', 'cvss', 'status', 'due'], (query.data?.items ?? []).map((v) => [v.cve_id, v.title, v.asset.name, v.priority.score, v.priority.band, v.cvss_score, v.status, v.due_on.slice(0, 10)]))} /></Filters>
      <Card flush><Loaded query={query}>{(p) => p.items.length ? <>
        <Table label="Vulnerabilities" rows={p.items} rowKey={(v) => v.id} to={(v) => `/vulnerabilities/${v.id}`} columns={[{ head: 'Vulnerability', cell: (v) => <><span className="block">{v.title}</span><span className="text-[13px] font-normal text-muted">{v.cve_id}{v.known_exploited && ', used by attackers'}</span></> }, { head: 'System', cell: (v) => v.asset.name }, { head: 'Priority', cell: (v) => <span className="flex items-center gap-3"><strong className="figure w-7">{v.priority.score}</strong><SeverityTag level={v.priority.band} /></span> }, { head: 'CVSS', cell: (v) => v.cvss_score?.toFixed(1) ?? 'Not scored' }, { head: 'Status', cell: (v) => <Status value={v.status} label={v.status === 'remediated' ? 'Fixed' : undefined} /> }, { head: 'Due', cell: (v) => <span className={v.overdue ? 'whitespace-nowrap text-critical' : 'whitespace-nowrap'}>{date(v.due_on)}{v.overdue && ', overdue'}</span> }, { head: 'Assigned to', cell: (v) => v.assignee?.full_name ?? <span className="text-muted">Nobody</span> }]} />
        <More shown={p.items.length} total={p.total} onMore={() => setLimit(limit + 50)} /></>
        : filtered ? <Empty title="Nothing matches">Change or clear the filters.</Empty> : <Empty title="No open vulnerabilities">Either everything is up to date, or AEGIS ONE does not know your software yet. Add it on the page of a system.</Empty>}</Loaded></Card>
    </>
  )
}

export function VulnerabilityPage() {
  const { id = '' } = useParams()
  const { can } = useSession(), write = can('vulns:write')
  const query = useApi<FindingDetail>(`/vulnerabilities/${id}`), members = useApi<Page<Member>>('/organization/members')
  const [ask, setAsk] = useState<string | null>(null)
  const change = useChange((v: Record<string, string>) => api.patch(`/vulnerabilities/${id}`, v), 'Saved.', { onSuccess: () => setAsk(null) })
  return (
    <Loaded query={query}>
      {(v) => { const open = ['open', 'in_progress'].includes(v.status); return <>
        <PageHead back={{ to: '/vulnerabilities', label: 'All vulnerabilities' }} title={`${v.title} on ${v.asset.name}`} actions={write && (open ? <>{v.status === 'open' && <Button busy={change.isPending} onClick={() => change.mutate({ status: 'in_progress' })}>Start working on it</Button>}<Button onClick={() => setAsk('accepted_risk')}>Accept the risk</Button><Button onClick={() => setAsk('false_positive')}>Not affected</Button><Button kind="primary" busy={change.isPending} onClick={() => change.mutate({ status: 'remediated', note: 'Marked as fixed.' })}>Mark as fixed</Button></> : <Button busy={change.isPending} onClick={() => change.mutate({ status: 'open', note: 'Opened again.' })}>Open again</Button>)}>{v.description}</PageHead>
        <Problem error={ask ? null : change.error} />
        <div className="grid gap-4 xl:grid-cols-[1.7fr_1fr]">
          <div className="space-y-4">
            <Card title="How to fix it"><p className="text-[16px]">{v.fix}</p></Card>
            <Card title={`Priority ${v.priority.score} of 100`} note={v.known_exploited && v.asset.internet_exposed ? 'Attackers use this, and the system is on the internet. Such cases never score below 90.' : v.priority.severity_assumed ? 'Nobody has published a score for this CVE yet, so 7.0 is assumed.' : 'What makes this urgent, or not'}><ul className="space-y-3">{Object.entries(v.priority.parts).map(([k, n]) => { const [label, max] = PARTS[k] ?? [words(k), 100]; return <li key={k}><div className="mb-1 flex justify-between"><span>{label}</span><span className="tabular text-soft">{n.toFixed(0)} of {max}</span></div><div aria-hidden className="h-2 rounded-full bg-raised"><div className="h-full rounded-full bg-accent" style={{ width: `${(n / max) * 100}%` }} /></div></li> })}</ul></Card>
            <Card title="History" flush><ul className="pb-2">{v.history.map((h, i) => <li key={i} className="px-5 py-2"><span className="font-medium">{h.actor}</span> {h.from ? `changed it from ${words(h.from).toLowerCase()} to ${words(h.to).toLowerCase()}` : 'found it'}. {h.note && <span className="text-soft">{h.note}</span>}<span className="block text-[14px] text-muted">{dateTime(h.at)}</span></li>)}</ul></Card>
          </div>
          <Card title="Details" className="self-start"><Facts items={[['Status', <Status key="s" value={v.status} label={v.status === 'remediated' ? 'Fixed' : undefined} />], ['Priority', <SeverityTag key="p" level={v.priority.band} />], ['Due', <span key="d" className={v.overdue ? 'text-critical' : ''}>{date(v.due_on)}{v.overdue && ', overdue'}</span>], ['System', <Link key="a" className="text-accent hover:underline" to={`/attack-surface/${v.asset.id}`}>{v.asset.name}</Link>], ['Why we think so', v.matched_on], ['Assigned to', write ? <Pick key="w" label="Assigned to" value={v.assignee?.id ?? ''} disabled={change.isPending} onChange={(x) => change.mutate({ assignee_id: x })} options={[['', 'Nobody'], ...(members.data?.items ?? []).map((m) => [m.user.id, m.user.full_name] as const)]} /> : v.assignee?.full_name ?? 'Nobody'], ['Used by attackers', v.known_exploited ? 'Yes, known' : 'Not known'], ['Chance of an attack', v.epss === null ? null : `${percent(v.epss)} within 30 days (EPSS)`], ['CVSS', v.cvss_score === null ? 'Not scored yet' : `${v.cvss_score.toFixed(1)}, by ${v.cvss_source}`], ['Vector', v.cvss_vector && <Mono>{v.cvss_vector}</Mono>], ['Published', date(v.published_at)], ['More about it', <span key="r" className="flex flex-col">{v.references.map((r) => <a key={r} className="truncate text-accent hover:underline" href={r} target="_blank" rel="noreferrer">{new URL(r).host}</a>)}</span>]]} /></Card>
        </div>
        {ask && <ReasonDialog title={ask === 'accepted_risk' ? 'Accept this risk' : 'Mark as not affected'} label={ask === 'accepted_risk' ? 'Why is this acceptable?' : 'How do you know?'} error={change.error} busy={change.isPending} onClose={() => { setAsk(null); change.reset() }} onSave={(note) => change.mutate({ status: ask, note })} />}
      </> }}
    </Loaded>
  )
}
