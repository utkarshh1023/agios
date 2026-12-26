import { ArrowRight, TrendingDown, TrendingUp } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { Meter, ScoreRing, SeverityBars, SplitBar, ThreatChart } from '../components/charts'
import { Card, cx, Empty, Loaded, Pick, SeverityMark, Status } from '../components/ui'
import { ago, dateTime, incidentRef, plural, words } from '../lib/format'
import { useApi, useSession } from '../lib/session'
import type { FactorKey, Overview as Data, TrendPoint } from '../lib/types'

const AREAS: [FactorKey, string, string][] = [['vulnerabilities', 'Vulnerabilities', '/vulnerabilities'], ['threats', 'Threats', '/incidents'], ['exposure', 'Internet exposure', '/attack-surface'], ['cloud', 'Cloud', '/cloud'], ['access', 'Sign-in security', '/settings/members']]

const Kpi = ({ to, label, value, children, alarm }: { to: string; label: string; value: number; children?: ReactNode; alarm?: boolean }) => (
  <Link to={to} className="rounded-panel border border-line bg-panel px-5 py-4 transition-colors hover:bg-raised"><span className="text-soft">{label}</span><span className={cx('figure mt-1 block text-[32px] leading-tight', alarm && 'text-critical')}>{value}</span><span className="text-[14px] text-muted">{children}</span></Link>
)

function headline(d: Data): string {
  if (!d.monitored_assets) return "Let's set up your security view."
  const n = d.critical_incidents + d.next_steps.length - (d.critical_incidents ? 1 : 0)
  if (d.critical_incidents) return `${plural(d.critical_incidents, 'critical incident')} ${d.critical_incidents === 1 ? 'needs' : 'need'} attention now.`
  return n ? `${plural(n, 'thing')} ${n === 1 ? 'needs' : 'need'} attention.` : 'Everything looks fine.'
}

export default function Overview() {
  const { session } = useSession()
  const [days, setDays] = useState('30')
  const query = useApi<Data>('/dashboard/overview', undefined, { refetchInterval: 60_000 })
  const trend = useApi<TrendPoint[]>('/dashboard/threat-trends', { days })
  const hour = new Date().getHours()
  return (
    <Loaded query={query} rows={10}>
      {(d) => {
        const change = d.score.score !== null && d.previous_score !== null ? d.score.score - d.previous_score : 0
        return (
          <div className="space-y-5">
            <header className="flex flex-wrap items-end justify-between gap-x-6 gap-y-2">
              <div><p className="text-soft">Good {hour < 12 ? 'morning' : hour < 18 ? 'afternoon' : 'evening'}, {session?.user.full_name.split(' ')[0]}</p><h1 className="title text-[28px] leading-tight">{headline(d)}</h1></div>
              <p className="text-[14px] text-muted">{session?.organization?.name}. Updated {dateTime(d.updated_at)}</p>
            </header>

            <div className="grid gap-4 lg:grid-cols-[minmax(300px,1.15fr)_2fr]">
              <Link to="/settings/score" className="flex items-center gap-5 rounded-panel border border-line bg-panel px-5 py-4 transition-colors hover:bg-raised">
                <ScoreRing value={d.score.score} />
                <span className="min-w-0"><span className="text-soft">Security posture</span><span className="title block text-[22px] leading-tight">{words(d.score.band)}</span>
                  {d.score.score !== null && change !== 0 && <span className="mt-1 flex items-center gap-1.5 text-[14px] text-soft">{change > 0 ? <TrendingUp aria-hidden className="size-4 text-good" /> : <TrendingDown aria-hidden className="size-4 text-critical" />}{Math.abs(change)} {change > 0 ? 'higher' : 'lower'} than last week</span>}
                  <span className="mt-1 block text-[14px] text-muted">{d.score.capped ? 'Held at 59 while a critical incident is open' : `Based on ${d.score.coverage}% of the full picture`}</span></span>
              </Link>
              <div className="grid grid-cols-2 gap-4">
                <Kpi to="/threats" label="Active threats" value={d.active_threats}>high or critical alerts</Kpi>
                <Kpi to="/incidents?severity=critical" label="Critical incidents" value={d.critical_incidents} alarm={d.critical_incidents > 0}>{plural(d.open_incidents, 'incident')} open in total</Kpi>
                <Kpi to="/vulnerabilities" label="Open vulnerabilities" value={d.open_vulnerabilities}>{d.overdue_vulnerabilities ? `${d.overdue_vulnerabilities} past the due date` : 'none overdue'}</Kpi>
                <Kpi to="/attack-surface" label="Monitored assets" value={d.monitored_assets}>{d.assets_by_status.unknown ? `${d.assets_by_status.unknown} not checked yet` : 'all checked'}</Kpi>
              </div>
            </div>

            {d.monitored_assets > 0 && <>
              <div className="grid gap-4 xl:grid-cols-[2fr_1fr]">
                <Card title="Threat activity" note="New alerts" actions={<Pick label="Period" value={days} onChange={setDays} options={[['1', 'Last 24 hours'], ['7', 'Last 7 days'], ['30', 'Last 30 days']]} />}><Loaded query={trend}>{(points) => <ThreatChart points={points} hourly={days === '1'} />}</Loaded></Card>
                <Card title="Vulnerabilities by priority" note="Open ones, by what to fix first"><SeverityBars counts={d.vulnerabilities_by_band} to={(s) => `/vulnerabilities?band=${s}`} /></Card>
              </div>
              <div className="grid gap-4 lg:grid-cols-2 xl:grid-cols-3">
                <Card title="Risk by area" note="100 is best"><ul className="space-y-3.5">{AREAS.map(([k, label, to]) => { const v = d.score.factors[k]; return <li key={k}><Link to={to} className="block rounded-control hover:text-accent"><span className="mb-1.5 flex justify-between"><span>{label}</span><span className="figure">{v === null ? <span className="font-normal text-muted">Not measured</span> : Math.round(v)}</span></span><Meter value={v} label={label} /></Link></li> })}</ul></Card>
                <Card title="Asset status" note={plural(d.monitored_assets, 'system')}><SplitBar parts={[{ key: 'a', label: 'At risk', value: d.assets_by_status.at_risk, color: 'var(--critical)', to: '/attack-surface?status=at_risk' }, { key: 'b', label: 'Needs attention', value: d.assets_by_status.attention, color: 'var(--medium)', to: '/attack-surface?status=attention' }, { key: 'c', label: 'Healthy', value: d.assets_by_status.healthy, color: 'var(--good)', to: '/attack-surface?status=healthy' }, { key: 'd', label: 'Not checked yet', value: d.assets_by_status.unknown, color: 'var(--muted)', to: '/attack-surface?status=unknown' }]} /></Card>
                <Card title="Recent incidents" className="lg:max-xl:col-span-2" actions={<Link to="/incidents?status=all" className="text-[14px] text-accent hover:underline">All incidents</Link>} flush>{d.recent_incidents.length ? <ul>{d.recent_incidents.map((i) => <li key={i.id}><Link to={`/incidents/${i.id}`} className="flex items-start gap-3 px-5 py-2.5 hover:bg-raised"><span className="pt-1"><SeverityMark level={i.severity} /></span><span className="min-w-0 flex-1"><span className="block leading-snug">{i.title}</span><span className="text-[14px] text-muted">{incidentRef(i.number)}, {ago(i.created_at)}</span></span><Status value={i.status} /></Link></li>)}</ul> : <Empty title="No incidents" />}</Card>
              </div>
            </>}

            <div className="grid gap-4 xl:grid-cols-[1.2fr_1fr_1fr]">
              <Card title={d.monitored_assets ? 'What to do next' : 'Three steps to start'} flush><ol>{d.next_steps.map((s) => <li key={s.id}><Link to={s.link} className="group flex items-center gap-3 border-t border-line/60 px-5 py-3.5 first:border-0 hover:bg-raised"><span className="min-w-0 flex-1"><span className="block font-medium">{s.title}</span><span className="block text-[14px] text-soft">{s.why}</span></span><ArrowRight aria-hidden className="size-4 shrink-0 text-muted group-hover:text-accent" /></Link></li>)}</ol>{d.next_steps.length === 0 && <Empty title="Nothing to do" />}</Card>
              {d.recent_alerts.length > 0 && <Card title="Recent alerts" flush><ul>{d.recent_alerts.map((a) => <li key={a.id}><Link to={`/threats/${a.id}`} className="flex gap-3 px-5 py-2.5 hover:bg-raised"><span className="pt-1"><SeverityMark level={a.severity} /></span><span className="min-w-0"><span className="block leading-snug">{a.title}</span><span className="text-[14px] text-muted">{ago(a.last_seen_at)}</span></span></Link></li>)}</ul></Card>}
              {d.activity.length > 0 && <Card title="Latest activity" flush><ul>{d.activity.map((a) => <li key={a.id} className="px-5 py-2.5 leading-snug"><span className="font-medium">{a.actor}</span> {a.text}<span className="block text-[14px] text-muted">{ago(a.at)}</span></li>)}</ul></Card>}
            </div>
          </div>
        )
      }}
    </Loaded>
  )
}
