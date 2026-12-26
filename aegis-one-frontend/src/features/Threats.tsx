import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router'
import { Button, Card, Dialog, Empty, Facts, Field, Filters, Input, Loaded, Mono, More, PageHead, Pick, Problem, SearchBox, SeverityTag, Status, Select, Table, Tabs, Textarea, useToast } from '../components/ui'
import { api, DEMO } from '../lib/api'
import { useFilters } from '../lib/filters'
import { ago, csv, dateTime, incidentRef, percent, plural, save, words } from '../lib/format'
import { useApi, useChange, useSession } from '../lib/session'
import type { Alert, AlertDetail, DetectionRule, Incident, LogEvent, Model, Page, Suppression } from '../lib/types'

const TABS: [string, string][] = [['/threats', 'Alerts'], ['/threats/events', 'Events'], ['/threats/rules', 'Detection rules']]
const Head = () => <><PageHead title="Threat Monitoring">Signs of an attack, found in your logs, systems and cloud.</PageHead><Tabs label="Threat monitoring" items={TABS} /></>
export const SEVERITY_OPTIONS = [['', 'Any severity'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']] as const
const ORIGIN: Record<string, string> = { rule: 'Detection rule', anomaly: 'Unusual behaviour', cloud: 'Cloud check', surface: 'Attack surface' }

export function Alerts() {
  const [f, set] = useFilters()
  const [limit, setLimit] = useState(50)
  const query = useApi<Page<Alert>>('/alerts', { ...f, limit })
  return (
    <><Head />
      <Filters><SearchBox placeholder="Search alerts" value={f.q ?? ''} onChange={(v) => set('q', v)} /><Pick label="Severity" value={f.severity ?? ''} onChange={(v) => set('severity', v)} options={[...SEVERITY_OPTIONS]} /><Pick label="Status" value={f.status ?? ''} onChange={(v) => set('status', v)} options={[['', 'Open'], ['all', 'Any status'], ['resolved', 'Resolved'], ['false_positive', 'False alarm']]} /><Pick label="Found by" value={f.origin ?? ''} onChange={(v) => set('origin', v)} options={[['', 'Any source'], ...Object.entries(ORIGIN)]} /></Filters>
      <Card flush><Loaded query={query}>{(p) => p.items.length ? <>
        <Table label="Alerts" rows={p.items} rowKey={(a) => a.id} to={(a) => `/threats/${a.id}`} columns={[{ head: 'Alert', cell: (a) => a.title, className: 'max-w-xl' }, { head: 'Severity', cell: (a) => <SeverityTag level={a.severity} /> }, { head: 'Status', cell: (a) => <Status value={a.status} label={a.status === 'false_positive' ? 'False alarm' : undefined} /> }, { head: 'Found by', cell: (a) => ORIGIN[a.origin] }, { head: 'Incident', cell: (a) => (a.incident_number ? incidentRef(a.incident_number) : '') }, { head: 'Last seen', cell: (a) => <span className="whitespace-nowrap">{ago(a.last_seen_at)}</span> }]} />
        <More shown={p.items.length} total={p.total} onMore={() => setLimit(limit + 50)} /></>
        : <Empty title={f.q || f.severity || f.origin ? 'No alert matches' : 'No open alerts'}>{f.q || f.severity || f.origin ? 'Change or clear the filters.' : 'New alerts appear here as soon as something is found.'}</Empty>}</Loaded></Card>
    </>
  )
}

const LOOKS: Record<string, string> = { potential: 'Potential. Unusual, but not proven to be an attack.', confirmed: 'Confirmed. The events below really happened.' }

export function AlertPage() {
  const { id = '' } = useParams()
  const { can } = useSession(), go = useNavigate()
  const query = useApi<AlertDetail>(`/alerts/${id}`)
  const [closing, setClosing] = useState<'resolved' | 'false_positive' | null>(null)
  const change = useChange((v: { status: string; reason?: string }) => api.patch(`/alerts/${id}`, v), 'Alert updated.', { onSuccess: () => setClosing(null) })
  const open = useChange((a: AlertDetail) => api.post<Incident>('/incidents', { title: a.title.slice(0, 200), summary: a.explanation, severity: a.severity, alert_id: a.id, playbook: a.rule_code?.startsWith('AUTH') || a.origin === 'anomaly' ? 'account-takeover' : 'malware' }), 'Incident opened.', { onSuccess: (i) => void go(`/incidents/${i.id}`) })
  return (
    <Loaded query={query}>
      {(a) => {
        const active = ['open', 'acknowledged'].includes(a.status), write = can('alerts:write')
        return <>
          <PageHead back={{ to: '/threats', label: 'All alerts' }} title={a.title} actions={write && active && <>{a.status === 'open' && <Button busy={change.isPending} onClick={() => change.mutate({ status: 'acknowledged' })}>I am looking at it</Button>}<Button onClick={() => setClosing('false_positive')}>False alarm</Button><Button onClick={() => setClosing('resolved')}>Resolve</Button>{!a.incident_id && can('incidents:write') && <Button kind="primary" busy={open.isPending} onClick={() => open.mutate(a)}>Open an incident</Button>}</>}><p>{a.explanation}</p></PageHead>
          <Problem error={change.error ?? open.error} />
          <div className="grid gap-4 xl:grid-cols-[1.7fr_1fr]">
            <div className="space-y-4">
              {a.anomaly && <Card title="Why this looks unusual" note={`Model ${a.anomaly.model}. Unusualness ${percent(a.anomaly.score)}, uncertainty ${a.anomaly.uncertainty}.`}><ul className="space-y-3">{a.anomaly.contributions.map((c) => <li key={c.feature}><div className="flex flex-wrap justify-between gap-x-4"><span><strong className="font-semibold">{c.feature}:</strong> {c.value}</span><span className="text-muted">usually {c.usual}</span></div><div aria-hidden className="mt-1.5 h-2 rounded-full bg-raised"><div className="h-full rounded-full bg-medium" style={{ width: percent(c.share) }} /></div></li>)}</ul></Card>}
              {a.next_steps.length > 0 && active && <Card title="What to do"><ol className="list-decimal space-y-1.5 pl-5">{a.next_steps.map((s) => <li key={s}>{s}</li>)}</ol></Card>}
              <Card title="Evidence" note={`${plural(a.event_count, 'event')} led to this alert`} flush>{a.events.length ? <EventTable rows={a.events} /> : <p className="px-5 pb-4 text-soft">This alert comes from a scan or a cloud check, so there are no log events.</p>}</Card>
            </div>
            <Card title="Details" className="self-start"><Facts items={[['Severity', <SeverityTag key="s" level={a.severity} />], ['Status', <Status key="t" value={a.status} label={a.status === 'false_positive' ? 'False alarm' : undefined} />], ['Certainty', LOOKS[a.certainty]], ['System', a.asset && <Link className="text-accent hover:underline" to={`/attack-surface/${a.asset.id}`}>{a.asset.name}</Link>], ['Incident', a.incident_id && a.incident_number && <Link className="text-accent hover:underline" to={`/incidents/${a.incident_id}`}>{incidentRef(a.incident_number)}</Link>], ['Found by', a.rule_code ? `Rule ${a.rule_code}` : ORIGIN[a.origin]], ['First seen', dateTime(a.first_seen_at)], ['Last seen', dateTime(a.last_seen_at)], ['Technique', a.techniques.length > 0 && <span className="flex flex-col">{a.techniques.map((t) => <a key={t.id} className="text-accent hover:underline" href={`https://attack.mitre.org/techniques/${t.id.replace('.', '/')}/`} target="_blank" rel="noreferrer">{t.name} ({t.id})</a>)}</span>], ['Often a false alarm', a.false_positives], ['Closed because', a.closed_reason]]} /></Card>
          </div>
          {closing && <ReasonDialog title={closing === 'resolved' ? 'Resolve this alert' : 'Mark as a false alarm'} label={closing === 'resolved' ? 'What solved it?' : 'Why is it harmless?'} error={change.error} busy={change.isPending} onClose={() => setClosing(null)} onSave={(reason) => change.mutate({ status: closing, reason })} />}
        </>
      }}
    </Loaded>
  )
}

export function ReasonDialog({ title, label, error, busy, onClose, onSave, action = 'Save' }: { title: string; label: string; error: unknown; busy: boolean; onClose: () => void; onSave: (reason: string) => void; action?: string }) {
  const [text, setText] = useState('')
  return <Dialog title={title} onClose={onClose}><form onSubmit={(e) => { e.preventDefault(); onSave(text) }}><Field label={label} hint="Your team sees this later."><Textarea required value={text} onChange={(e) => setText(e.target.value)} /></Field><Problem error={error} /><div className="mt-5 flex justify-end gap-2"><Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={busy}>{action}</Button></div></form></Dialog>
}

const EventTable = ({ rows }: { rows: LogEvent[] }) => {
  const [raw, setRaw] = useState<LogEvent | null>(null)
  return <><Table label="Events" rows={rows} rowKey={(e) => e.id} columns={[{ head: 'What happened', cell: (e) => <button type="button" className="text-left hover:text-accent" onClick={() => setRaw(e)}>{e.message}</button>, className: 'max-w-xl' }, { head: 'Result', cell: (e) => <Status value={e.outcome} /> }, { head: 'System', cell: (e) => e.host }, { head: 'Account', cell: (e) => e.username }, { head: 'From', cell: (e) => e.source_ip && <span className="whitespace-nowrap"><Mono>{e.source_ip}</Mono>{e.source_country && ` ${e.source_country}`}</span> }, { head: 'Time', cell: (e) => <span className="whitespace-nowrap">{dateTime(e.occurred_at)}</span> }]} />
    {raw && <Dialog wide title="Event" onClose={() => setRaw(null)}><Facts items={[['Time', new Date(raw.occurred_at).toLocaleString()], ['Kind', `${words(raw.category)}, ${words(raw.action)}`], ['Result', words(raw.outcome)], ['System', raw.host], ['Account', raw.username], ['From', raw.source_ip]]} /><p className="mt-5 mb-1.5 text-muted">Original log line</p><pre className="overflow-x-auto rounded-control border border-line bg-ground p-3 font-mono text-[13px] whitespace-pre-wrap">{raw.raw}</pre></Dialog>}</>
}

export function Events() {
  const [f, set] = useFilters()
  const [limit, setLimit] = useState(50)
  const query = useApi<Page<LogEvent>>('/events', { ...f, limit })
  return (
    <><Head />
      <Filters><SearchBox placeholder="Search events" value={f.q ?? ''} onChange={(v) => set('q', v)} /><Pick label="Kind" value={f.category ?? ''} onChange={(v) => set('category', v)} options={[['', 'Any kind'], ['authentication', 'Sign-ins'], ['account', 'Account changes'], ['process', 'Programs'], ['network', 'Network'], ['web', 'Web requests']]} /><Pick label="Result" value={f.outcome ?? ''} onChange={(v) => set('outcome', v)} options={[['', 'Any result'], ['success', 'Success'], ['failure', 'Failure']]} />
        <ExportButton name="events" disabled={!query.data?.items.length} build={() => csv(['time', 'kind', 'result', 'system', 'account', 'from', 'message'], (query.data?.items ?? []).map((e) => [e.occurred_at, e.category, e.outcome, e.host, e.username, e.source_ip, e.message]))} /></Filters>
      <Card flush><Loaded query={query}>{(p) => p.items.length ? <><EventTable rows={p.items} /><More shown={p.items.length} total={p.total} onMore={() => setLimit(limit + 50)} /></> : <Empty title="No events">{f.q || f.category || f.outcome ? 'Nothing matches these filters.' : <>Connect a <Link className="text-accent underline" to="/settings/sources">log source</Link> to start receiving events.</>}</Empty>}</Loaded></Card>
    </>
  )
}

const SANDBOX = import.meta.env.VITE_SANDBOX === 'true'
/** Exports what is on screen. The web preview of the demo may not save files, so it shows the text to copy. */
export function ExportButton({ name, build, disabled }: { name: string; build: () => string; disabled?: boolean }) {
  const [text, setText] = useState<string | null>(null)
  const toast = useToast()
  return <><Button disabled={disabled} onClick={() => { const data = build(); if (SANDBOX) setText(data); else { save(new Blob(['\uFEFF', data], { type: 'text/csv' }), `aegis-${name}${DEMO ? '-sample' : ''}.csv`); toast('File saved.') } }}>Export CSV</Button>
    {text !== null && <Dialog wide title="Export" onClose={() => setText(null)}><p className="mb-3 text-soft">This web preview cannot save files. Copy the text into a file that ends in .csv.</p><Textarea readOnly rows={12} value={text} aria-label="CSV" className="font-mono text-[13px]" onFocus={(e) => e.target.select()} /></Dialog>}</>
}

export function Rules() {
  const { can } = useSession()
  const rules = useApi<DetectionRule[]>('/detection-rules'), models = useApi<Model[]>('/models')
  const exceptions = useApi<Suppression[]>('/detection-suppressions'), [adding, setAdding] = useState(false)
  const drop = useChange((id: string) => api.remove(`/detection-suppressions/${id}`), 'Exception removed. The rule counts it again.')
  const [edit, setEdit] = useState<DetectionRule | null>(null)
  const save = useChange((v: { code: string; enabled?: boolean; parameters?: Record<string, number> }) => api.patch(`/detection-rules/${v.code}`, v), 'Rule updated. It applies to the next event.', { onSuccess: () => setEdit(null) })
  const write = can('rules:write')
  return (
    <><Head /><Problem error={edit ? null : save.error} />
      <div className="grid gap-4 lg:grid-cols-2">
        <Loaded query={rules}>{(list) => list.map((r) => (
          <Card key={r.code} className={r.enabled ? '' : 'opacity-70'} title={r.name} note={`${r.code}, ${plural(r.alerts_30_days, 'alert')} in 30 days`} actions={<label className="flex items-center gap-2 text-[14px]"><input type="checkbox" role="switch" className="size-4 accent-accent-fill" checked={r.enabled} disabled={!write || save.isPending} onChange={(e) => save.mutate({ code: r.code, enabled: e.target.checked })} />{r.enabled ? 'On' : 'Off'}<span className="sr-only">, {r.name}</span></label>}>
            <p className="text-soft">{r.description}</p>
            <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-2"><SeverityTag level={r.severity} />{r.parameters.map((p) => <span key={p.name} className="text-soft">{p.label}: <strong className="text-ink">{p.value}</strong></span>)}{write && r.parameters.length > 0 && <button type="button" className="ml-auto text-accent hover:underline" onClick={() => setEdit(r)}>Change<span className="sr-only"> {r.name}</span></button>}</div>
          </Card>))}</Loaded>
      </div>
      <Card className="mt-4" title="Exceptions" note="A rule stays silent for these. Use them for known robots and scanners of your own." actions={write && <Button onClick={() => setAdding(true)}>Add an exception</Button>} flush><Problem error={drop.error} /><Loaded query={exceptions} rows={2}>{(list) => list.length ? <Table label="Exceptions" rows={list} rowKey={(x) => x.id} columns={[{ head: 'Rule', cell: (x) => rules.data?.find((r) => r.code === x.rule_code)?.name ?? x.rule_code }, { head: 'Silent for', cell: (x) => `${EXCEPT[x.field]} ${x.value}` }, { head: 'Why', cell: (x) => x.reason }, ...(write ? [{ head: 'Actions', cell: (x: Suppression) => <Button kind="quiet" onClick={() => drop.mutate(x.id)}>Remove<span className="sr-only"> exception for {x.value}</span></Button> }] : [])]} /> : <p className="px-5 pb-4 text-soft">None.</p>}</Loaded></Card>
      <Card className="mt-4" title="Machine learning models" note="A model may raise alerts only after its test results are published here."><Loaded query={models} rows={2}>{(list) => list.length ? <div className="space-y-6">{list.map((m) => <div key={m.name}><p className="flex flex-wrap items-center gap-3"><strong className="font-semibold">{m.name} {m.version}</strong><Status value={m.status} />{m.algorithm}</p><div className="my-3 grid grid-cols-2 gap-3 sm:grid-cols-4">{([['Precision', percent(m.metrics.precision, 1), 'of its alerts were right'], ['Recall', percent(m.metrics.recall, 1), 'of attacks were found'], ['F1', m.metrics.f1.toFixed(3), 'both combined'], ['False alarms', percent(m.metrics.false_positive_rate, 2), 'of normal events']] as const).map(([k, v, why]) => <div key={k} className="rounded-control border border-line p-3"><span className="text-muted">{k}</span><span className="figure block text-[22px]">{v}</span><span className="text-[13px] text-muted">{why}</span></div>)}</div><p className="text-soft">Tested on {m.metrics.test_events.toLocaleString()} events. {m.dataset} {m.limits}</p></div>)}</div> : <p className="text-soft">No model is active. The rules above do all the detection.</p>}</Loaded></Card>
      {adding && rules.data && <ExceptionDialog rules={rules.data} onClose={() => setAdding(false)} />}
      {edit && <RuleDialog rule={edit} error={save.error} busy={save.isPending} onClose={() => { setEdit(null); save.reset() }} onSave={(parameters) => save.mutate({ code: edit.code, parameters })} />}
    </>
  )
}
const EXCEPT: Record<string, string> = { source_ip: 'Address', username: 'Account', host: 'System' }
function ExceptionDialog({ rules, onClose }: { rules: DetectionRule[]; onClose: () => void }) {
  const [v, setV] = useState({ rule: rules[0]?.code ?? '', field: 'source_ip', value: '', reason: '' })
  const add = useChange(() => api.post(`/detection-rules/${v.rule}/suppressions`, { field: v.field, value: v.value, reason: v.reason }), 'Exception added.', { onSuccess: onClose })
  return <Dialog title="Add an exception" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); add.mutate() }}><Field label="Rule"><Select value={v.rule} onChange={(e) => setV({ ...v, rule: e.target.value })}>{rules.map((r) => <option key={r.code} value={r.code}>{r.name}</option>)}</Select></Field><div className="grid gap-4 sm:grid-cols-2"><Field label="Silent for"><Select value={v.field} onChange={(e) => setV({ ...v, field: e.target.value })}>{Object.entries(EXCEPT).map(([k, t]) => <option key={k} value={k}>{t}</option>)}</Select></Field><Field label="Which one"><Input required maxLength={255} value={v.value} onChange={(e) => setV({ ...v, value: e.target.value })} /></Field></div><Field label="Why is this harmless?"><Input required maxLength={500} value={v.reason} onChange={(e) => setV({ ...v, reason: e.target.value })} /></Field><Problem error={add.error} /><div className="flex justify-end gap-2"><Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={add.isPending}>Add</Button></div></form></Dialog>
}
function RuleDialog({ rule, error, busy, onClose, onSave }: { rule: DetectionRule; error: unknown; busy: boolean; onClose: () => void; onSave: (p: Record<string, number>) => void }) {
  const [values, setValues] = useState(Object.fromEntries(rule.parameters.map((p) => [p.name, String(p.value)])))
  return <Dialog title={rule.name} onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); onSave(Object.fromEntries(Object.entries(values).map(([k, v]) => [k, Number(v)]))) }}>{rule.parameters.map((p) => <Field key={p.name} label={p.label} hint={`${p.minimum} to ${p.maximum.toLocaleString()}. A lower number means more alerts, and more false ones.`}><Input type="number" min={p.minimum} max={p.maximum} required value={values[p.name]} onChange={(e) => setValues({ ...values, [p.name]: e.target.value })} /></Field>)}<p className="text-[14px] text-soft">Common false alarms: {rule.false_positives}</p><Problem error={error} /><div className="flex justify-end gap-2"><Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={busy}>Save</Button></div></form></Dialog>
}
