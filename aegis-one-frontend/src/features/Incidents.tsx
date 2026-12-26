import { Paperclip, Plus } from 'lucide-react'
import { useRef, useState } from 'react'
import { useNavigate, useParams } from 'react-router'
import { Button, Card, Dialog, Empty, Facts, Field, Filters, Input, Loaded, Mono, PageHead, Pick, Problem, SearchBox, Select, SeverityMark, SeverityTag, Status, Table, Textarea } from '../components/ui'
import { Link } from 'react-router'
import { api } from '../lib/api'
import { useFilters } from '../lib/filters'
import { ago, bytes, dateTime, incidentRef, save, words } from '../lib/format'
import { useApi, useChange, useSession } from '../lib/session'
import type { Incident, IncidentDetail, IncidentStatus, Member, Page, Playbook, ResponseAction } from '../lib/types'
import { ReasonDialog, SEVERITY_OPTIONS } from './Threats'

export function Incidents() {
  const { can } = useSession(), [f, set] = useFilters(), [adding, setAdding] = useState(false)
  const query = useApi<Page<Incident>>('/incidents', { ...f, limit: 200 })
  const add = can('incidents:write') && <Button kind="primary" onClick={() => setAdding(true)}><Plus aria-hidden className="size-4" />Open an incident</Button>
  return (
    <><PageHead title="Incident Response" actions={add}>Something went wrong, or might have. One place for the facts, the people and the decisions.</PageHead>
      <Filters><SearchBox placeholder="Search incidents" value={f.q ?? ''} onChange={(v) => set('q', v)} /><Pick label="Severity" value={f.severity ?? ''} onChange={(v) => set('severity', v)} options={[...SEVERITY_OPTIONS]} /><Pick label="Status" value={f.status ?? ''} onChange={(v) => set('status', v)} options={[['', 'Open'], ['all', 'Any status'], ['resolved,closed', 'Finished']]} /></Filters>
      <Card flush><Loaded query={query}>{(p) => p.items.length ? <Table label="Incidents" rows={p.items} rowKey={(i) => i.id} to={(i) => `/incidents/${i.id}`} columns={[{ head: 'Incident', cell: (i) => <><span className="block">{i.title}</span><span className="text-[13px] font-normal text-muted">{incidentRef(i.number)}</span></>, className: 'max-w-md' }, { head: 'Severity', cell: (i) => <SeverityTag level={i.severity} /> }, { head: 'Status', cell: (i) => <Status value={i.status} /> }, { head: 'Assigned to', cell: (i) => i.assignee?.full_name ?? <span className="text-muted">Nobody</span> }, { head: 'Alerts', cell: (i) => i.alert_count || '' }, { head: 'Opened', cell: (i) => <span className="whitespace-nowrap">{ago(i.created_at)}</span> }]} /> : f.q || f.severity || f.status ? <Empty title="No incident matches">Change or clear the filters.</Empty> : <Empty title="No open incidents">AEGIS ONE opens one by itself when several detection rules point at the same system or address.</Empty>}</Loaded></Card>
      {adding && <NewIncident onClose={() => setAdding(false)} />}
    </>
  )
}
function NewIncident({ onClose }: { onClose: () => void }) {
  const go = useNavigate(), playbooks = useApi<Playbook[]>('/playbooks')
  const [v, setV] = useState({ title: '', summary: '', severity: 'medium', playbook: '' })
  const add = useChange(() => api.post<Incident>('/incidents', v), 'Incident opened.', { onSuccess: (i) => { onClose(); void go(`/incidents/${i.id}`) } })
  return <Dialog title="Open an incident" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); add.mutate() }}><Field label="What is it about?"><Input required autoFocus maxLength={200} value={v.title} onChange={(e) => setV({ ...v, title: e.target.value })} /></Field><Field label="What do you know so far?"><Textarea value={v.summary} onChange={(e) => setV({ ...v, summary: e.target.value })} /></Field><div className="grid gap-4 sm:grid-cols-2"><Field label="Severity"><Select value={v.severity} onChange={(e) => setV({ ...v, severity: e.target.value })}>{SEVERITY_OPTIONS.slice(1).map(([k, t]) => <option key={k} value={k}>{t}</option>)}</Select></Field><Field label="Follow a plan"><Select value={v.playbook} onChange={(e) => setV({ ...v, playbook: e.target.value })}><option value="">No plan</option>{playbooks.data?.map((p) => <option key={p.code} value={p.code}>{p.name}</option>)}</Select></Field></div><Problem error={add.error} /><div className="flex justify-end gap-2"><Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={add.isPending}>Open</Button></div></form></Dialog>
}

const NEXT: Partial<Record<IncidentStatus, [IncidentStatus, string]>> = { open: ['investigating', 'Start investigating'], investigating: ['contained', 'Mark as contained'], contained: ['resolved', 'Resolve'], resolved: ['closed', 'Close'] }

export function IncidentPage() {
  const { id = '' } = useParams()
  const { can } = useSession(), write = can('incidents:write')
  const query = useApi<IncidentDetail>(`/incidents/${id}`), members = useApi<Page<Member>>('/organization/members')
  const [resolving, setResolving] = useState(false), [note, setNote] = useState(''), file = useRef<HTMLInputElement>(null)
  const status = useChange((v: { status: IncidentStatus; resolution?: string }) => api.patch(`/incidents/${id}/status`, v), 'Status changed.', { onSuccess: () => setResolving(false) })
  const edit = useChange((v: Record<string, string>) => api.patch(`/incidents/${id}`, v), 'Saved.')
  const addNote = useChange(() => api.post(`/incidents/${id}/notes`, { body: note }), 'Note added.', { onSuccess: () => setNote('') })
  const upload = useChange((f: File) => { const form = new FormData(); form.set('file', f); return api.post(`/incidents/${id}/evidence`, form) }, 'File added. Its fingerprint is recorded.')
  const download = useChange(async (e: { id: string; filename: string }) => save(await api.get<Blob>(`/evidence/${e.id}/download`), e.filename), 'File saved. Treat it with care: it may be harmful.')
  const propose = useChange((a: { type: string; target: string }) => api.post(`/incidents/${id}/actions`, { action_type: a.type, target: a.target }), 'Proposed. Someone with the right to approve has to decide.')
  return (
    <Loaded query={query}>
      {(i) => { const next = NEXT[i.status], open = !['resolved', 'closed'].includes(i.status), waiting = i.actions.filter((a) => a.status === 'proposed'), todo = i.actions.filter((a) => a.status === 'approved'), done = i.actions.filter((a) => !['proposed', 'approved'].includes(a.status)), possible = (i.playbook?.actions ?? []).filter((p) => !i.actions.some((a) => a.target === p.target && a.action_type === p.type && ['proposed', 'approved', 'succeeded'].includes(a.status))); return <>
        <PageHead back={{ to: '/incidents', label: 'All incidents' }} title={<>{incidentRef(i.number)}: {i.title}</>} actions={write && <>{open && i.status !== 'contained' && <Button onClick={() => setResolving(true)}>Resolve</Button>}{!open && <Button busy={status.isPending} onClick={() => status.mutate({ status: 'investigating' })}>Open again</Button>}{next && <Button kind="primary" busy={status.isPending} onClick={() => next[0] === 'resolved' ? setResolving(true) : status.mutate({ status: next[0] })}>{next[1]}</Button>}</>}>{i.summary || 'No summary yet.'}{i.resolution && <span className="mt-1 block"><strong className="text-good">Solved:</strong> {i.resolution}</span>}</PageHead>
        <Problem error={edit.error ?? upload.error ?? propose.error ?? download.error ?? (resolving ? null : status.error)} />
        <div className="grid gap-4 xl:grid-cols-[1.7fr_1fr]">
          <div className="space-y-4">
            {waiting.map((a) => <Decision key={a.id} action={a} allowed={can('actions:approve')} />)}
            {todo.map((a) => <ToDo key={a.id} action={a} write={write} />)}
            {open && write && possible.length > 0 && <Card title="Possible responses" note="Nothing happens until someone approves" flush><ul>{possible.map((a) => <li key={a.type + a.target} className="flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-line/60 px-5 py-3 first:border-0"><div className="min-w-0 flex-1 basis-64"><p className="font-medium">{a.title}: {a.target}</p><p className="text-soft">{a.impact}</p></div><Button busy={propose.isPending} onClick={() => propose.mutate(a)}>Propose<span className="sr-only">: {a.title}, {a.target}</span></Button></li>)}</ul></Card>}
            <Card title="Timeline" flush>
              {write && <form className="border-b border-line/60 px-5 pb-4" onSubmit={(e) => { e.preventDefault(); if (note.trim()) addNote.mutate() }}><Textarea aria-label="New note" rows={2} placeholder="Add what you found or did" value={note} onChange={(e) => setNote(e.target.value)} /><Problem error={addNote.error} /><div className="mt-2 flex justify-end"><Button type="submit" busy={addNote.isPending} disabled={!note.trim()}>Add note</Button></div></form>}
              <ol className="py-1">{i.timeline.map((t) => <li key={t.id} className="grid grid-cols-[104px_minmax(0,1fr)] gap-3 px-5 py-2.5"><time dateTime={t.at} className="text-[14px] text-muted">{dateTime(t.at)}</time><div><p className={t.kind === 'note' ? '' : 'text-soft'}>{t.body}</p><p className="text-[13px] text-muted">{t.actor ?? 'AEGIS ONE'}</p></div></li>)}</ol>
            </Card>
          </div>
          <div className="space-y-4">
            <Card title="Details"><Facts items={[['Status', <Status key="s" value={i.status} />], ['Severity', write && open ? <Pick key="v" label="Severity" value={i.severity} onChange={(severity) => edit.mutate({ severity })} options={SEVERITY_OPTIONS.slice(1)} /> : <SeverityTag key="v" level={i.severity} />], ['Assigned to', write ? <Pick key="a" label="Assigned to" value={i.assignee?.id ?? ''} onChange={(assignee_id) => edit.mutate({ assignee_id })} options={[['', 'Nobody'], ...(members.data?.items ?? []).map((m) => [m.user.id, m.user.full_name] as const)]} /> : i.assignee?.full_name ?? 'Nobody'], ['Opened', `${dateTime(i.created_at)}${i.origin === 'correlation' ? ', automatically' : ''}`], ['Resolved', i.resolved_at && dateTime(i.resolved_at)]]} /></Card>
            {i.playbook && <Card title={`Plan: ${i.playbook.name.toLowerCase()}`} note={i.playbook.description}><ol className="list-decimal space-y-1 pl-5">{i.playbook.steps.map((s) => <li key={s}>{s}</li>)}</ol></Card>}
            <Card title="Linked alerts" flush>{i.alerts.length ? <ul className="pb-1">{i.alerts.map((a) => <li key={a.id}><Link to={`/threats/${a.id}`} className="flex gap-3 px-5 py-2 hover:bg-raised"><span className="pt-1"><SeverityMark level={a.severity} /></span><span className="min-w-0">{a.title}</span></Link></li>)}</ul> : <p className="px-5 pb-4 text-soft">None. You can link one from the page of an alert.</p>}</Card>
            <Card title="Evidence" actions={write && <><input ref={file} type="file" className="sr-only" aria-label="Evidence file" onChange={(e) => { const f = e.target.files?.[0]; if (f) upload.mutate(f); e.target.value = '' }} /><Button busy={upload.isPending} onClick={() => file.current?.click()}><Paperclip aria-hidden className="size-4" />Add a file</Button></>}>{i.evidence.length ? <ul className="space-y-3">{i.evidence.map((e) => <li key={e.id}><p className="flex items-start justify-between gap-3"><span className="font-medium break-all">{e.filename}</span><button type="button" className="shrink-0 text-[14px] text-accent hover:underline" onClick={() => download.mutate(e)}>Download<span className="sr-only"> {e.filename}</span></button></p><p className="text-[14px] text-muted">{bytes(e.size_bytes)}, {e.added_by}, {ago(e.added_at)}</p><p className="text-muted"><Mono>SHA-256 {e.sha256.slice(0, 24)}…</Mono></p></li>)}</ul> : <p className="text-soft">Keep logs, screenshots and mails here. A fingerprint shows if a file was changed later.</p>}</Card>
            {done.length > 0 && <Card title="Decided responses"><ul className="space-y-3">{done.map((a) => <li key={a.id}><p className="flex flex-wrap items-center gap-2 font-medium">{a.title}: {a.target} <Status value={a.status} label={a.status === 'succeeded' ? 'Done' : undefined} /></p><p className="text-[14px] text-soft">{a.decided_by && `${words(a.status === 'rejected' ? 'rejected' : 'approved')} by ${a.decided_by}.`} {a.result}</p></li>)}</ul></Card>}
          </div>
        </div>
        {resolving && <ReasonDialog title={`Resolve ${incidentRef(i.number)}`} label="What solved it?" action="Resolve" error={status.error} busy={status.isPending} onClose={() => { setResolving(false); status.reset() }} onSave={(resolution) => status.mutate({ status: 'resolved', resolution })} />}
      </> }}
    </Loaded>
  )
}

/** AEGIS ONE cannot change your systems, so an approved response is carried out by a person. */
function ToDo({ action: a, write }: { action: ResponseAction; write: boolean }) {
  const [result, setResult] = useState('')
  const done = useChange(() => api.post(`/response-actions/${a.id}/complete`, { result }), 'Recorded as done.')
  const how: Record<string, string> = { block_address: 'Block it in your firewall or cloud network rules.', disable_user: 'Disable it where the account lives, and end its sessions.', isolate_host: 'Take it off the network. Do not switch it off, its memory is evidence.' }
  return <section className="rounded-panel border border-accent/60 bg-accent/10 px-5 py-4"><p className="text-accent">Approved by {a.decided_by}. Now do it.</p><h2 className="title mt-0.5 text-[18px]">{a.title}: {a.target}</h2><p className="mt-1">{how[a.action_type]} AEGIS ONE only reads your systems, so it cannot do this for you.</p>
    {write && <form className="mt-4 flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); done.mutate() }}><div className="min-w-60 flex-1"><Field label="What did you do?"><Input maxLength={1000} value={result} onChange={(e) => setResult(e.target.value)} /></Field></div><Button kind="primary" type="submit" busy={done.isPending}>It is done</Button></form>}<Problem error={done.error} /></section>
}

function Decision({ action: a, allowed }: { action: ResponseAction; allowed: boolean }) {
  const [asking, setAsking] = useState(false), [code, setCode] = useState(''), demo = useSession().session?.organization?.is_demo
  const decide = useChange((v: { decision: 'approve' | 'reject'; code?: string }) => api.post(`/response-actions/${a.id}/${v.decision}`, { code: v.code }), 'Your decision is recorded.')
  return (
    <section className="rounded-panel border border-medium/60 bg-medium/10 px-5 py-4">
      <p className="text-medium">Waiting for a decision</p><h2 className="title mt-0.5 text-[18px]">{a.title}: {a.target}</h2><p className="mt-1">{a.impact}</p><p className="mt-1 text-[14px] text-soft">Proposed by {a.proposed_by}, {ago(a.proposed_at)}. Expires {ago(a.expires_at)}.</p>
      {allowed ? asking ? <form className="mt-4 flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); decide.mutate({ decision: 'approve', code }) }}><Field label="Code from your authenticator app" hint={demo ? 'Demo: any 6 digits.' : undefined}><Input autoFocus required inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))} className="!w-52" /></Field><Button kind="primary" type="submit" busy={decide.isPending} className={demo ? 'mb-6' : ''}>Approve</Button><Button className={demo ? 'mb-6' : ''} onClick={() => setAsking(false)}>Back</Button></form>
        : <div className="mt-4 flex flex-wrap gap-2"><Button kind="primary" onClick={() => setAsking(true)}>Approve</Button><Button busy={decide.isPending} onClick={() => decide.mutate({ decision: 'reject' })}>Reject</Button></div> : <p className="mt-3 text-soft">An owner or security administrator has to decide.</p>}
      <Problem error={decide.error} />
    </section>
  )
}
