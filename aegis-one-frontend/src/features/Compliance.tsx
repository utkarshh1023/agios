import { useRef, useState } from 'react'
import { Link } from 'react-router'
import { SplitBar } from '../components/charts'
import { Button, Card, cx, Dialog, Facts, Field, Loaded, PageHead, Pick, Problem, Select, Status, Textarea } from '../components/ui'
import { api } from '../lib/api'
import { useFilters } from '../lib/filters'
import { ago, date, save } from '../lib/format'
import { useApi, useChange, useSession } from '../lib/session'
import type { Control, Framework } from '../lib/types'

const STATE: Record<Control['status'], string> = { met: 'In place', not_met: 'Missing', to_review: 'Needs a person', not_applicable: 'Does not apply' }

export default function Compliance() {
  const [f, set] = useFilters(), framework = f.framework ?? 'SOC2'
  const frameworks = useApi<Framework[]>('/compliance/frameworks'), controls = useApi<Control[]>('/compliance/controls', { framework, status: f.status })
  const [openId, setOpenId] = useState<string | null>(null), open = controls.data?.find((c) => c.id === openId)
  const areas = [...new Set(controls.data?.map((c) => c.area))]
  return (
    <><PageHead title="Compliance">How close you are to common security standards. This helps you prepare. It is not a certificate.</PageHead>
      <Loaded query={frameworks} rows={3}>{(list) => <div className="mb-6 grid gap-4 lg:grid-cols-3">{list.map((x) => <button key={x.code} type="button" disabled={!x.available} aria-pressed={x.code === framework} onClick={() => set('framework', x.code)} className={cx('rounded-panel border bg-panel px-5 py-4 text-left disabled:opacity-70', x.code === framework ? 'border-accent' : 'border-line enabled:hover:bg-raised')}><span className="title block text-[18px]">{x.name}</span><span className="text-[14px] text-muted">{x.version}</span>{x.available ? <span className="mt-2 block"><strong className="figure text-[26px]">{x.met}</strong> of {x.met + x.not_met + x.to_review} controls in place</span> : <span className="mt-2 block text-soft">{x.note}</span>}</button>)}</div>}</Loaded>
      <div className="grid gap-4 xl:grid-cols-[1fr_300px]">
        <Card title="Controls" note={frameworks.data?.find((x) => x.code === framework)?.note} actions={<Pick label="Status" value={f.status ?? ''} onChange={(v) => set('status', v)} options={[['', 'All'], ['not_met', STATE.not_met], ['to_review', STATE.to_review], ['met', STATE.met]]} />} flush>
          <Loaded query={controls}>{(list) => list.length ? <>{areas.map((area) => <section key={area}><h3 className="border-t border-line/60 px-5 pt-4 pb-1 text-[14px] text-muted">{area}</h3><ul>{list.filter((c) => c.area === area).map((c) => <li key={c.id}><button type="button" className="flex w-full items-start gap-4 px-5 py-3 text-left hover:bg-raised" onClick={() => setOpenId(c.id)}><span className="figure w-14 shrink-0 text-soft">{c.reference}</span><span className="min-w-0 flex-1"><span className="block">{c.summary}</span><span className="text-[14px] text-muted">{c.verification === 'automated' ? 'Checked automatically' : c.verification === 'human' ? 'Confirmed by a person' : 'Checked automatically and by a person'}</span></span><Status value={c.status} label={STATE[c.status]} /></button></li>)}</ul></section>)}</> : <p className="px-5 pb-5 text-soft">{f.status ? 'No control has this status.' : 'No controls yet.'}</p>}</Loaded>
        </Card>
        {frameworks.data?.filter((x) => x.code === framework && x.met + x.not_met + x.to_review > 0).map((x) => <Card key={x.code} title={x.name} className="self-start"><SplitBar parts={[{ key: 'met', label: STATE.met, value: x.met, color: 'var(--good)', to: `?framework=${framework}&status=met` }, { key: 'no', label: STATE.not_met, value: x.not_met, color: 'var(--critical)', to: `?framework=${framework}&status=not_met` }, { key: 'rev', label: STATE.to_review, value: x.to_review, color: 'var(--medium)', to: `?framework=${framework}&status=to_review` }]} /></Card>)}
      </div>
      {open && <ControlDialog c={open} onClose={() => setOpenId(null)} />}
    </>
  )
}

function ControlDialog({ c, onClose }: { c: Control; onClose: () => void }) {
  const write = useSession().can('compliance:write'), file = useRef<HTMLInputElement>(null)
  const [result, setResult] = useState(c.human_result ?? 'met'), [note, setNote] = useState(c.note)
  const review = useChange(() => api.put(`/compliance/controls/${c.id}/review`, { result, note }), 'Review saved.', { onSuccess: onClose })
  const download = useChange(async (e: { id: string; title: string }) => save(await api.get<Blob>(`/compliance/evidence/${e.id}/download`), e.title))
  const upload = useChange((f: File) => { const form = new FormData(); form.set('file', f); return api.post(`/compliance/controls/${c.id}/evidence`, form) }, 'Evidence added.')
  return (
    <Dialog wide title={`${c.reference}: ${c.summary}`} onClose={onClose}>
      <Facts items={[['Status', <Status key="s" value={c.status} label={STATE[c.status]} />], ['Automatic check', c.automated_result && <span key="a"><Status value={c.automated_result} label={{ pass: 'Passed', fail: 'Not passed', no_data: 'No data yet' }[c.automated_result]} /> <span className="block text-soft">{c.automated_detail}</span>{c.fix_link && <Link className="text-accent underline" to={c.fix_link}>See what to change</Link>}</span>], ['Last review', c.reviewed_at && `${c.reviewed_by}, ${date(c.reviewed_at)}`], ['Evidence', c.evidence.length ? <ul key="e">{c.evidence.map((e) => <li key={e.id}><button type="button" className="text-accent underline" onClick={() => download.mutate(e)}>{e.title}</button> <span className="text-muted">{ago(e.collected_at)}</span></li>)}</ul> : 'None yet']]} />
      {write && <><div className="mt-4"><input ref={file} type="file" className="sr-only" aria-label="Evidence file" onChange={(e) => { const f = e.target.files?.[0]; if (f) upload.mutate(f); e.target.value = '' }} /><Button busy={upload.isPending} onClick={() => file.current?.click()}>Add evidence</Button><Problem error={upload.error ?? download.error} /></div>
        {c.verification === 'automated' ? <p className="mt-5 border-t border-line pt-4 text-soft">AEGIS ONE checks this control by itself, so there is nothing to confirm.</p> : <form className="mt-5 space-y-4 border-t border-line pt-4" onSubmit={(e) => { e.preventDefault(); review.mutate() }}><Field label="Your review"><Select value={result} onChange={(e) => setResult(e.target.value as NonNullable<Control['human_result']>)}><option value="met">In place</option><option value="not_met">Missing</option><option value="not_applicable">Does not apply to us</option></Select></Field><Field label="How do you know?"><Textarea required value={note} onChange={(e) => setNote(e.target.value)} /></Field><Problem error={review.error} /><div className="flex justify-end"><Button kind="primary" type="submit" busy={review.isPending}>Save review</Button></div></form>}</>}
    </Dialog>
  )
}
