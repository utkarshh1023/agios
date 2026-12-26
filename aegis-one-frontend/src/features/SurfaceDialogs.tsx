import { useState } from 'react'
import { Link } from 'react-router'
import { Button, Card, Dialog, Field, Input, Problem, Select, Textarea } from '../components/ui'
import { api } from '../lib/api'
import { useApi, useChange } from '../lib/session'
import type { Asset, AssetDetail, Page } from '../lib/types'

/** package-lock.json, requirements.txt or a CycloneDX file. The server reads it, the browser only passes it on. */
export function SoftwareDialog({ asset, onClose }: { asset: AssetDetail; onClose: () => void }) {
  const [file, setFile] = useState<{ filename: string; content: string } | null>(null), [typed, setTyped] = useState('')
  const save = useChange(() => api.put(`/assets/${asset.id}/software`, file ?? { filename: 'requirements.txt', content: typed }), 'Software saved. Known vulnerabilities appear in a moment.', { onSuccess: onClose })
  return <Dialog title={`Software on ${asset.name}`} onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate() }}>
    <p className="text-soft">This replaces the current list. Only names and versions are kept.</p>
    <Field label="File" hint="package-lock.json, requirements.txt, or an SBOM in CycloneDX format, which most build tools can write."><Input type="file" accept=".json,.txt" onChange={(e) => { const f = e.target.files?.[0]; if (f) void f.text().then((content) => setFile({ filename: f.name, content })); else setFile(null) }} /></Field>
    {!file && <Field label="Or paste Python packages" hint="One per line, such as django==5.2.1."><Textarea rows={4} value={typed} onChange={(e) => setTyped(e.target.value)} /></Field>}
    <Problem error={save.error} /><div className="flex justify-end gap-2"><Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={save.isPending} disabled={!file && !typed.trim()}>Save</Button></div></form></Dialog>
}

const RELATION: [string, string, string][] = [['connects_to', 'connects to', 'is connected from'], ['depends_on', 'depends on', 'is needed by'], ['has_access_to', 'has access to', 'can be used by'], ['owns', 'owns', 'belongs to'], ['can_access', 'can read', 'can be read by']]
const WEAKNESS: [string, string][] = [['', 'No known weakness'], ['weak_access_control', 'Weak sign-in or a shared password'], ['excessive_permission', 'More rights than needed'], ['public_exposure', 'Open to everyone'], ['misconfiguration', 'Wrong setting']]

/** What this system can reach. Attack paths are built from these. */
export function Connections({ asset: a, write }: { asset: AssetDetail; write: boolean }) {
  const [adding, setAdding] = useState(false)
  const remove = useChange((id: string) => api.remove(`/asset-links/${id}`), 'Connection removed.')
  return <Card title="Connections" actions={write && <Button onClick={() => setAdding(true)}>Add</Button>}>
    {a.links.length ? <ul className="space-y-2.5">{a.links.map((l) => { const r = RELATION.find(([k]) => k === l.relation); return <li key={l.id} className="flex items-start justify-between gap-3"><span className="min-w-0"><span className="text-soft">{l.outgoing ? r?.[1] : r?.[2]} </span><Link to={`/attack-surface/${l.asset_id}`} className="text-accent hover:underline">{l.asset_name}</Link>{l.weakness && <span className="block text-[14px] text-medium">{WEAKNESS.find(([k]) => k === l.weakness)?.[1]}: {l.note}</span>}</span>{write && <button type="button" className="shrink-0 text-[14px] text-muted hover:text-critical" onClick={() => remove.mutate(l.id)}>Remove<span className="sr-only"> connection to {l.asset_name}</span></button>}</li> })}</ul> : <p className="text-soft">None yet. Say which systems this one uses, and AEGIS ONE can show how an attacker might move on.</p>}
    <Problem error={remove.error} />{adding && <AddConnection asset={a} onClose={() => setAdding(false)} />}</Card>
}
function AddConnection({ asset, onClose }: { asset: AssetDetail; onClose: () => void }) {
  const others = useApi<Page<Asset>>('/assets', { limit: 200 }), list = (others.data?.items ?? []).filter((x) => x.id !== asset.id)
  const [v, setV] = useState({ to_asset_id: '', relation: 'connects_to', weakness: '', note: '', fix: '' })
  const add = useChange(() => api.post(`/assets/${asset.id}/links`, { ...v, weakness: v.weakness || null }), 'Connection added.', { onSuccess: onClose })
  const set = (key: keyof typeof v) => (e: { target: { value: string } }) => setV({ ...v, [key]: e.target.value })
  return <Dialog title={`${asset.name} uses another system`} onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); add.mutate() }}>
    <div className="grid gap-4 sm:grid-cols-2"><Field label={asset.name}><Select value={v.relation} onChange={set('relation')}>{RELATION.map(([k, t]) => <option key={k} value={k}>{t}</option>)}</Select></Field><Field label="Which system?"><Select required value={v.to_asset_id} onChange={set('to_asset_id')}><option value="">Choose one</option>{list.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}</Select></Field></div>
    <Field label="Is this connection weak?"><Select value={v.weakness} onChange={set('weakness')}>{WEAKNESS.map(([k, t]) => <option key={k} value={k}>{t}</option>)}</Select></Field>
    {v.weakness && <><Field label="What is the problem?"><Input required maxLength={500} value={v.note} onChange={set('note')} /></Field><Field label="How can it be fixed?"><Input required maxLength={500} value={v.fix} onChange={set('fix')} /></Field></>}
    <Problem error={add.error ?? others.error} /><div className="flex justify-end gap-2"><Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={add.isPending}>Add</Button></div></form></Dialog>
}
