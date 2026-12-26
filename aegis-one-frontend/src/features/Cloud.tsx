import { CircleCheck, CircleX, Plus } from 'lucide-react'
import { useState } from 'react'
import { Meter } from '../components/charts'
import { Button, Card, Dialog, Empty, Field, Input, Loaded, Mono, PageHead, Problem, Secret, SeverityTag, Status } from '../components/ui'
import { api } from '../lib/api'
import { ago, plural } from '../lib/format'
import { useApi, useChange, useSession } from '../lib/session'
import type { CloudAccount, CloudCheck, CloudFinding, Page } from '../lib/types'

export default function Cloud() {
  const { can, session } = useSession(), manage = can('cloud:manage'), demo = session?.organization?.is_demo
  const accounts = useApi<CloudAccount[]>('/cloud/accounts'), checks = useApi<CloudCheck[]>('/cloud/checks'), findings = useApi<Page<CloudFinding>>('/cloud/findings', { status: 'open,accepted' })
  const [adding, setAdding] = useState(false), [removing, setRemoving] = useState<CloudAccount | null>(null)
  const assess = useChange((id: string) => api.post(`/cloud/accounts/${id}/assess`), 'Check started.')
  const accept = useChange((v: { id: string; status: string }) => api.patch(`/cloud/findings/${v.id}`, { status: v.status }), 'Saved.')
  const remove = useChange((id: string) => api.remove(`/cloud/accounts/${id}`), 'Account removed. Delete the role in AWS too.', { onSuccess: () => setRemoving(null) })
  const add = manage && <Button kind="primary" onClick={() => setAdding(true)}><Plus aria-hidden className="size-4" />Connect AWS</Button>
  return (
    <><PageHead title="Cloud Security" actions={!!accounts.data?.length && add}>Checks the settings of your AWS accounts. Access is read-only, and no AWS password or key is ever stored.</PageHead>
      <Problem error={assess.error ?? accept.error} />
      <Loaded query={accounts}>{(list) => !list.length ? <Card><Empty title="No AWS account connected" action={add}>You create a role that can only read settings. AEGIS ONE then finds public storage, open ports and rights that go too far.</Empty></Card> : <>
        <div className="grid gap-4 lg:grid-cols-2">{list.map((a) => <Card key={a.id} title={a.display_name} note={`AWS account ${a.account_ref}${a.last_assessed_at ? `, checked ${ago(a.last_assessed_at)}` : ''}`} actions={<Status value={a.status} label={a.status === 'pending' ? 'Not connected yet' : undefined} />}>
          {a.last_error && <Problem error={a.last_error} />}
          {a.score !== null ? <><div className="mb-2 flex items-baseline justify-between"><span className="text-soft">Cloud score</span><span className="figure text-[26px]">{a.score}</span></div><Meter value={a.score} label="Cloud score" /><p className="mt-2 text-[14px] text-muted">{plural(a.resources, 'resource')} in {a.regions.join(', ')}</p></> : <div className="space-y-3"><p>Add this external ID to the trust policy of the role. It makes sure that only your organization can use it.</p><Secret label="External ID" value={a.external_id} /></div>}
          {manage && <div className="mt-4 flex flex-wrap gap-2"><Button disabled={demo} title={demo ? 'The demo cannot connect to AWS' : undefined} busy={assess.isPending} onClick={() => assess.mutate(a.id)}>{a.status === 'connected' ? 'Check now' : 'Test the connection'}</Button><Button kind="quiet" onClick={() => setRemoving(a)}>Remove</Button></div>}
        </Card>)}</div>
        {!!checks.data?.length && <div className="mt-4 grid gap-4 xl:grid-cols-[1.5fr_1fr]">
          <Card title="What to change" flush><Loaded query={findings}>{(p) => p.items.length ? <ul>{p.items.map((f) => <li key={f.id} className={`border-t border-line/60 px-5 py-4 first:border-0 ${f.status === 'accepted' ? 'opacity-65' : ''}`}><div className="flex flex-wrap items-center gap-x-4 gap-y-1"><strong className="font-semibold">{f.resource}</strong><SeverityTag level={f.severity} />{f.status === 'accepted' && <Status value="accepted" />}<span className="ml-auto text-[14px] text-muted">{f.region}</span></div><p className="mt-1 text-soft">{f.title}</p><p className="mt-1">{f.remediation}</p><details className="mt-1.5 text-[14px]"><summary className="cursor-pointer text-accent">What was read</summary><p className="mt-1"><Mono>{JSON.stringify(f.evidence)}</Mono></p></details>{manage && <button type="button" className="mt-1.5 text-[14px] text-muted underline-offset-2 hover:text-ink hover:underline" onClick={() => accept.mutate({ id: f.id, status: f.status === 'open' ? 'accepted' : 'open' })}>{f.status === 'open' ? 'Accept this risk' : 'Do not accept any more'}<span className="sr-only"> for {f.resource}</span></button>}</li>)}</ul> : <Empty title="Nothing to change" />}</Loaded></Card>
          <Card title="All checks" className="self-start" flush><ul>{checks.data.map((c) => <li key={c.code} className="flex items-start gap-3 border-t border-line/60 px-5 py-2.5 first:border-0">{c.failed ? <CircleX aria-label="Not met" className="mt-0.5 size-[18px] shrink-0 text-critical" /> : <CircleCheck aria-label="Met" className="mt-0.5 size-[18px] shrink-0 text-good" />}<span className="min-w-0 flex-1">{c.title}</span><span className="text-[14px] whitespace-nowrap text-muted">{c.passed} of {c.passed + c.failed}</span></li>)}</ul></Card>
        </div>}
      </>}</Loaded>
      {adding && <Connect onClose={() => setAdding(false)} />}
      {removing && <Dialog title={`Remove ${removing.display_name}?`} onClose={() => setRemoving(null)}><p className="text-soft">Its findings disappear and it is no longer checked. Nothing in AWS changes, so delete the role there yourself.</p><Problem error={remove.error} /><div className="mt-5 flex justify-end gap-2"><Button onClick={() => setRemoving(null)}>Keep it</Button><Button kind="danger" busy={remove.isPending} onClick={() => remove.mutate(removing.id)}>Remove</Button></div></Dialog>}
    </>
  )
}

function Connect({ onClose }: { onClose: () => void }) {
  const [v, setV] = useState({ display_name: '', role_arn: '', regions: 'ap-south-1' })
  const add = useChange(() => api.post('/cloud/accounts', { ...v, regions: v.regions.split(/[\s,]+/).filter(Boolean) }), 'Account added. One step is left.', { onSuccess: onClose })
  return <Dialog title="Connect an AWS account" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); add.mutate() }}>
    <ol className="list-decimal space-y-1.5 pl-5 text-soft"><li>In AWS, open IAM and create a role for "Another AWS account".</li><li>Give it the AWS policy <Mono>SecurityAudit</Mono> only. It can read settings, not your data.</li><li>Paste the name of the role here. You then receive the external ID to add.</li></ol>
    <Field label="Name"><Input required maxLength={120} placeholder="Production" value={v.display_name} onChange={(e) => setV({ ...v, display_name: e.target.value })} /></Field>
    <Field label="Role ARN" hint="Never enter an access key or a root account."><Input required placeholder="arn:aws:iam::123456789012:role/aegis-one-readonly" value={v.role_arn} onChange={(e) => setV({ ...v, role_arn: e.target.value.trim() })} /></Field>
    <Field label="Regions" hint="The ones you use, separated by commas."><Input required value={v.regions} onChange={(e) => setV({ ...v, regions: e.target.value })} /></Field>
    <Problem error={add.error} /><div className="flex justify-end gap-2"><Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={add.isPending}>Continue</Button></div></form></Dialog>
}
