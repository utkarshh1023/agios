import { ArrowUp, Bot, Plus, Trash2 } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router'
import { Button, cx, Loaded, Problem } from '../components/ui'
import { api } from '../lib/api'
import { ago } from '../lib/format'
import { useApi, useChange, useSession } from '../lib/session'
import type { AiMessage, AiUsage, Conversation, StatementKind } from '../lib/types'

const KIND: Record<StatementKind, [string, string]> = {
  confirmed_finding: ['Confirmed', 'text-good'], potential_risk: ['Possible risk', 'text-medium'], inference: ['Conclusion', 'text-accent'], recommendation: ['Suggestion', 'text-violet'], not_available: ['Not known', 'text-muted'],
}
const ASK = ['What should my security team fix first?', 'Summarize the open incidents', 'Why was this login marked suspicious?', 'Which assets are exposed to the internet?', 'Explain the easiest attack path', 'Explain Log4Shell']

export default function Analyst() {
  const list = useApi<Conversation[]>('/ai/conversations'), usage = useApi<AiUsage>('/ai/usage')
  const [open, setOpen] = useState<string | null>(null), [text, setText] = useState('')
  const ask = useChange((question: string) => api.post<Conversation>('/ai/chat', { question, conversation_id: open }), undefined, { onSuccess: (c) => setOpen(c.id) })
  const owner = useSession().can('org:manage'), consent = useChange((allowed: boolean) => api.put('/ai/consent', { allowed }), 'Saved.')
  const remove = useChange((id: string) => api.remove(`/ai/conversations/${id}`))
  const chat = list.data?.find((c) => c.id === open), end = useRef<HTMLDivElement>(null)
  const send = (q: string) => { if (q.trim() && !ask.isPending) { ask.mutate(q.trim()); setText('') } }
  useEffect(() => { if (chat || ask.isPending) end.current?.scrollIntoView?.({ block: 'nearest' }) }, [chat?.messages.length, chat, ask.isPending])
  return (
    <div className="grid gap-6 xl:grid-cols-[250px_minmax(0,1fr)]">
      <aside className="max-xl:order-2"><Button className="w-full" onClick={() => setOpen(null)}><Plus aria-hidden className="size-4" />New conversation</Button>
        <Loaded query={list} rows={3}>{(items) => <ul aria-label="Conversations" className="mt-3 space-y-0.5">{items.map((c) => <li key={c.id} className={cx('group flex items-center rounded-control hover:bg-raised', c.id === open && 'bg-raised')}><button type="button" className="min-w-0 flex-1 px-3 py-2 text-left" onClick={() => setOpen(c.id)}><span className="block truncate">{c.title}</span><span className="text-[13px] text-muted">{ago(c.updated_at)}</span></button><button type="button" aria-label={`Delete "${c.title}"`} className="p-2 text-muted hover:text-critical" onClick={() => { remove.mutate(c.id); if (c.id === open) setOpen(null) }}><Trash2 className="size-4" /></button></li>)}</ul>}</Loaded>
      </aside>
      <section aria-label="Conversation" className="flex min-h-[70vh] flex-col">
        <div className="flex-1 space-y-6 pb-6">
          {!chat && !ask.isPending && <div className="pt-8 md:pt-16"><Bot aria-hidden className="size-9 text-violet" /><h1 className="title mt-3 text-[28px] leading-tight">What do you want to know?</h1><p className="mt-2 max-w-[60ch] text-soft">Answers come only from your organization's records, and show which ones. If something is not known, it says so.</p><ul className="mt-6 grid gap-2.5 sm:grid-cols-2">{ASK.map((q) => <li key={q}><button type="button" className="h-full w-full rounded-panel border border-line bg-panel px-4 py-3 text-left hover:bg-raised" onClick={() => send(q)}>{q}</button></li>)}</ul></div>}
          {chat && <h1 className="sr-only">{chat.title}</h1>}
          {chat?.messages.map((m) => <Message key={m.id} m={m} />)}
          {ask.isPending && <p role="status" className="text-soft">Reading your records…</p>}
          <Problem error={ask.error} /><div ref={end} />
        </div>
        <form className="sticky bottom-3 rounded-panel border border-line bg-panel p-2 shadow-lg shadow-black/20 focus-within:border-accent" onSubmit={(e) => { e.preventDefault(); send(text) }}>
          <div className="flex items-end gap-2"><textarea aria-label="Your question" rows={1} maxLength={1000} placeholder="Ask about your security" value={text} className="max-h-40 min-h-10 flex-1 resize-none bg-transparent px-3 py-2 text-[16px] outline-none placeholder:text-muted" onChange={(e) => setText(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(text) } }} /><Button kind="primary" type="submit" aria-label="Send" disabled={!text.trim()} busy={ask.isPending} className="!px-2.5"><ArrowUp className="size-5" /></Button></div>
        </form>
        {usage.data?.external && !usage.data.consent && <div className="mt-4 rounded-panel border border-medium/60 bg-medium/10 px-5 py-4"><p>This installation uses an outside AI provider: {usage.data.provider}. It would receive the question and matching records. Names, systems and addresses are replaced first.</p>{owner ? <Button className="mt-3" busy={consent.isPending} onClick={() => consent.mutate(true)}>Allow it for our organization</Button> : <p className="mt-1 text-soft">An owner has to allow this first.</p>}</div>}
        {usage.data?.external && usage.data.consent && owner && <p className="mt-3 text-center text-[13px]"><button type="button" className="text-accent hover:underline" onClick={() => consent.mutate(false)}>Stop sending records to the outside provider</button></p>}
        {usage.data && <p className="mt-3 text-center text-[13px] text-muted">{usage.data.provider}. {usage.data.external ? 'Names and addresses are replaced before anything is sent.' : 'Nothing leaves AEGIS ONE.'} {usage.data.questions_today} of {usage.data.daily_limit} questions used today.</p>}
      </section>
    </div>
  )
}

const Message = ({ m }: { m: AiMessage }) => m.author === 'person' ? <p className="ml-auto w-fit max-w-[85%] rounded-panel bg-raised px-4 py-2.5">{m.text}</p> : (
  <ul className="divide-y divide-line/60 rounded-panel border border-violet/40 bg-panel">
    {m.statements.map((s, i) => <li key={i} className="grid gap-x-4 gap-y-0.5 px-5 py-3.5 sm:grid-cols-[108px_minmax(0,1fr)]"><span className={cx('text-[14px] font-semibold', KIND[s.kind][1])}>{KIND[s.kind][0]}</span><div><p>{s.text}</p>{s.sources.length > 0 && <p className="mt-1 flex flex-wrap gap-x-3 text-[13px] text-muted">{s.sources.slice(0, 6).map((x) => <Link key={x.id} to={x.link} title={x.label} className="max-w-72 truncate underline decoration-line underline-offset-3 hover:text-accent">{x.label}</Link>)}{s.sources.length > 6 && <span>and {s.sources.length - 6} more</span>}</p>}</div></li>)}
  </ul>
)
