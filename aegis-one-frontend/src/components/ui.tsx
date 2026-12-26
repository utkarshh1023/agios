import { CircleAlert, Copy, Search, X } from 'lucide-react'
import { Dialog as RDialog, DropdownMenu } from 'radix-ui'
import { createContext, useCallback, useContext, useRef, useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from 'react'
import { Link, NavLink } from 'react-router'
import { words } from '../lib/format'
import type { Severity } from '../lib/types'

export const cx = (...parts: (string | false | null | undefined)[]) => parts.filter(Boolean).join(' ')

const KINDS = {
  primary: 'bg-accent-fill text-on-accent font-semibold hover:brightness-110',
  plain: 'border border-line bg-panel text-ink hover:bg-raised',
  quiet: 'text-soft hover:bg-raised hover:text-ink',
  danger: 'border border-critical/60 text-critical hover:bg-critical/10',
}
type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & { kind?: keyof typeof KINDS; busy?: boolean }
export function Button({ kind = 'plain', busy, className, disabled, ...rest }: ButtonProps) {
  return <button type="button" {...rest} disabled={disabled || busy} aria-busy={busy || undefined} className={cx('inline-flex min-h-9 items-center justify-center gap-2 rounded-control px-3.5 py-1.5 text-[14px] whitespace-nowrap transition disabled:cursor-not-allowed disabled:opacity-50', KINDS[kind], className)} />
}
export const LinkButton = ({ to, kind = 'plain', children }: { to: string; kind?: keyof typeof KINDS; children: ReactNode }) => <Link to={to} className={cx('inline-flex min-h-9 items-center justify-center gap-2 rounded-control px-3.5 py-1.5 text-[14px] whitespace-nowrap transition', KINDS[kind])}>{children}</Link>

export function Card({ title, note, actions, children, className, flush, id }: { title?: ReactNode; note?: ReactNode; actions?: ReactNode; children?: ReactNode; className?: string; flush?: boolean; id?: string }) {
  return (
    <section id={id} className={cx('min-w-0 rounded-panel border border-line bg-panel', className)}>
      {title && (
        <header className="flex flex-wrap items-start gap-x-4 gap-y-1 px-5 pt-4 pb-3">
          <div className="min-w-0 flex-1"><h2 className="title text-[17px] leading-snug">{title}</h2>{note && <p className="mt-0.5 text-[14px] text-muted">{note}</p>}</div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </header>
      )}
      {children !== undefined && <div className={flush ? 'pb-1' : cx('px-5 pb-5', !title && 'pt-5')}>{children}</div>}
    </section>
  )
}

export function PageHead({ title, children, actions, back }: { title: ReactNode; children?: ReactNode; actions?: ReactNode; back?: { to: string; label: string } }) {
  return (
    <div className="mb-6 flex flex-wrap items-end gap-x-6 gap-y-4">
      <div className="min-w-0 flex-1 basis-80">
        {back && <Link to={back.to} className="mb-1 inline-block text-[14px] text-accent hover:underline">{back.label}</Link>}
        <h1 className="title text-[24px] leading-tight">{title}</h1>
        {children && <div className="mt-1.5 max-w-[72ch] text-soft">{children}</div>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}

const FIELD = 'w-full rounded-control border border-line bg-raised px-3 py-2 text-ink placeholder:text-muted'
export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return <label className="block"><span className="mb-1.5 block text-[14px] font-medium text-soft">{label}</span>{children}{hint && <span className="mt-1 block text-[13px] text-muted">{hint}</span>}</label>
}
export const Input = ({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) => <input {...rest} className={cx(FIELD, className)} />
export const Textarea = ({ className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement>) => <textarea rows={3} {...rest} className={cx(FIELD, className)} />
export const Select = ({ className, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) => <select {...rest} className={cx(FIELD, 'min-h-9', className)} />
export function Pick({ label, value, options, onChange, disabled }: { label: string; value: string; options: (readonly [string, string])[]; onChange: (v: string) => void; disabled?: boolean }) {
  return <Select aria-label={label} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)} className="!w-auto !bg-panel !py-1.5 text-[14px]">{options.map(([k, t]) => <option key={k} value={k}>{t}</option>)}</Select>
}
export function SearchBox({ value, onChange, placeholder }: { value: string; onChange: (v: string) => void; placeholder: string }) {
  return (
    <div role="search" className="relative min-w-52 flex-1 sm:max-w-sm">
      <Search aria-hidden className="absolute top-2.5 left-3 size-4 text-muted" />
      <Input type="search" aria-label={placeholder} placeholder={placeholder} value={value} maxLength={200} onChange={(e) => onChange(e.target.value)} className="!bg-panel !py-1.5 pl-9 text-[14px]" />
    </div>
  )
}
export const Filters = ({ children }: { children: ReactNode }) => <div className="mb-4 flex flex-wrap items-center gap-2">{children}</div>

const LEVEL: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 }
export const COLOR: Record<string, string> = { critical: 'var(--critical)', high: 'var(--high)', medium: 'var(--medium)', low: 'var(--low)', informational: 'var(--info)' }
/** Four bars filled to the level, so severity reads without colour. */
export function SeverityMark({ level }: { level: string }) {
  return <svg aria-hidden viewBox="0 0 14 12" className="inline-block h-3 w-3.5 shrink-0">{[1, 2, 3, 4].map((n) => <rect key={n} x={(n - 1) * 3.6} y={12 - n * 3} width="2.6" height={n * 3} rx="0.6" fill={n <= (LEVEL[level] ?? 0) ? COLOR[level] : 'var(--line)'} />)}</svg>
}
export const SeverityTag = ({ level }: { level: Severity }) => <span className="inline-flex items-center gap-2 whitespace-nowrap"><SeverityMark level={level} />{words(level)}</span>

const TONE: Record<string, string> = Object.fromEntries([
  ...['at_risk', 'failed', 'fail', 'not_met', 'denied', 'error', 'failure', 'suspended'].map((k) => [k, 'border-critical/40 text-critical']),
  ...['attention', 'proposed', 'pending', 'to_review', 'contained', 'accepted_risk', 'accepted', 'potential'].map((k) => [k, 'border-medium/40 text-medium']),
  ...['acknowledged', 'investigating', 'in_progress', 'running', 'approved'].map((k) => [k, 'border-accent/40 text-accent']),
  ...['healthy', 'remediated', 'resolved', 'closed', 'met', 'pass', 'succeeded', 'connected', 'verified', 'active', 'ready', 'success', 'confirmed'].map((k) => [k, 'border-good/40 text-good']),
])
export const Status = ({ value, label }: { value: string; label?: string }) => <span className={cx('inline-block rounded-full border px-2 py-px text-[13px] whitespace-nowrap', TONE[value] ?? 'border-line text-soft')}>{label ?? words(value)}</span>

export const Empty = ({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) => <div className="px-5 py-12 text-center"><p className="title text-[17px]">{title}</p>{children && <div className="mx-auto mt-1.5 max-w-[52ch] text-soft">{children}</div>}{action && <div className="mt-4">{action}</div>}</div>
export function Problem({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  if (!error) return null
  return <div role="alert" className="my-3 flex items-start gap-2.5 rounded-control border border-critical/50 bg-critical/10 px-3.5 py-2.5"><CircleAlert aria-hidden className="mt-0.5 size-4 shrink-0 text-critical" /><span className="min-w-0 flex-1">{error instanceof Error ? error.message : String(error)}</span>{onRetry && <button type="button" className="font-medium underline" onClick={onRetry}>Try again</button>}</div>
}
export const Skeleton = ({ rows = 4 }: { rows?: number }) => <div role="status" className="space-y-3 px-5 py-5"><span className="sr-only">Loading</span>{Array.from({ length: rows }, (_, i) => <div key={i} className="h-5 animate-pulse rounded bg-raised" style={{ width: `${92 - ((i * 17) % 40)}%` }} />)}</div>
/** Loading, error and content for one query, so no page forgets a state. */
export function Loaded<T>({ query, rows, children }: { query: { data: T | undefined; error: unknown; refetch: () => unknown }; rows?: number; children: (data: T) => ReactNode }) {
  if (query.data !== undefined) return <>{children(query.data)}</>
  if (query.error) return <div className="px-5 pb-4"><Problem error={query.error} onRetry={() => void query.refetch()} /></div>
  return <Skeleton rows={rows} />
}

export interface Column<T> { head: string; cell: (row: T) => ReactNode; className?: string; wide?: boolean }
/** A table on wide screens and a list of cards on a phone. The first column is the link. */
export function Table<T>({ label, columns, rows, rowKey, to }: { label: string; columns: Column<T>[]; rows: T[]; rowKey: (row: T) => string | number; to?: (row: T) => string }) {
  return (
    <div className="overflow-x-auto" role="region" aria-label={label} tabIndex={0}>
      <table className="tabular w-full border-collapse text-left text-[14px] max-md:block">
        <thead className="max-md:hidden"><tr className="border-b border-line text-muted">{columns.map((c) => <th key={c.head} scope="col" className="px-3 py-2.5 font-medium whitespace-nowrap first:pl-5 last:pr-5">{c.head}</th>)}</tr></thead>
        <tbody className="max-md:block">
          {rows.map((row) => (
            <tr key={rowKey(row)} className={cx('relative border-b border-line/60 last:border-0 max-md:block max-md:px-5 max-md:py-3.5', to && 'hover:bg-raised/60')}>
              {columns.map((c, i) => (
                <td key={c.head} className={cx('px-3 py-3 align-middle first:pl-5 last:pr-5 max-md:flex max-md:gap-3 max-md:!px-0 max-md:py-0.5', c.className)}>
                  {i > 0 && <span className="w-28 shrink-0 text-muted md:hidden">{c.head}</span>}
                  <div className="min-w-0">{i === 0 && to ? <Link to={to(row)} className="font-medium after:absolute after:inset-0 hover:text-accent">{c.cell(row)}</Link> : c.cell(row)}</div>
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
export const More = ({ shown, total, onMore }: { shown: number; total: number | undefined; onMore: () => void }) => total !== undefined && total > shown ? <div className="flex items-center justify-between gap-3 border-t border-line px-5 py-3 text-[14px] text-soft"><span>Showing {shown} of {total}</span><Button onClick={onMore}>Show more</Button></div> : null

export const Facts = ({ items }: { items: [string, ReactNode][] }) => <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-6 gap-y-2">{items.filter(([, v]) => v !== null && v !== undefined && v !== '').map(([k, v]) => <div key={k} className="contents"><dt className="text-muted">{k}</dt><dd className="break-words">{v}</dd></div>)}</dl>
export const Mono = ({ children }: { children: ReactNode }) => <span className="font-mono text-[13px] break-all">{children}</span>

export const Tabs = ({ label, items }: { label: string; items: [string, string][] }) => (
  <nav aria-label={label} className="mb-5 flex gap-1 overflow-x-auto border-b border-line">
    {items.map(([to, text]) => <NavLink key={to} to={to} end className={({ isActive }) => cx('-mb-px border-b-2 px-3 py-2.5 whitespace-nowrap', isActive ? 'border-accent font-semibold text-ink' : 'border-transparent text-soft hover:text-ink')}>{text}</NavLink>)}
  </nav>
)

export function Dialog({ title, onClose, children, wide }: { title: ReactNode; onClose: () => void; children: ReactNode; wide?: boolean }) {
  return (
    <RDialog.Root open onOpenChange={(open) => !open && onClose()}>
      <RDialog.Portal>
        <RDialog.Overlay className="fixed inset-0 z-40 bg-black/60" />
        <RDialog.Content aria-describedby={undefined} className={cx('rise fixed inset-x-4 top-[8vh] z-50 mx-auto max-h-[84vh] overflow-y-auto rounded-panel border border-line bg-panel p-6 shadow-2xl shadow-black/40', wide ? 'max-w-2xl' : 'max-w-lg')}>
          <div className="mb-4 flex items-start gap-4"><RDialog.Title className="title flex-1 text-[19px] leading-snug">{title}</RDialog.Title><RDialog.Close aria-label="Close" className="rounded-control p-1 text-soft hover:bg-raised hover:text-ink"><X className="size-5" /></RDialog.Close></div>
          {children}
        </RDialog.Content>
      </RDialog.Portal>
    </RDialog.Root>
  )
}

export function Menu({ trigger, label, children, align = 'end' }: { trigger: ReactNode; label: string; children: ReactNode; align?: 'start' | 'end' }) {
  return (
    <DropdownMenu.Root>
      <DropdownMenu.Trigger aria-label={label} className="flex items-center gap-2 rounded-control px-2 py-1.5 text-soft hover:bg-raised hover:text-ink">{trigger}</DropdownMenu.Trigger>
      <DropdownMenu.Portal><DropdownMenu.Content align={align} sideOffset={6} collisionPadding={12} className="rise z-50 max-h-[70vh] w-72 overflow-y-auto rounded-panel border border-line bg-panel p-1.5 shadow-xl shadow-black/30">{children}</DropdownMenu.Content></DropdownMenu.Portal>
    </DropdownMenu.Root>
  )
}
export const MenuItem = ({ onSelect, children, to }: { onSelect?: () => void; children: ReactNode; to?: string }) => {
  const style = 'flex w-full cursor-pointer items-center gap-2.5 rounded-control px-3 py-2 text-left outline-none data-highlighted:bg-raised'
  return to ? <DropdownMenu.Item asChild onSelect={onSelect}><Link to={to} className={style}>{children}</Link></DropdownMenu.Item> : <DropdownMenu.Item onSelect={onSelect} className={style}>{children}</DropdownMenu.Item>
}
export const MenuLabel = ({ children }: { children: ReactNode }) => <DropdownMenu.Label className="px-3 pt-2 pb-1 text-[13px] text-muted">{children}</DropdownMenu.Label>
export const MenuLine = () => <DropdownMenu.Separator className="my-1.5 h-px bg-line" />

type Push = (body: ReactNode, tone?: 'info' | 'error') => void
const Toasts = createContext<Push>(() => undefined)
export const useToast = () => useContext(Toasts)
export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<{ id: number; body: ReactNode; tone: 'info' | 'error' }[]>([])
  const next = useRef(0)
  const push = useCallback<Push>((body, tone = 'info') => {
    const id = next.current++
    setItems((c) => [...c.slice(-2), { id, body, tone }])
    setTimeout(() => setItems((c) => c.filter((t) => t.id !== id)), tone === 'error' ? 8000 : 4000)
  }, [])
  return (
    <Toasts value={push}>{children}
      <div aria-live="polite" className="fixed right-4 bottom-4 z-[60] flex w-[min(380px,calc(100vw-2rem))] flex-col gap-2">
        {items.map((t) => <div key={t.id} className={cx('slide flex items-start gap-3 rounded-panel border bg-panel px-4 py-3 shadow-xl shadow-black/30', t.tone === 'error' ? 'border-critical/60' : 'border-line')}><div className="min-w-0 flex-1">{t.body}</div><button type="button" aria-label="Dismiss" className="text-muted hover:text-ink" onClick={() => setItems((c) => c.filter((x) => x.id !== t.id))}><X className="size-4" /></button></div>)}
      </div>
    </Toasts>
  )
}

export function Secret({ value, label }: { value: string; label: string }) {
  const [state, setState] = useState('Copy')
  return <div className="flex items-center gap-2 rounded-control border border-line bg-ground p-2 pl-3"><code aria-label={label} className="min-w-0 flex-1 font-mono text-[13px] break-all">{value}</code><Button onClick={() => navigator.clipboard.writeText(value).then(() => setState('Copied'), () => setState('Select and copy'))}><Copy aria-hidden className="size-4" />{state}</Button></div>
}
