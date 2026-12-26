import { Search } from 'lucide-react'
import { Dialog } from 'radix-ui'
import { useDeferredValue, useState } from 'react'
import { useNavigate } from 'react-router'
import { useApi } from '../lib/session'
import type { SearchHit } from '../lib/types'
import { cx } from './ui'

export default function Palette({ pages, onClose }: { pages: { to: string; label: string }[]; onClose: () => void }) {
  const [text, setText] = useState('')
  const [at, setAt] = useState(0)
  const q = useDeferredValue(text.trim())
  const go = useNavigate()
  const { data = [] } = useApi<SearchHit[]>('/search', { q }, { enabled: q.length > 1 })
  const rows: SearchHit[] = [...pages.filter((p) => !q || p.label.toLowerCase().includes(q.toLowerCase())).map((p) => ({ type: 'Page', title: p.label, detail: '', link: p.to })), ...(q.length > 1 ? data : [])]
  const active = Math.min(at, rows.length - 1)
  const open = (hit: SearchHit | undefined) => { if (hit) { void go(hit.link); onClose() } }
  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog.Portal><Dialog.Overlay className="fixed inset-0 z-40 bg-black/60" />
        <Dialog.Content aria-describedby={undefined} className="rise fixed inset-x-4 top-[12vh] z-50 mx-auto max-w-xl overflow-hidden rounded-panel border border-line bg-panel shadow-2xl shadow-black/40">
          <Dialog.Title className="sr-only">Search</Dialog.Title>
          <div className="flex items-center gap-3 border-b border-line px-4"><Search aria-hidden className="size-5 text-muted" />
            <input autoFocus role="combobox" aria-expanded aria-controls="hits" aria-activedescendant={rows[active] ? `hit-${active}` : undefined} aria-label="Search systems, vulnerabilities, incidents and pages" placeholder="Search systems, vulnerabilities, incidents" value={text} className="w-full bg-transparent py-4 text-[16px] outline-none placeholder:text-muted"
              onChange={(e) => { setText(e.target.value); setAt(0) }}
              onKeyDown={(e) => { if (e.key === 'ArrowDown') { e.preventDefault(); setAt((active + 1) % rows.length) } else if (e.key === 'ArrowUp') { e.preventDefault(); setAt((active - 1 + rows.length) % rows.length) } else if (e.key === 'Enter') open(rows[active]) }} /></div>
          <ul id="hits" role="listbox" aria-label="Results" className="max-h-[50vh] overflow-y-auto p-2">
            {rows.map((r, i) => <li key={`${r.type}${r.link}${r.title}`} id={`hit-${i}`} role="option" aria-selected={i === active} className={cx('flex cursor-pointer items-baseline gap-3 rounded-control px-3 py-2.5', i === active && 'bg-raised')} onMouseMove={() => setAt(i)} onClick={() => open(r)}><span className="min-w-0 flex-1 truncate">{r.title}</span><span className="shrink-0 truncate text-[13px] text-muted">{r.detail || r.type}</span></li>)}
            {rows.length === 0 && <li className="px-3 py-6 text-center text-soft">Nothing matches "{text}".</li>}
          </ul>
        </Dialog.Content></Dialog.Portal>
    </Dialog.Root>
  )
}
