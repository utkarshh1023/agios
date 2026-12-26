import { useNavigate, useParams } from 'react-router'
import { Button, Card, Empty, Loaded, PageHead, Problem, Table } from '../components/ui'
import { api } from '../lib/api'
import { dateTime, save } from '../lib/format'
import { useApi, useChange, useSession } from '../lib/session'
import type { Page, Report, ReportBody } from '../lib/types'

const KINDS: [Report['kind'], string, string][] = [['executive', 'Executive summary', 'Score, open incidents and the first things to fix. For management.'], ['vulnerability', 'Vulnerabilities', 'Every open vulnerability with its due date and fix.'], ['incident', 'Incidents', 'What happened, who did what, and how it ended.'], ['cloud', 'Cloud security', 'Open problems in AWS and how to solve them.'], ['compliance', 'Compliance', 'Status of each control, and who checked it.']]

export function Reports() {
  const { can } = useSession(), go = useNavigate(), query = useApi<Page<Report>>('/reports')
  const create = useChange((kind: string) => api.post<Report>('/reports', { kind }), undefined, { onSuccess: (r) => void go(`/reports/${r.id}`) })
  return <><PageHead title="Reports">Readable summaries to share as PDF.</PageHead><Problem error={create.error} />
    {can('reports:create') && <div className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-5">{KINDS.map(([kind, name, text]) => <Card key={kind} className="flex flex-col [&>div]:flex [&>div]:h-full [&>div]:flex-col"><h2 className="title text-[17px]">{name}</h2><p className="mt-1 mb-4 flex-1 text-soft">{text}</p><Button busy={create.isPending && create.variables === kind} onClick={() => create.mutate(kind)}>Create<span className="sr-only"> {name}</span></Button></Card>)}</div>}
    <Card title="Earlier reports" flush><Loaded query={query}>{(p) => p.items.length ? <Table label="Reports" rows={p.items} rowKey={(r) => r.id} to={(r) => `/reports/${r.id}`} columns={[{ head: 'Report', cell: (r) => r.title }, { head: 'Created', cell: (r) => dateTime(r.created_at) }, { head: 'By', cell: (r) => r.requested_by }]} /> : <Empty title="No reports yet" />}</Loaded></Card></>
}

export function ReportPage() {
  const { id = '' } = useParams(), query = useApi<ReportBody>(`/reports/${id}/content`), sandbox = import.meta.env.VITE_SANDBOX === 'true'
  const download = useChange(async () => query.data && save((await import('../lib/pdf')).pdf(query.data), `aegis-${query.data?.title.toLowerCase().replaceAll(' ', '-') ?? 'report'}.pdf`), 'PDF saved.')
  return <Loaded query={query} rows={8}>{(r) => <><PageHead back={{ to: '/reports', label: 'All reports' }} title={r.title} actions={sandbox ? <span className="text-[14px] text-muted">PDF download works in the installed version.</span> : <Button kind="primary" busy={download.isPending} onClick={() => download.mutate()}>Download PDF</Button>}>{r.subtitle}</PageHead><Problem error={download.error} />
    <div className="space-y-4">{r.sections.map((s) => <Card key={s.heading} title={s.heading} flush>{s.paragraphs?.map((p) => <p key={p} className="max-w-[76ch] px-5 pb-3">{p}</p>)}{s.table && (s.table.rows.length ? <Table label={s.heading} rows={s.table.rows} rowKey={(row) => row.join('|')} columns={s.table.head.map((head, i) => ({ head, cell: (row: string[]) => row[i] }))} /> : <p className="px-5 pb-4 text-soft">Nothing to list.</p>)}</Card>)}</div></>}</Loaded>
}
