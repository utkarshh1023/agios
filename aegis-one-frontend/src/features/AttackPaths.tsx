import { Background, Controls, Handle, MarkerType, Position, ReactFlow, type Edge, type Node, type NodeProps } from '@xyflow/react'
import '@xyflow/react/dist/base.css'
import { AppWindow, Database, FolderClosed, Globe, KeyRound, Network, Server, User } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { Button, Card, cx, Empty, Facts, Loaded, PageHead, Status } from '../components/ui'
import { ago, plural, words } from '../lib/format'
import { useApi } from '../lib/session'
import type { Graph, GraphNode, PathReport } from '../lib/types'

const ICON: Record<string, typeof Globe> = { internet: Globe, user: User, application: AppWindow, server: Server, iam_role: KeyRound, network: Network, database: Database, storage: FolderClosed, cloud_resource: Server }
const WEAK: Record<string, string> = { excessive_permission: 'Too many rights', public_exposure: 'Open to everyone', weak_access_control: 'Weak access control', misconfiguration: 'Wrong setting', vulnerable_dependency: 'Vulnerable software' }
type N = Node<{ node: GraphNode; dim: boolean; chosen: boolean }>

function Box({ data: { node, dim, chosen } }: NodeProps<N>) {
  const Icon = ICON[node.kind] ?? Server
  return (
    <div className={cx('flex w-44 items-center gap-2.5 rounded-control border bg-panel px-3 py-2.5 text-left text-[14px] text-ink transition-opacity', chosen ? 'border-accent' : node.value >= 5 ? 'border-critical/70' : 'border-line', dim && 'opacity-40')}>
      <Handle type="target" position={Position.Left} className="!border-0 !bg-transparent" /><Icon aria-hidden className={cx('size-[18px] shrink-0', node.is_entry_point ? 'text-medium' : node.value >= 5 ? 'text-critical' : 'text-muted')} /><span className="min-w-0"><span className="block truncate font-medium">{node.label}</span><span className="block text-[12px] text-muted">{node.is_entry_point ? 'Way in' : node.value >= 5 ? 'Most valuable' : words(node.kind === 'iam_role' ? 'AWS role' : node.kind)}</span></span><Handle type="source" position={Position.Right} className="!border-0 !bg-transparent" />
    </div>
  )
}
const nodeTypes = { box: Box }

/** Left to right: each system sits one column after the furthest thing that leads to it. */
export function layout(g: Graph): Map<string, { x: number; y: number }> {
  const depth = new Map(g.nodes.map((n) => [n.id, 0]))
  for (let i = 0; i < g.nodes.length; i++) for (const e of g.edges) { const d = (depth.get(e.from) ?? 0) + 1; if (d > (depth.get(e.to) ?? 0) && d < g.nodes.length) depth.set(e.to, d) }
  const columns = new Map<number, string[]>()
  for (const n of g.nodes) { const d = depth.get(n.id) ?? 0; columns.set(d, [...(columns.get(d) ?? []), n.id]) }
  const tallest = Math.max(...[...columns.values()].map((c) => c.length))
  return new Map([...columns].flatMap(([d, ids]) => ids.map((id, i) => [id, { x: d * 212, y: (i + (tallest - ids.length) / 2) * 96 + (d % 2) * 34 }] as const)))
}

export default function AttackPaths() {
  const graph = useApi<Graph>('/attack-graph')
  const [removed, setRemoved] = useState<string[] | null>(null)
  const paths = useApi<PathReport>('/attack-paths'), after = useApi<PathReport>('/attack-paths', { without: removed?.join(',') }, { enabled: !!removed })
  const [picked, setPicked] = useState<string | null>(null), [node, setNode] = useState<string | null>(null)
  const list = (removed ? after.data : paths.data)?.items ?? []
  const path = node ? undefined : list.find((p) => p.id === picked) ?? list[0]
  return (
    <><PageHead title="Attack Path Analysis">How someone could move from a way in to something valuable. Worked out from your configuration. Nothing is ever tried.</PageHead>
      <Loaded query={graph} rows={8}>{(g) => !g.nodes.length ? <Card><Empty title="No map yet">The map is drawn from your systems, their connections and your AWS roles. Add systems and connect AWS first.</Empty></Card> : <>
        {paths.data?.best_fix && <section className="mb-4 flex flex-wrap items-center gap-x-6 gap-y-3 rounded-panel border border-accent/50 bg-accent/10 px-5 py-4"><p className="min-w-0 flex-1 basis-72"><span className="block text-soft">The one change that helps most</span><strong className="title text-[18px]">{paths.data.best_fix.fix}</strong><span className="block text-soft">It closes {paths.data.best_fix.removes} of {plural(paths.data.items.length, 'path')}.</span></p><Button aria-pressed={!!removed} onClick={() => { setRemoved(removed ? null : paths.data?.best_fix?.edge_ids ?? null); setNode(null); setPicked(null) }}>{removed ? 'Show the map as it is' : 'Show the map after this fix'}</Button></section>}
        <Card flush className="mb-4"><MapView graph={g} removed={removed} path={path?.edge_ids ?? []} node={node} onNode={(id) => setNode(id)} /></Card>
        <div className="grid gap-4 xl:grid-cols-[1fr_380px]">
          <div>
            {node ? <NodeCard g={g} id={node} onClose={() => setNode(null)} /> : path && <Card title={path.name} note="Each step, why it is possible, and how to stop it" flush><ol>{path.steps.map((s) => <li key={s.edge.id} className="border-t border-line/60 px-5 py-3.5 first:border-0"><p className="flex flex-wrap items-center gap-x-3 gap-y-1"><strong className="font-semibold">{s.from.label} to {s.to.label}</strong>{s.edge.weakness && <Status value="fail" label={WEAK[s.edge.weakness]} />}</p><p className="mt-0.5 text-soft">{s.edge.evidence}</p>{s.edge.fix && <p className="mt-0.5"><span className="text-good">Fix:</span> {s.edge.fix}</p>}</li>)}</ol></Card>}
          </div>
          <Card title={plural(list.length, 'path')} note={list.length ? 'The easiest and most harmful first' : undefined} flush className="self-start">
            {list.length ? <ul className="max-h-[680px] overflow-y-auto">{list.map((p) => <li key={p.id}><button type="button" aria-pressed={p.id === path?.id} onClick={() => { setPicked(p.id); setNode(null) }} className={cx('flex w-full items-center gap-3 border-l-2 px-5 py-3 text-left hover:bg-raised', p.id === path?.id ? 'border-accent bg-raised' : 'border-transparent')}><span className="figure w-8 text-[18px]">{p.risk_score}</span><span className="min-w-0"><span className="block font-medium">{p.name}</span><span className="block text-[14px] text-muted">{p.steps.map((s) => s.to.label).slice(0, -1).join(', ') || 'directly'}</span></span></button></li>)}</ul> : <p className="px-5 pb-5 text-soft">None found in the data we have. That does not prove there is none.</p>}
          </Card>
        </div>
        <p className="mt-4 text-[14px] text-muted">Configuration collected {ago(g.collected_at)}. Systems that are not listed under Attack Surface are missing here too.</p>
      </>}</Loaded></>
  )
}

function MapView({ graph, removed, path, node, onNode }: { graph: Graph; removed: string[] | null; path: string[]; node: string | null; onNode: (id: string) => void }) {
  const at = useMemo(() => layout(graph), [graph])
  const on = new Set(node ? graph.edges.filter((e) => e.from === node || e.to === node).map((e) => e.id) : path)
  const lit = new Set(graph.edges.filter((e) => on.has(e.id)).flatMap((e) => [e.from, e.to])); if (node) lit.add(node)
  const narrow = innerWidth < 768 // a phone shows the start of the path at a readable size; drag for the rest
  const nodes: N[] = graph.nodes.map((n) => ({ id: n.id, type: 'box', position: at.get(n.id) ?? { x: 0, y: 0 }, data: { node: n, dim: lit.size > 0 && !lit.has(n.id), chosen: n.id === node }, ariaLabel: `${n.label}, ${words(n.kind)}`, draggable: false, connectable: false }))
  const edges: Edge[] = graph.edges.filter((e) => !removed?.includes(e.id)).map((e) => { const active = on.has(e.id), color = active ? (e.weakness ? 'var(--critical)' : 'var(--accent)') : 'var(--line)'; return { id: e.id, source: e.from, target: e.to, zIndex: active ? 1 : 0, style: { stroke: color, strokeWidth: active ? 2.5 : 1.5 }, markerEnd: { type: MarkerType.ArrowClosed, color }, focusable: false } })
  return <div className="h-[400px]"><ReactFlow nodes={nodes} edges={edges} nodeTypes={nodeTypes} fitView fitViewOptions={{ padding: '20px', nodes: narrow ? nodes.filter((n) => lit.has(n.id)).slice(0, 2) : undefined }} minZoom={narrow ? 0.55 : 0.25} maxZoom={1.6} nodesConnectable={false} preventScrolling={false} zoomOnScroll={false} onNodeClick={(_, n) => onNode(n.id)} aria-label="Map of systems and their connections"><Background color="var(--line)" gap={24} /><Controls showInteractive={false} /></ReactFlow></div>
}

function NodeCard({ g, id, onClose }: { g: Graph; id: string; onClose: () => void }) {
  const n = g.nodes.find((x) => x.id === id), name = (x: string) => g.nodes.find((y) => y.id === x)?.label ?? x
  if (!n) return null
  const links = (edges: Graph['edges'], end: 'from' | 'to') => edges.length ? <ul className="space-y-1">{edges.map((e) => <li key={e.id}>{name(e[end])} <span className="text-muted">({words(e.relation).toLowerCase()})</span>{e.weakness && <span className="text-critical"> {WEAK[e.weakness]?.toLowerCase()}</span>}</li>)}</ul> : 'nothing'
  return <Card title={n.label} note={n.detail} actions={<Button onClick={onClose}>Back to the path</Button>}><Facts items={[['Kind', words(n.kind)], ['Value', `${n.value} of 5`], ['Reached from', links(g.edges.filter((e) => e.to === id), 'from')], ['Leads to', links(g.edges.filter((e) => e.from === id), 'to')], ['More', n.asset_id && <Link className="text-accent hover:underline" to={`/attack-surface/${n.asset_id}`}>Open this system</Link>]]} /></Card>
}
