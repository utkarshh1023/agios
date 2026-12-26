/** Finds the ways from an entry point to something valuable. Reads configuration only; it never tries anything. */
import type { AttackPath, Graph, GraphEdge, GraphNode, PathReport } from '../lib/types'

const MAX_STEPS = 8, MIN_VALUE = 4

export function attackPaths(graph: Graph, removed: ReadonlySet<string> = new Set(), limit = 50): PathReport {
  const nodes = new Map(graph.nodes.map((n) => [n.id, n]))
  const from = new Map<string, GraphEdge[]>()
  for (const e of graph.edges) if (!removed.has(e.id)) from.set(e.from, [...(from.get(e.from) ?? []), e])
  const found: AttackPath[] = []

  const walk = (entry: GraphNode, at: GraphNode, trail: GraphEdge[], seen: Set<string>) => {
    if (at.value >= MIN_VALUE && at.kind !== 'iam_role' && trail.some((e) => e.weakness)) {
      const ease = trail.reduce((p, e) => p * (1 - e.difficulty / 2), 1)
      found.push({
        id: trail.map((e) => e.id).join('|'), name: `${entry.label} to ${at.label}`, entry, target: at, edge_ids: trail.map((e) => e.id),
        steps: trail.flatMap((edge) => { const a = nodes.get(edge.from), b = nodes.get(edge.to); return a && b ? [{ edge, from: a, to: b }] : [] }),
        risk_score: Math.round((100 * at.value * ease) / 5),
      })
    }
    if (trail.length === MAX_STEPS) return
    for (const edge of from.get(at.id) ?? []) {
      const next = nodes.get(edge.to)
      if (next && !seen.has(next.id)) walk(entry, next, [...trail, edge], new Set(seen).add(next.id))
    }
  }
  for (const n of graph.nodes) if (n.is_entry_point) walk(n, n, [], new Set([n.id]))
  const items = found.sort((a, b) => b.risk_score - a.risk_score || a.edge_ids.length - b.edge_ids.length).slice(0, limit)

  // One change can close several steps, so paths are counted per fix and not per step.
  const count = new Map<string, number>()
  for (const p of items) for (const fix of new Set(p.steps.map((s) => s.edge.fix))) if (fix) count.set(fix, (count.get(fix) ?? 0) + 1)
  const best = [...count].sort((a, b) => b[1] - a[1])[0]
  return { items, best_fix: best ? { fix: best[0], removes: best[1], edge_ids: graph.edges.filter((e) => e.fix === best[0]).map((e) => e.id) } : null }
}
