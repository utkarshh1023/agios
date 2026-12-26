// Writes contracts/path_cases.json: attack paths as the console's code finds them. The Java test must find the same ones.
// Run: node scripts/build_path_cases.mjs   (Node 22.18 or newer)
import { writeFileSync } from 'node:fs'
import { attackPaths } from '../../aegis-one-frontend/src/demo/paths.ts'
import { EDGES, NODES } from '../../aegis-one-frontend/src/demo/seed.ts'
const short = (r) => ({ items: r.items.map((p) => ({ id: p.id, name: p.name, risk_score: p.risk_score })), best_fix: r.best_fix })
const graph = { nodes: NODES, edges: EDGES, collected_at: '' }, first = attackPaths(graph)
const without = first.best_fix?.edge_ids ?? []
writeFileSync(new URL('../contracts/path_cases.json', import.meta.url), JSON.stringify({ nodes: NODES, edges: EDGES, cases: [{ without: [], expected: short(first) }, { without, expected: short(attackPaths(graph, new Set(without))) }] }, null, 1) + '\n')
