/** The published formulas, same as scripts/scoring_reference.py. The tests check both against contracts/scoring_cases.json. */
import type { FactorKey, Priority, Severity } from './types'

export const WEIGHTS: Record<FactorKey, number> = { vulnerabilities: 30, threats: 25, exposure: 15, cloud: 15, access: 15 }
const VULN_POINTS: Partial<Record<Severity, number>> = { critical: 10, high: 4, medium: 1, low: 0.25 }
const CHECK_WEIGHT: Partial<Record<Severity, number>> = { critical: 10, high: 5, medium: 2, low: 1 }
const halfUp = (x: number) => Math.trunc(x + 0.5)

export interface PriorityInput { cvss: number | null; epss: number | null; known_exploited: boolean; criticality: number; exposed: boolean | null; impact: number }

export function priority(i: PriorityInput): Priority {
  const parts = {
    severity: (35 * (i.cvss ?? 7)) / 10,
    exploitability: 25 * (i.known_exploited ? 1 : Math.min(1, (i.epss ?? 0) / 0.5)),
    asset_importance: (15 * (i.criticality - 1)) / 4,
    exposure: 15 * (i.exposed === null ? 0.6 : i.exposed ? 1 : 0.2),
    business_impact: (10 * (i.impact - 1)) / 4,
  }
  let score = halfUp(Object.values(parts).reduce((a, b) => a + b, 0))
  if (i.known_exploited && i.exposed) score = Math.max(score, 90)
  const band: Severity = score >= 80 ? 'critical' : score >= 60 ? 'high' : score >= 35 ? 'medium' : 'low'
  return { score, band, due_in_days: { critical: 7, high: 30, medium: 90, low: 180, informational: 180 }[band], severity_assumed: i.cvss === null, parts }
}

type Counts = Partial<Record<string, number>>
const sum = (counts: Counts, points: Counts) => Object.entries(counts).reduce((t, [k, n]) => t + (points[k] ?? 0) * (n ?? 0), 0)

export const vulnerabilityFactor = (open: Counts, overdue: Counts, assets: number) =>
  Math.max(0, 100 - ((sum(open, VULN_POINTS) + 0.5 * sum(overdue, VULN_POINTS)) * 10) / Math.max(10, assets))
export const threatFactor = (counts: Counts) =>
  Math.max(0, 100 - sum(counts, { incident_critical: 25, incident_high: 12, incident_medium: 5, incident_low: 1, alert_critical: 15, alert_high: 6, alert_medium: 2 }))
export function checkFactor(passed: Counts, failed: Counts): number | null {
  const good = sum(passed, CHECK_WEIGHT), bad = sum(failed, CHECK_WEIGHT)
  return good + bad ? (100 * good) / (good + bad) : null
}

export function posture(factors: Record<FactorKey, number | null>, openCritical: boolean, weights = WEIGHTS) {
  const measured = (Object.keys(factors) as FactorKey[]).filter((k) => factors[k] !== null)
  const total = measured.reduce((t, k) => t + weights[k], 0)
  const coverage = halfUp((100 * total) / Object.values(weights).reduce((a, b) => a + b, 0))
  if (coverage < 50) return { score: null, band: 'not enough data', coverage, capped: false }
  const raw = halfUp(measured.reduce((t, k) => t + weights[k] * (factors[k] ?? 0), 0) / total)
  const capped = openCritical && raw > 59
  const score = capped ? 59 : raw
  return { score, band: score >= 80 ? 'strong' : score >= 60 ? 'fair' : score >= 40 ? 'weak' : 'at risk', coverage, capped }
}
