/**
 * The offline analyst. It answers from stored records with fixed rules, so it cannot invent a finding.
 * Every statement says what kind it is and which records it rests on.
 */
import type { Alert, Source, Statement } from '../lib/types'
import { ago, incidentRef, plural } from '../lib/format'
import { attackPaths } from './paths'
import { incidents, openFindings, score, viewAsset, type Store } from './server'
import { CVES } from './seed'

const say = (kind: Statement['kind'], text: string, ...sources: Source[]): Statement => ({ kind, text, sources })

export function answer(s: Store, question: string, permissions: string[]): Statement[] {
  const q = question.toLowerCase()
  const can = (p: string) => permissions.includes(p)
  const open = can('vulns:read') ? openFindings(s) : []
  const active = can('incidents:read') ? incidents(s).filter((i) => ['open', 'investigating', 'contained'].includes(i.status)) : []
  const finding = (f: (typeof open)[number]): Source => ({ type: 'Vulnerability', id: f.id, label: `${f.cve_id} on ${f.asset.name}`, link: `/vulnerabilities/${f.id}` })
  const incident = (i: (typeof active)[number]): Source => ({ type: 'Incident', id: i.id, label: incidentRef(i.number), link: `/incidents/${i.id}` })
  const alert = (a: Alert): Source => ({ type: 'Alert', id: a.id, label: a.title, link: `/threats/${a.id}` })
  const nothing = (what: string) => [say('not_available', `There is no ${what} in your organization's records, so I cannot answer this.`)]

  const cve = /cve-\d{4}-\d{4,}/.exec(q)?.[0]?.toUpperCase()
  const named = cve ? open.find((f) => f.cve_id === cve) : open.find((f) => q.includes((f.title.split(' ')[0] ?? '-').toLowerCase()))
  if (cve && !named) return [say('not_available', `${cve} is not among your open vulnerabilities. That can also mean the affected software is not in your inventory.`)]
  if (named || /explain.*vulnerab/.test(q)) {
    const f = named ?? open[0]
    if (!f) return nothing('open vulnerability')
    return [
      say('confirmed_finding', `${f.cve_id} (${f.title}) is present on ${f.asset.name}: ${f.matched_on}.`, finding(f)),
      say('confirmed_finding', CVES[f.cve_id]?.text ?? '', finding(f)),
      f.known_exploited ? say('potential_risk', `Attackers are known to use it${f.asset.internet_exposed ? ', and this system can be reached from the internet' : ', although this system cannot be reached from the internet directly'}.`, finding(f)) : say('inference', 'It is not on the list of vulnerabilities known to be used by attackers. That can change.', finding(f)),
      say('recommendation', `${CVES[f.cve_id]?.fix} The due date is ${new Date(f.due_on).toLocaleDateString()}.`, finding(f)),
    ]
  }
  if (/sign.?in|login|logon/.test(q)) {
    const a = s.alerts.find((x) => x.origin === 'anomaly') ?? s.alerts.find((x) => x.rule_code?.startsWith('AUTH'))
    if (!a || !can('alerts:read')) return nothing('suspicious sign-in')
    return [say('confirmed_finding', a.explanation, alert(a)), say('inference', 'A difference from the usual pattern is not proof of an attack. Travel would look the same.', alert(a)), ...a.next_steps.map((n) => say('recommendation', n, alert(a))), say('not_available', 'There is no travel or calendar information here, so I cannot rule out a trip.')]
  }
  if (/attack path|path/.test(q)) {
    const report = can('graph:read') ? attackPaths(s.graph) : { items: [], best_fix: null }, p = report.items[0]
    if (!p) return nothing('attack path')
    const source: Source = { type: 'Attack path', id: p.id, label: p.name, link: '/attack-paths' }
    return [say('potential_risk', `The easiest way to something valuable goes from ${p.entry.label} to ${p.target.label} in ${p.steps.length} steps.`, source), ...p.steps.filter((x) => x.edge.weakness).map((x) => say('confirmed_finding', `${x.from.label} to ${x.to.label}: ${x.edge.evidence}`, source)),
      ...(report.best_fix ? [say('recommendation', `${report.best_fix.fix} That closes ${report.best_fix.removes} of ${report.items.length} paths.`, source)] : []), say('inference', 'This comes from configuration that was collected. Nobody has tried it, and parts that were not collected are missing.', source)]
  }
  if (/expos|internet|public/.test(q)) {
    const out = can('assets:read') ? s.assets.filter((a) => !a.archived && a.internet_exposed) : []
    if (!out.length) return nothing('internet-facing system')
    const src = (a: (typeof out)[number]): Source => ({ type: 'System', id: a.id, label: a.name, link: `/attack-surface/${a.id}` })
    const unknown = s.assets.filter((a) => !a.archived && a.internet_exposed === null)
    const worst = [...out].sort((a, b) => viewAsset(s, b).risk_score - viewAsset(s, a).risk_score).slice(0, 3)
    return [say('confirmed_finding', `${plural(out.length, 'system')} can be reached from the internet.`, ...out.map(src)), say('potential_risk', `The riskiest are ${worst.map((a) => a.name).join(', ')}.`, ...worst.map(src)), ...(unknown.length ? [say('not_available', `It is not known whether ${unknown.map((a) => a.name).join(', ')} can be reached. No scan has run yet.`, ...unknown.map(src))] : [])]
  }
  if (/report/.test(q) && active[0]) {
    const i = active[0]
    return [say('confirmed_finding', i.summary, incident(i)), ...i.alerts.slice().reverse().map((a) => say('confirmed_finding', `${ago(a.last_seen_at)}: ${a.title}.`, alert(a))), ...i.actions.map((a) => say('confirmed_finding', `Response: ${a.title.toLowerCase()} (${a.target}), ${a.status}.`, incident(i))), say('recommendation', 'Open Reports and create an incident report to share this as a PDF.', incident(i))]
  }
  if (/incident|today|happen/.test(q)) {
    if (!active.length) return [say('confirmed_finding', 'There are no open incidents.')]
    return active.flatMap((i) => [say('confirmed_finding', `${incidentRef(i.number)}, ${i.severity}, ${i.status}: ${i.summary}`, incident(i)), ...(i.actions.some((a) => a.status === 'proposed') ? [say('recommendation', `${incidentRef(i.number)} is waiting for someone to decide on a response.`, incident(i))] : [])])
  }
  if (/risk|critical|first|priorit|fix|worst|important/.test(q)) {
    if (!open.length && !active.length) return nothing('open risk')
    const sc = score(s), top = open.slice(0, 3)
    return [
      ...active.filter((i) => i.severity === 'critical').map((i) => say('confirmed_finding', `First, ${incidentRef(i.number)}: ${i.summary}`, incident(i))),
      ...top.map((f) => say('confirmed_finding', `${f.title} on ${f.asset.name}, priority ${f.priority.score} of 100${f.known_exploited ? '. Attackers are using it' : ''}.`, finding(f))),
      ...top.slice(0, 2).map((f) => say('recommendation', `${f.asset.name}: ${CVES[f.cve_id]?.fix}`, finding(f))),
      ...(sc.capped ? [say('inference', 'The security score cannot rise above 59 while a critical incident is open.')] : []),
    ]
  }
  return [say('not_available', 'The offline analyst cannot answer this. It covers risks, vulnerabilities, exposed systems, sign-ins, attack paths and incidents. It never guesses.')]
}
