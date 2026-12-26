import type { Report, ReportBody } from '../lib/types'
import { date, dateTime, incidentRef, words } from '../lib/format'
import { CVES } from './seed'
import { controls, incidents, openFindings, score, type Store } from './server'

export function reportBody(s: Store, kind: Report['kind']): ReportBody {
  const open = openFindings(s), all = incidents(s), sc = score(s)
  const subtitle = `${s.name}. Sample data, ${dateTime(new Date())}`
  const findings = { head: ['Priority', 'Vulnerability', 'System', 'Due'], rows: open.map((f) => [`${f.priority.score} ${words(f.priority.band)}`, `${f.title} (${f.cve_id})`, f.asset.name, `${date(f.due_on)}${f.overdue ? ', overdue' : ''}`]) }
  if (kind === 'vulnerability') return { title: 'Vulnerability report', subtitle, sections: [{ heading: `${open.length} open vulnerabilities`, paragraphs: ['Priority combines severity, known attacks, the importance of the system, whether it can be reached from the internet, and business impact.'], table: findings }, { heading: 'How to fix them', table: { head: ['Vulnerability', 'Fix'], rows: [...new Set(open.map((f) => f.cve_id))].map((id) => [id, CVES[id]?.fix ?? '']) } }] }
  if (kind === 'incident') return { title: 'Incident report', subtitle, sections: all.map((i) => ({ heading: `${incidentRef(i.number)}: ${i.title}`, paragraphs: [`${words(i.severity)}, ${i.status}. Responsible: ${i.assignee?.full_name ?? 'nobody'}.`, i.summary, ...(i.resolution ? [`Solved: ${i.resolution}`] : [])], table: { head: ['Time', 'Who', 'What'], rows: i.timeline.map((t) => [dateTime(t.at), t.actor ?? 'AEGIS ONE', t.body]) } })) }
  if (kind === 'cloud') return { title: 'Cloud security report', subtitle, sections: [{ heading: `${s.cloudFindings.filter((f) => f.status === 'open').length} open problems in AWS`, paragraphs: ['Read-only checks. Nothing in the account was changed.'], table: { head: ['Severity', 'Resource', 'Problem', 'Fix'], rows: s.cloudFindings.filter((f) => f.status === 'open').map((f) => [words(f.severity), f.resource, f.title, f.remediation]) } }] }
  if (kind === 'compliance') return { title: 'Compliance report', subtitle, sections: [{ heading: 'What this is', paragraphs: ['An overview to help you prepare. It is not a certificate and not an audit opinion. "Automatic" means AEGIS ONE checked it; "person" means someone in your organization confirmed it.'] }, ...['SOC2', 'ISO27001'].map((fw) => ({ heading: fw === 'SOC2' ? 'SOC 2' : 'ISO 27001', table: { head: ['Control', 'Summary', 'Status', 'Checked by'], rows: controls(s).filter((c) => c.framework === fw).map((c) => [c.reference, c.summary, words(c.status), c.verification === 'automated' ? 'Automatic' : c.verification === 'human' ? 'Person' : 'Both']) } }))] }
  return {
    title: 'Executive summary', subtitle, sections: [
      { heading: sc.score === null ? 'Not enough data for a score' : `Security score: ${sc.score} of 100, ${sc.band}`, paragraphs: [`Based on ${sc.coverage}% of the full picture.${sc.capped ? ' The score is held at 59 while a critical incident is open.' : ''}`], table: { head: ['Area', 'Score', 'Why'], rows: Object.entries(sc.factors).map(([k, v]) => [words(k), v === null ? 'Not measured' : String(Math.round(v)), sc.explain[k as keyof typeof sc.explain]]) } },
      { heading: 'Open incidents', table: { head: ['Incident', 'Severity', 'Status', 'Responsible'], rows: all.filter((i) => !i.resolved_at).map((i) => [`${incidentRef(i.number)} ${i.title}`, words(i.severity), words(i.status), i.assignee?.full_name ?? 'Nobody']) } },
      { heading: 'Fix these first', table: { ...findings, rows: findings.rows.slice(0, 5) } },
    ],
  }
}
