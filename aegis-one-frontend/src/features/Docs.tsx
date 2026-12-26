import { Link } from 'react-router'
import { Card, PageHead } from '../components/ui'

const TOPICS: [string, string[], string, string][] = [
  ['First steps', ['Add the domain your customers use, then prove that you own it with a DNS record.', 'Connect a log source, so attacks are noticed while they happen.', 'Connect AWS with a role that can only read.', 'Invite your team and turn on two-step sign-in for everyone.'], '/attack-surface', 'Add a system'],
  ['Reading the security score', ['The score runs from 0 to 100. From 80 it is strong, from 60 fair, from 40 weak.', 'Areas without data are left out instead of counting as perfect. The score says how much of the picture it covers.', 'While a critical incident is open, the score stays at 59 or below.'], '/settings/score', 'See how it is made'],
  ['What to fix first', ['Priority is not the same as severity. A medium weakness that attackers use on an internet-facing system comes before a severe one on an unreachable test machine.', 'Critical ones are due in 7 days, high in 30, medium in 90 and low in 180.'], '/vulnerabilities', 'Open the list'],
  ['When an incident happens', ['AEGIS ONE opens an incident when several signs point the same way. You can also open one yourself.', 'It may suggest a response, such as blocking an account. Nothing runs until an owner or administrator approves it with a code from their phone.', 'Write notes as you go. They become the report.'], '/incidents', 'Go to incidents'],
  ['Words used by the AI analyst', ['Confirmed: a stored record shows it. Possible risk: it could happen. Conclusion: the analyst worked it out. Suggestion: what to do.', 'Not known means the records do not say. The analyst does not guess.'], '/analyst', 'Ask something'],
]
export default function Docs() {
  return <><PageHead title="Documentation">Short answers for everyday use.</PageHead><div className="max-w-3xl space-y-4">{TOPICS.map(([title, lines, to, label]) => <Card key={title} title={title}><ul className="list-disc space-y-1.5 pl-5">{lines.map((l) => <li key={l}>{l}</li>)}</ul><Link to={to} className="mt-3 inline-block text-accent hover:underline">{label}</Link></Card>)}</div></>
}
