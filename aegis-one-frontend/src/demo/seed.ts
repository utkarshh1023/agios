/**
 * Sample data for one invented company. Everything here is made up, except the CVEs, whose identifiers,
 * scores and fixed versions are public facts. EPSS values are illustrative.
 * Addresses come from ranges reserved for documentation, so no real host is implicated.
 */
import type { GraphEdge, GraphNode, LogEvent, Role, Severity, Weakness } from '../lib/types'

const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR
const NOW = Date.now()
export const past = (days = 0, hours = 0, minutes = 0) => new Date(NOW - days * DAY - hours * HOUR - minutes * MIN).toISOString()
export const ahead = (days: number) => past(-days)
let state = 7
export const random = () => { state = (state * 48271) % 2147483647; return state / 2147483647 }
export const token = (n: number) => Array.from({ length: n }, () => Math.floor(random() * 16).toString(16)).join('')

export const PEOPLE: [string, string, Role, boolean, string][] = [
  ['asha', 'Asha Rao', 'OWNER', true, past(0, 0, 4)], ['daniel', 'Daniel Fernandes', 'SECURITY_ADMIN', true, past(0, 1)],
  ['meera', 'Meera Iyer', 'ANALYST', true, past(0, 3)], ['kiran', 'Kiran Banerjee', 'ANALYST', false, past(1)], ['lena', 'Lena Vogt', 'VIEWER', false, past(6)],
]

/** id, kind, name, address, environment, criticality, impact, exposed, owner, source, tags, scanned hours ago */
export const ASSETS: [string, string, string, string | null, string, number, number, boolean | null, string | null, string, string, number | null][] = [
  ['www', 'domain', 'www.kestrelfoods.example', '203.0.113.20', 'production', 4, 4, true, 'daniel', 'manual', 'website', 3],
  ['shop', 'application', 'shop.kestrelfoods.example', '203.0.113.21', 'production', 5, 5, true, 'daniel', 'manual', 'checkout,pci', 3],
  ['api', 'application', 'api.kestrelfoods.example', '203.0.113.22', 'production', 5, 4, true, 'daniel', 'discovery', 'checkout', 3],
  ['mail', 'domain', 'mail.kestrelfoods.example', '203.0.113.30', 'production', 4, 3, true, 'kiran', 'discovery', 'email', 4],
  ['vpn', 'domain', 'vpn.kestrelfoods.example', '203.0.113.31', 'production', 4, 4, true, 'kiran', 'discovery', 'remote access', 4],
  ['staging', 'application', 'staging.kestrelfoods.example', '203.0.113.40', 'staging', 2, 2, true, null, 'discovery', '', 4],
  ['web01', 'server', 'web-01', '10.20.0.10', 'production', 5, 4, true, 'daniel', 'agent', 'linux', 1],
  ['web02', 'server', 'web-02', '10.20.0.11', 'production', 4, 4, true, 'daniel', 'agent', 'linux', 1],
  ['db01', 'database', 'db-01', '10.20.0.20', 'production', 5, 5, false, 'meera', 'agent', 'customer data,pci', 1],
  ['build01', 'server', 'build-01', '10.20.0.30', 'development', 3, 3, false, 'daniel', 'agent', 'ci', 1],
  ['erp', 'application', 'erp-internal', '10.20.0.40', 'production', 4, 5, false, 'meera', 'manual', 'finance', 26],
  ['wsfin', 'server', 'ws-finance-03', '10.20.2.40', 'production', 3, 3, false, 'kiran', 'agent', 'windows', 2],
  ['backups', 'storage', 'kestrel-backups', null, 'production', 5, 5, false, 'meera', 'cloud', 'customer data', 6],
  ['media', 'storage', 'kestrel-media', null, 'production', 2, 2, true, 'daniel', 'cloud', '', 6],
  ['rds', 'database', 'orders-replica', null, 'production', 5, 5, false, 'meera', 'cloud', 'customer data', 6],
  ['fn', 'cloud_resource', 'invoice-export', null, 'production', 3, 3, false, null, 'cloud', 'lambda', 6],
  ['partner', 'domain', 'partners.kestrelfoods.example', null, 'production', 3, 3, null, null, 'discovery', '', null],
]

/** cve, title, description, cvss, vector, epss, exploited, published, fix */
export const CVES: Record<string, { title: string; text: string; cvss: number; vector: string; epss: number; kev: boolean; published: string; fix: string }> = Object.fromEntries(([
  ['CVE-2021-44228', 'Log4Shell in Apache Log4j', 'An attacker who can get a crafted text into a log message can make the server download and run their code.', 10.0, 'AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 0.94, true, '2021-12-10', 'Upgrade log4j-core to 2.17.1 or later.'],
  ['CVE-2024-3094', 'Backdoor in XZ Utils', 'The released archives of xz 5.6.0 and 5.6.1 contained malicious code that could open remote access through SSH.', 10.0, 'AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 0.45, false, '2024-03-29', 'Install a version other than 5.6.0 and 5.6.1, then rebuild the machine.'],
  ['CVE-2022-22965', 'Spring4Shell in Spring Framework', 'A crafted web request can run code on some Spring applications deployed to Tomcat.', 9.8, 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 0.94, true, '2022-04-01', 'Upgrade Spring Framework to 5.3.18 or later.'],
  ['CVE-2022-42889', 'Text4Shell in Apache Commons Text', 'Untrusted text passed to the substitution feature can run code.', 9.8, 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 0.42, false, '2022-10-13', 'Upgrade commons-text to 1.10.0 or later.'],
  ['CVE-2023-38545', 'Heap overflow in curl', 'A malicious server can crash or take over curl when it connects through a SOCKS5 proxy.', 9.8, 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 0.21, false, '2023-10-18', 'Upgrade curl to 8.4.0 or later.'],
  ['CVE-2024-6387', 'regreSSHion in OpenSSH', 'A timing flaw in the SSH server can let a remote attacker run code as root. It is slow and difficult to use.', 8.1, 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', 0.38, false, '2024-07-01', 'Upgrade OpenSSH to 9.8p1, or install the fix from your Linux vendor.'],
  ['CVE-2023-44487', 'HTTP/2 rapid reset', 'An attacker can overload a web server cheaply by opening and cancelling requests.', 7.5, 'AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 0.94, true, '2023-10-10', 'Upgrade nginx to 1.25.3 or later and keep the default request limits.'],
  ['CVE-2014-0160', 'Heartbleed in OpenSSL', 'Anyone who can connect can read pieces of the server\'s memory, including passwords and keys.', 7.5, 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 0.94, true, '2014-04-07', 'Upgrade OpenSSL to 1.0.1g or later, then replace certificates and passwords.'],
  ['CVE-2022-0778', 'Endless loop in OpenSSL', 'A broken certificate can make the server hang.', 7.5, 'AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 0.06, false, '2022-03-15', 'Upgrade OpenSSL to 1.1.1n or later.'],
  ['CVE-2022-25883', 'Slow pattern in semver', 'A long version text can keep the process busy for a long time.', 7.5, 'AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 0.01, false, '2023-06-21', 'Upgrade semver to 7.5.2 or later.'],
  ['CVE-2021-23337', 'Command injection in lodash', 'The template function can run commands when it receives untrusted options.', 7.2, 'AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H', 0.02, false, '2021-02-15', 'Upgrade lodash to 4.17.21 or later.'],
  ['CVE-2020-11022', 'Cross-site scripting in jQuery', 'HTML from an untrusted source can run scripts even after cleaning.', 6.1, 'AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 0.12, false, '2020-04-29', 'Upgrade jQuery to 3.5.0 or later.'],
  ['CVE-2023-48795', 'Terrapin attack on SSH', 'Someone who controls the network can weaken an SSH connection as it starts.', 5.9, 'AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N', 0.05, false, '2023-12-18', 'Upgrade OpenSSH to 9.6 or later.'],
  ['CVE-2021-3449', 'Crash in OpenSSL', 'A crafted reconnection request crashes the server.', 5.9, 'AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H', 0.07, false, '2021-03-25', 'Upgrade OpenSSL to 1.1.1k or later.'],
  ['CVE-2020-28500', 'Slow pattern in lodash', 'Long text can make some functions very slow.', 5.3, 'AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L', 0.01, false, '2021-02-15', 'Upgrade lodash to 4.17.21 or later.'],
] as [string, string, string, number, string, number, boolean, string, string][]).map(([id, title, text, cvss, vector, epss, kev, published, fix]) => [id, { title, text, cvss, vector, epss, kev, published, fix }]))

/** cve, asset, matched on, status, first seen days ago, assignee */
export const FINDINGS: [string, string, string, string, number, string | null][] = [
  ['CVE-2021-44228', 'web01', 'log4j-core 2.14.1 is older than 2.17.1', 'open', 2, 'daniel'],
  ['CVE-2023-44487', 'shop', 'nginx 1.25.1 is older than 1.25.3', 'in_progress', 9, 'daniel'],
  ['CVE-2022-42889', 'api', 'commons-text 1.9 is older than 1.10.0', 'open', 12, 'meera'],
  ['CVE-2014-0160', 'db01', 'openssl 1.0.1f is older than 1.0.1g', 'open', 5, 'meera'],
  ['CVE-2024-3094', 'build01', 'xz 5.6.1 is one of the two affected versions', 'open', 6, null],
  ['CVE-2024-6387', 'web01', 'openssh 8.9p1 is between 8.5p1 and 9.8p1', 'open', 34, null],
  ['CVE-2024-6387', 'web02', 'openssh 9.2p1 is between 8.5p1 and 9.8p1', 'open', 34, null],
  ['CVE-2023-48795', 'web01', 'openssh 8.9p1 is older than 9.6', 'open', 34, null],
  ['CVE-2023-48795', 'web02', 'openssh 9.2p1 is older than 9.6', 'open', 34, null],
  ['CVE-2022-0778', 'vpn', 'openssl 1.1.1l is older than 1.1.1n', 'open', 21, 'kiran'],
  ['CVE-2023-38545', 'build01', 'curl 7.88.1 is older than 8.4.0', 'open', 18, null],
  ['CVE-2021-23337', 'shop', 'lodash 4.17.20 is older than 4.17.21', 'open', 27, 'daniel'],
  ['CVE-2020-28500', 'shop', 'lodash 4.17.20 is older than 4.17.21', 'open', 27, 'daniel'],
  ['CVE-2020-11022', 'staging', 'jquery 3.4.1 is older than 3.5.0', 'open', 40, null],
  ['CVE-2022-25883', 'staging', 'semver 7.3.8 is older than 7.5.2', 'accepted_risk', 40, null],
  ['CVE-2021-3449', 'mail', 'openssl 1.1.1j is older than 1.1.1k', 'remediated', 52, 'kiran'],
  ['CVE-2022-22965', 'erp', 'spring-beans 5.3.17 is older than 5.3.18', 'remediated', 24, 'meera'],
]

export const SOFTWARE: Record<string, [string, string, string][]> = {
  web01: [['maven', 'log4j-core', '2.14.1'], ['os', 'openssh', '8.9p1'], ['os', 'nginx', '1.27.4']], web02: [['maven', 'log4j-core', '2.24.1'], ['os', 'openssh', '9.2p1']],
  db01: [['os', 'openssl', '1.0.1f'], ['os', 'postgresql', '16.4']], build01: [['os', 'xz', '5.6.1'], ['os', 'curl', '7.88.1']],
  shop: [['os', 'nginx', '1.25.1'], ['npm', 'lodash', '4.17.20']], api: [['maven', 'commons-text', '1.9']], vpn: [['os', 'openssl', '1.1.1l']], staging: [['npm', 'jquery', '3.4.1'], ['npm', 'semver', '7.3.8']],
}

const check = (code: string, title: string, severity: Severity, detail: string, fix: string) => ({ code, title, severity, detail, fix })
export const CHECKS = {
  tls_valid: check('tls_valid', 'Certificate is valid for 21 more days', 'high', 'The certificate expires soon. Visitors would then see a warning.', 'Renew the certificate, and set up automatic renewal.'),
  tls_modern: check('tls_modern', 'Only modern TLS is accepted', 'medium', 'The server still accepts TLS 1.0 or 1.1.', 'Turn off TLS 1.0 and 1.1 in the web server settings.'),
  hsts: check('hsts', 'Browsers are told to always use HTTPS', 'medium', 'The Strict-Transport-Security header is missing.', 'Send Strict-Transport-Security with a max-age of one year.'),
  csp: check('csp', 'A content security policy limits scripts', 'medium', 'The Content-Security-Policy header is missing.', 'Start with a report-only policy, then enforce it.'),
  nosniff: check('nosniff', 'Browsers do not guess file types', 'low', 'The X-Content-Type-Options header is missing.', 'Send X-Content-Type-Options: nosniff.'),
  services: check('services', 'Only expected services are reachable', 'high', 'A service that should be internal answers from the internet.', 'Close the port in the firewall, or allow known addresses only.'),
}
/** asset: certificate days left, protocols, failed checks, open ports */
export const SURFACE: Record<string, { days: number; old: boolean; failed: (keyof typeof CHECKS)[]; ports: [number, string, boolean][] }> = {
  www: { days: 71, old: false, failed: ['csp'], ports: [[80, 'http', true], [443, 'https', true]] },
  shop: { days: 9, old: false, failed: ['tls_valid', 'csp'], ports: [[80, 'http', true], [443, 'https', true]] },
  api: { days: 64, old: false, failed: [], ports: [[443, 'https', true]] },
  mail: { days: 40, old: true, failed: ['tls_modern', 'hsts'], ports: [[25, 'smtp', true], [443, 'https', true], [993, 'imaps', true]] },
  vpn: { days: 112, old: false, failed: ['nosniff'], ports: [[443, 'https', true]] },
  staging: { days: 30, old: true, failed: ['tls_modern', 'hsts', 'csp', 'services'], ports: [[443, 'https', true], [5432, 'postgresql', false]] },
}

export const TECHNIQUES: Record<string, string> = {
  'T1110': 'Brute Force', 'T1110.001': 'Password Guessing', 'T1110.003': 'Password Spraying', 'T1078': 'Valid Accounts', 'T1098': 'Account Manipulation',
  'T1059.001': 'PowerShell', 'T1059.004': 'Unix Shell', 'T1571': 'Non-Standard Port', 'T1048': 'Exfiltration Over Alternative Protocol', 'T1046': 'Network Service Discovery', 'T1490': 'Inhibit System Recovery', 'T1548.003': 'Sudo and Sudo Caching', 'T1105': 'Ingress Tool Transfer', 'T1003.001': 'LSASS Memory', 'T1213': 'Data from Information Repositories', 'T1005': 'Data from Local System',
}

export interface AlertSeed { rule: string | null; origin: 'rule' | 'anomaly' | 'cloud' | 'surface'; title: string; why: string; severity: Severity; status: string; entity: string; tech: string[]; asset: string | null; incident: number | null; events: number; minutes: number; next: string[] }
const BAD = '198.51.100.77'
export const ALERTS: AlertSeed[] = [
  { rule: 'AUTH-004', origin: 'rule', title: `Sign-in succeeded after failures: svc-deploy from ${BAD}`, why: `${BAD} signed in as svc-deploy after 26 failures in the previous 30 minutes. A password may have been guessed.`, severity: 'critical', status: 'open', entity: `ip:${BAD}`, tech: ['T1110', 'T1078'], asset: 'web01', incident: 12, events: 27, minutes: 68, next: ['Treat svc-deploy as compromised until proven otherwise.', 'Check what the account did after it signed in.'] },
  { rule: 'AUTH-001', origin: 'rule', title: `Brute-force sign-in attempts from ${BAD}`, why: `${BAD} failed to sign in 26 times within 10 minutes; the rule fires at 8. Accounts tried: 3.`, severity: 'high', status: 'acknowledged', entity: `ip:${BAD}`, tech: ['T1110.001'], asset: 'web01', incident: 12, events: 26, minutes: 71, next: ['Check each account it tried for a later successful sign-in.'] },
  { rule: 'PRIV-001', origin: 'rule', title: 'support2 added to privileged group sudo', why: 'support2 was added to sudo on web-01. Members of that group can take administrative control. The account was created 9 seconds earlier.', severity: 'high', status: 'open', entity: 'user:support2@web-01', tech: ['T1098'], asset: 'web01', incident: 12, events: 1, minutes: 65, next: ['Ask who approved this account.', 'Disable support2 if nobody did.'] },
  { rule: 'PROC-001', origin: 'rule', title: 'A shell was connected to the network on web-01', why: 'support2 ran a command that connects a shell to an outside address. It matched a known attack pattern.', severity: 'critical', status: 'open', entity: 'host:web-01', tech: ['T1059.004'], asset: 'web01', incident: 12, events: 1, minutes: 61, next: ['Isolate web-01 from the network.', 'Keep its memory and disk before restarting it.'] },
  { rule: 'NET-002', origin: 'rule', title: 'Large outbound transfer from web-01', why: 'web-01 sent 812 MB to 198.51.100.200 within 60 minutes; the rule fires at 500 MB.', severity: 'high', status: 'open', entity: 'host:web-01', tech: ['T1048', 'T1571'], asset: 'web01', incident: 12, events: 14, minutes: 47, next: ['Find out which files the sending process read.'] },
  { rule: 'PROC-001', origin: 'rule', title: 'PowerShell ran an encoded command on ws-finance-03', why: 'Microsoft Word started PowerShell with a hidden command. That is how many malicious documents begin.', severity: 'high', status: 'acknowledged', entity: 'host:ws-finance-03', tech: ['T1059.001'], asset: 'wsfin', incident: 11, events: 2, minutes: 318, next: ['Find the document that was opened.', 'Search for the same file on other computers.'] },
  { rule: 'AUTH-003', origin: 'rule', title: 'Password spraying from 198.51.100.23', why: '198.51.100.23 failed to sign in to 10 different accounts within 30 minutes; the rule fires at 6.', severity: 'high', status: 'open', entity: 'ip:198.51.100.23', tech: ['T1110.003'], asset: 'vpn', incident: null, events: 10, minutes: 790, next: ['Confirm that none of the 10 accounts signed in afterwards.'] },
  { rule: null, origin: 'anomaly', title: 'Unusual sign-in for meera.iyer', why: 'This sign-in differs from her last 60 days: a new country, a new network, and an hour she rarely works.', severity: 'medium', status: 'open', entity: 'user:meera.iyer', tech: ['T1078'], asset: 'vpn', incident: null, events: 1, minutes: 452, next: ['Ask Meera through a known channel whether it was her.', 'If not, reset her password and end her sessions.'] },
  { rule: null, origin: 'surface', title: 'Database port opened on staging.kestrelfoods.example', why: 'Port 5432 answered from the internet in the last scan and did not in the one before.', severity: 'medium', status: 'open', entity: 'asset:staging', tech: [], asset: 'staging', incident: null, events: 1, minutes: 240, next: ['Close the port, or allow known addresses only.'] },
  { rule: null, origin: 'cloud', title: 'Remote access open to the internet in AWS', why: 'Security group legacy-admin allows port 22 from any address.', severity: 'high', status: 'open', entity: 'cloud:legacy-admin', tech: [], asset: 'fn', incident: null, events: 1, minutes: 375, next: ['Remove the rule, or limit it to your VPN.'] },
  { rule: 'NET-001', origin: 'rule', title: 'Port scan from 203.0.113.140', why: '203.0.113.140 contacted 34 different ports within 5 minutes; the rule fires at 15. The firewall refused all of them.', severity: 'medium', status: 'resolved', entity: 'ip:203.0.113.140', tech: ['T1046'], asset: null, incident: null, events: 34, minutes: 1150, next: [] },
  { rule: 'AUTH-006', origin: 'rule', title: 'Out-of-hours sign-in: kiran.banerjee', why: 'kiran.banerjee signed in at 23:40. Normal hours are 07:00 to 21:00.', severity: 'low', status: 'false_positive', entity: 'user:kiran.banerjee', tech: ['T1078'], asset: null, incident: null, events: 1, minutes: 2100, next: [] },
]

export const INCIDENTS: { number: number; title: string; summary: string; severity: Severity; status: string; origin: 'manual' | 'correlation'; who: string | null; created: number; resolved?: number; resolution?: string }[] = [
  { number: 12, title: 'Possible break-in on web-01', summary: 'An outside address guessed the password of svc-deploy, created an administrator account, opened a remote shell and sent 812 MB out.', severity: 'critical', status: 'investigating', origin: 'correlation', who: 'daniel', created: 61 },
  { number: 11, title: 'Suspicious document on a finance computer', summary: 'Word started a hidden PowerShell command on ws-finance-03. The computer has been taken off the network.', severity: 'high', status: 'contained', origin: 'correlation', who: 'meera', created: 316 },
  { number: 10, title: 'Expired certificate on the partner portal', summary: 'Partners saw a browser warning for two hours.', severity: 'medium', status: 'resolved', origin: 'manual', who: 'kiran', created: 6 * 1440, resolved: 5 * 1440, resolution: 'Certificate renewed. Automatic renewal is now on.' },
  { number: 9, title: 'Lost company laptop', summary: 'A sales laptop was left on a train. Its disk was encrypted.', severity: 'medium', status: 'closed', origin: 'manual', who: 'kiran', created: 19 * 1440, resolved: 17 * 1440, resolution: 'Laptop erased remotely and the account password changed.' },
]

export function buildEvents(): LogEvent[] {
  const out: LogEvent[] = []
  const add = (minutes: number, kind: string, category: string, action: string, outcome: LogEvent['outcome'], host: string | null, username: string | null, ip: string | null, country: string | null, message: string) =>
    out.push({ id: `evt-${out.length + 1}`, occurred_at: past(0, 0, minutes), source_kind: kind, category, action, outcome, host, username, source_ip: ip, source_country: country, message, raw: `${past(0, 0, minutes)} ${host ?? '-'} ${message}` })
  for (let i = 0; i < 26; i++) add(78 - i * 0.35, 'linux', 'authentication', 'login', 'failure', 'web-01', ['root', 'admin', 'svc-deploy'][i % 3] ?? 'root', BAD, null, `Failed password for ${['root', 'admin', 'svc-deploy'][i % 3]} from ${BAD}`)
  add(68, 'linux', 'authentication', 'login', 'success', 'web-01', 'svc-deploy', BAD, null, `Accepted password for svc-deploy from ${BAD}`)
  add(65.1, 'linux', 'account', 'user_created', 'success', 'web-01', 'support2', null, null, 'new user: name=support2')
  add(65, 'linux', 'account', 'group_member_added', 'success', 'web-01', 'support2', null, null, "add 'support2' to group 'sudo'")
  add(61, 'json', 'process', 'process_start', 'success', 'web-01', 'support2', null, null, 'Shell connected to 198.51.100.200 port 4444')
  for (let i = 0; i < 14; i++) add(60 - i, 'json', 'network', 'connection', 'success', 'web-01', null, null, null, `Sent ${50 + Math.floor(random() * 16)} MB to 198.51.100.200`)
  add(318, 'windows', 'process', 'process_start', 'success', 'ws-finance-03', 'kiran.banerjee', null, null, 'WINWORD.EXE started powershell.exe with an encoded command')
  add(452, 'json', 'authentication', 'login', 'success', 'vpn-gateway', 'meera.iyer', '203.0.113.9', 'BR', 'VPN sign-in for meera.iyer')
  for (const [i, name] of ['asha.rao', 'd.fernandes', 'meera.iyer', 'k.banerjee', 'finance', 'hr', 'reception', 'backup', 'test', 'svc-deploy'].entries()) add(795 - i * 0.6, 'json', 'authentication', 'login', 'failure', 'vpn-gateway', name, '198.51.100.23', 'NL', `VPN sign-in refused for ${name}`)
  const staff = [['asha.rao', '10.20.1.14'], ['d.fernandes', '10.20.1.31'], ['meera.iyer', '10.20.2.8'], ['k.banerjee', '10.20.2.40']] as const
  for (let i = 0; i < 90; i++) {
    const [name, ip] = staff[i % 4] ?? staff[0]
    const minutes = random() * 1400
    if (i % 3 === 0) add(minutes, 'app', 'web', 'request', 'success', 'web-02', null, `192.0.2.${1 + Math.floor(random() * 250)}`, null, `GET ${['/', '/products', '/cart', '/checkout'][i % 4]} 200`)
    else if (i % 3 === 1) add(minutes, 'json', 'authentication', 'login', 'success', 'vpn-gateway', name, ip, 'IN', `VPN sign-in for ${name}`)
    else add(minutes, 'linux', 'process', 'process_start', 'success', 'build-01', 'root', null, null, 'CMD (/usr/local/bin/rotate-logs)')
  }
  return out.sort((a, b) => b.occurred_at.localeCompare(a.occurred_at))
}

/** code, name, description, severity, techniques, setting, false alarms, alerts in 30 days */
export const RULES: [string, string, string, Severity, string[], [string, string, number, number, number] | null, string, number][] = [
  ['AUTH-001', 'Brute-force sign-in', 'One address fails to sign in many times in a short period.', 'high', ['T1110.001'], ['threshold', 'Failed sign-ins', 8, 3, 1000], 'Shared office gateways, and scripts still using an expired password.', 6],
  ['AUTH-002', 'Repeated failed authentication', 'One account fails to sign in from several addresses.', 'medium', ['T1110'], ['threshold', 'Failed sign-ins', 6, 3, 1000], 'A user who changed their password but not on every device.', 3],
  ['AUTH-003', 'Password spraying', 'One address tries many accounts.', 'high', ['T1110.003'], ['distinct_accounts', 'Different accounts', 6, 3, 500], 'Shared terminals and VPN gateways.', 2],
  ['AUTH-004', 'Sign-in after repeated failures', 'An address signs in after failing several times.', 'critical', ['T1110', 'T1078'], ['failures', 'Failures beforehand', 5, 3, 1000], 'Someone who finally remembered their password.', 1],
  ['AUTH-005', 'Suspicious sign-in location', 'A user signs in from a country they have not used before.', 'high', ['T1078'], ['baseline_days', 'History to compare (days)', 30, 1, 365], 'Travel, and VPN exits in other countries.', 1],
  ['AUTH-006', 'Unusual sign-in time', 'A user signs in outside normal hours.', 'low', ['T1078'], ['start_hour', 'Day starts (hour)', 7, 0, 23], 'On-call staff and scheduled jobs.', 9],
  ['AUTH-007', 'Unusual sign-in rate', 'An account signs in, or tries to, far more often than it usually does.', 'medium', ['T1110', 'T1078'], ['spreads', 'How far above normal (times the usual variation)', 6, 3, 100], 'A new script or device that signs in again and again.', 0],
  ['DATA-001', 'Unusual data access', 'A user opens far more files or records, or reads far more data, than they usually do in a day.', 'high', ['T1213', 'T1005'], ['spreads', 'How far above normal (times the usual variation)', 6, 3, 100], "Month-end reports, migrations and backups run under a person's account.", 0],
  ['NET-001', 'Port scanning', 'One address contacts many ports.', 'medium', ['T1046'], ['distinct_ports', 'Different ports', 15, 5, 5000], 'Your own vulnerability scanners and monitoring tools.', 4],
  ['NET-002', 'Unusual outbound traffic', 'A host sends a lot of data out, or uses a risky port.', 'high', ['T1048', 'T1571'], ['megabytes', 'Data sent to one address (MB)', 500, 1, 1000000], 'Cloud backups and large uploads.', 2],
  ['PRIV-001', 'Privilege escalation', 'Someone joins a privileged group or is repeatedly refused sudo.', 'high', ['T1098', 'T1548.003'], ['denied_sudo', 'Refused sudo attempts', 3, 1, 100], 'Planned access changes by administrators.', 1],
  ['PROC-001', 'Suspicious process execution', 'A command matches a known attack pattern.', 'high', ['T1059.001', 'T1059.004', 'T1105', 'T1003.001', 'T1490'], null, 'Deployment tools that use encoded PowerShell or install scripts.', 2],
]

const N = (id: string, kind: string, label: string, asset: string | null, entry: boolean, value: number, detail: string): GraphNode => ({ id, kind, label, asset_id: asset, is_entry_point: entry, value, detail })
export const NODES: GraphNode[] = [
  N('internet', 'internet', 'Internet', null, true, 1, 'Anyone, anywhere.'),
  N('phish', 'user', 'k.banerjee', null, true, 1, 'An ordinary staff account. Any account can be stolen.'),
  N('n-shop', 'application', 'Online shop', 'shop', false, 3, 'Public website that takes orders.'),
  N('n-staging', 'application', 'Staging site', 'staging', false, 2, 'Test copy of the shop.'),
  N('n-web01', 'server', 'web-01', 'web01', false, 3, 'Runs the shop.'),
  N('n-build', 'server', 'build-01', 'build01', false, 3, 'Builds and deploys software.'),
  N('n-ws', 'server', 'ws-finance-03', 'wsfin', false, 2, 'Finance computer.'),
  N('n-net', 'network', 'Office network', null, false, 2, 'Reaches internal systems.'),
  N('r-deploy', 'iam_role', 'deploy-role', null, false, 4, 'AWS role used by build jobs.'),
  N('r-web', 'iam_role', 'web-role', null, false, 2, 'AWS role of web servers.'),
  N('n-erp', 'application', 'Finance system', 'erp', false, 5, 'Invoices and payments.'),
  N('n-db', 'database', 'Customer database', 'db01', false, 5, 'Names, addresses and orders of customers.'),
  N('n-backups', 'storage', 'Backups', 'backups', false, 5, 'Nightly copies of the customer database.'),
  N('n-media', 'storage', 'Product images', 'media', false, 1, 'Public pictures.'),
]
const L = (from: string, to: string, relation: string, weakness: Weakness | null, difficulty: number, evidence: string, fix: string | null): GraphEdge => ({ id: `${from}>${to}`, from, to, relation, weakness, difficulty, evidence, fix })
export const EDGES: GraphEdge[] = [
  L('internet', 'n-shop', 'connects_to', null, 0.1, 'Port 443 is open to everyone, as intended.', null),
  L('internet', 'n-staging', 'connects_to', 'public_exposure', 0.1, 'The staging site answers without a sign-in.', 'Put staging behind the VPN.'),
  L('n-shop', 'n-web01', 'depends_on', 'vulnerable_dependency', 0.15, 'web-01 runs log4j-core 2.14.1 (CVE-2021-44228).', 'Upgrade log4j-core on web-01.'),
  L('n-web01', 'n-db', 'connects_to', 'weak_access_control', 0.3, 'web-01 connects as the database owner.', 'Give the shop an account limited to its own tables.'),
  L('n-web01', 'r-web', 'has_access_to', null, 0.2, 'Attached to the server.', null),
  L('r-web', 'n-media', 'can_access', null, 0.2, 'Read and write, needed for uploads.', null),
  L('r-web', 'n-backups', 'can_access', 'excessive_permission', 0.2, 'Policy web-access allows s3:* on every bucket.', 'Limit web-role to the kestrel-media bucket.'),
  L('n-staging', 'n-build', 'connects_to', 'misconfiguration', 0.4, 'Staging holds a deployment key for build-01.', 'Remove the key from staging and replace it.'),
  L('n-build', 'r-deploy', 'has_access_to', null, 0.2, 'Used by build jobs.', null),
  L('r-deploy', 'n-backups', 'can_access', 'excessive_permission', 0.2, 'Policy deploy-all allows every action on every resource.', 'Replace deploy-all with the actions that deployments use.'),
  L('r-deploy', 'n-db', 'can_access', 'excessive_permission', 0.35, 'deploy-all includes reading database snapshots.', 'Replace deploy-all with the actions that deployments use.'),
  L('phish', 'n-ws', 'has_access_to', null, 0.2, 'Daily user of this computer.', null),
  L('n-ws', 'n-net', 'connects_to', null, 0.2, 'On the office network.', null),
  L('n-net', 'n-erp', 'connects_to', 'weak_access_control', 0.4, 'The finance system asks for a password but no second step.', 'Require MFA on the finance system.'),
  L('n-net', 'n-build', 'connects_to', 'misconfiguration', 0.45, 'SSH on build-01 is open to the whole office network.', 'Allow SSH from the administrators\' computers only.'),
]

/** code, category, title, severity, passed, failed resources: name, region, evidence, fix */
export const CLOUD: [string, string, string, Severity, number, [string, string, Record<string, unknown>][], string][] = [
  ['S3_PUBLIC', 'Storage', 'Buckets are not public by accident', 'critical', 5, [], ''],
  ['S3_ENCRYPTION', 'Storage', 'Buckets use a managed encryption key', 'low', 4, [['kestrel-media', 'ap-south-1', { algorithm: 'AES256', kms_key: null }]], 'Set a KMS key as the default encryption of the bucket.'],
  ['SG_OPEN_ADMIN', 'Network', 'Remote access is closed to the internet', 'high', 11, [['legacy-admin', 'ap-south-1', { port: 22, source: '0.0.0.0/0' }]], 'Remove the rule, or limit it to your VPN addresses.'],
  ['IAM_WILDCARD', 'Access', 'No role may do everything', 'high', 14, [['deploy-role', 'global', { policy: 'deploy-all', action: '*', resource: '*' }], ['web-role', 'global', { policy: 'web-access', action: 's3:*', resource: '*' }]], 'List only the actions and resources that the role uses. IAM Access Analyzer can suggest them.'],
  ['IAM_OLD_KEYS', 'Access', 'Access keys are younger than 90 days', 'medium', 3, [['user/ci-legacy', 'global', { key_age_days: 412, last_used_days: 160 }]], 'Delete the key: nobody has used it for 160 days.'],
  ['IAM_ROOT_MFA', 'Access', 'The root account uses MFA', 'critical', 1, [], ''],
  ['CLOUDTRAIL_ON', 'Logging', 'Activity is recorded in every region', 'high', 1, [], ''],
  ['CLOUDTRAIL_VALIDATION', 'Logging', 'Activity logs cannot be changed unnoticed', 'medium', 0, [['org-trail', 'ap-south-1', { log_file_validation: false }]], 'Turn on log file validation for the trail.'],
  ['RDS_ENCRYPTION', 'Databases', 'Databases are encrypted', 'high', 2, [], ''],
  ['RDS_PUBLIC', 'Databases', 'Databases are not reachable from the internet', 'critical', 2, [], ''],
  ['EBS_ENCRYPTION', 'Storage', 'New disks are encrypted by default', 'medium', 0, [['account setting', 'ap-south-1', { encryption_by_default: false }]], 'Turn on EBS encryption by default in this region.'],
]

/** framework, reference, area, our own summary, verification, automatic check key, human result, note */
export const CONTROLS: [string, string, string, string, 'automated' | 'human' | 'both', string | null, 'met' | 'not_met' | 'not_applicable' | null, string][] = [
  ['SOC2', 'CC1.4', 'People', 'Staff in security roles have the skills they need.', 'human', null, 'met', 'Training records reviewed.'],
  ['SOC2', 'CC6.1', 'Access', 'Only the right people and systems can reach protected data.', 'both', 'cloud_iam', null, ''],
  ['SOC2', 'CC6.2', 'Access', 'Accounts are created after approval and removed when someone leaves.', 'human', null, 'met', 'Checked against the HR list.'],
  ['SOC2', 'CC6.3', 'Access', 'Rights follow a person\'s role and are kept to a minimum.', 'both', 'mfa', null, ''],
  ['SOC2', 'CC6.6', 'Network', 'Outside threats are kept from entering the systems.', 'automated', 'surface', null, ''],
  ['SOC2', 'CC6.7', 'Data', 'Data is protected when it is moved.', 'automated', 'tls', null, ''],
  ['SOC2', 'CC7.1', 'Monitoring', 'New weaknesses and changes are noticed.', 'automated', 'vulns', null, ''],
  ['SOC2', 'CC7.2', 'Monitoring', 'Systems are watched for signs of an attack.', 'automated', 'logs', null, ''],
  ['SOC2', 'CC7.4', 'Incidents', 'Incidents are handled in a planned way.', 'both', 'incidents', 'met', 'Response plan tested in October.'],
  ['SOC2', 'CC8.1', 'Change', 'Changes are tested and approved before release.', 'human', null, null, ''],
  ['SOC2', 'A1.2', 'Availability', 'Backups exist and can be restored.', 'human', null, 'not_met', 'No restore test this year.'],
  ['ISO27001', '5.1', 'Organization', 'A security policy exists, is approved and is known.', 'human', null, 'met', 'Policy approved in June.'],
  ['ISO27001', '5.9', 'Organization', 'There is an up-to-date list of systems and who owns them.', 'automated', 'owners', null, ''],
  ['ISO27001', '5.24', 'Incidents', 'Roles and steps for incidents are prepared.', 'human', null, 'met', ''],
  ['ISO27001', '6.3', 'People', 'Everyone receives regular security training.', 'human', null, null, ''],
  ['ISO27001', '7.4', 'Physical', 'Premises are watched for unauthorized entry.', 'human', null, 'not_applicable', 'Shared office, covered by the landlord.'],
  ['ISO27001', '8.2', 'Technology', 'Powerful accounts are few and controlled.', 'automated', 'cloud_iam', null, ''],
  ['ISO27001', '8.5', 'Technology', 'Sign-in is protected by more than a password.', 'automated', 'mfa', null, ''],
  ['ISO27001', '8.8', 'Technology', 'Technical weaknesses are found and fixed in time.', 'automated', 'vulns', null, ''],
  ['ISO27001', '8.13', 'Technology', 'Backups are made and tested.', 'human', null, 'not_met', 'No restore test this year.'],
  ['ISO27001', '8.15', 'Technology', 'Important activity is logged and the logs are protected.', 'automated', 'trail', null, ''],
  ['ISO27001', '8.16', 'Technology', 'Unusual behaviour is noticed and looked into.', 'automated', 'logs', null, ''],
]

export const PLAYBOOKS = [
  { code: 'account-takeover', name: 'Stolen account', description: 'An outsider signed in with a real account.', steps: ['Confirm with the account owner', 'Block the account and end its sessions', 'Review what the account did', 'Remove anything it created', 'Change the password and turn on MFA', 'Write down what happened'],
    actions: [{ type: 'disable_user', title: 'Disable an account', target: 'svc-deploy', impact: 'svc-deploy is signed out everywhere. Deployments stop until you enable it again.' }, { type: 'disable_user', title: 'Disable an account', target: 'support2', impact: 'support2 is signed out everywhere. No known service uses it.' }, { type: 'block_address', title: 'Block an address', target: BAD, impact: `The firewall refuses all traffic from ${BAD} for 7 days.` }, { type: 'isolate_host', title: 'Isolate a server', target: 'web-01', impact: 'web-01 loses its network. The shop keeps running on web-02 only.' }] },
  { code: 'malware', name: 'Malicious software', description: 'A computer ran something it should not have.', steps: ['Take the computer off the network', 'Keep the evidence', 'Search for the same file elsewhere', 'Rebuild the computer', 'Change passwords used on it'],
    actions: [{ type: 'isolate_host', title: 'Isolate a computer', target: 'ws-finance-03', impact: 'The computer loses its network. Its user cannot work on it.' }] },
]

export const CLOUD_PROBLEM: Record<string, string> = {
  S3_ENCRYPTION: 'This bucket uses the default encryption instead of a key you control.', SG_OPEN_ADMIN: 'Anyone on the internet can try to sign in on port 22.', IAM_WILDCARD: 'This role may do far more than it needs. If it is stolen, so is everything it can reach.',
  IAM_OLD_KEYS: 'This access key is 412 days old.', CLOUDTRAIL_VALIDATION: 'Someone could change the activity log without anyone noticing.', EBS_ENCRYPTION: 'New disks are created without encryption.',
}
