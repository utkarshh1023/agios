import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'
import { createHmac } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'

const PASSWORD = 'correct horse battery', MAILS = process.env.STACK_MAILS ?? '/tmp/aegis-stack/mail'
function code(secret: string, step = Math.floor(Date.now() / 30_000)): string {
  const bits = [...secret.replace(/\s/g, '')].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('')
  const key = Buffer.from(bits.match(/.{8}/g)?.map((b) => parseInt(b, 2)) ?? []), counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(step))
  const h = createHmac('sha1', key).update(counter).digest(), at = (h[19] ?? 0) & 15
  return String((h.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}
/** A code works once, so a second use has to wait for the next one. */
async function freshCode(page: Page, secret: string, used: string) {
  await expect.poll(() => code(secret), { timeout: 35_000 }).not.toBe(used)
  void page
  return code(secret)
}
async function mail(to: string, about: RegExp): Promise<string> {
  let link = ''
  await expect.poll(() => {
    for (const f of readdirSync(MAILS).filter((x) => x.includes(to)).sort().reverse()) {
      const text = readFileSync(`${MAILS}/${f}`, 'utf8').replace(/=\r?\n/g, '').replace(/=3D/g, '=')
      if (about.test(text)) { link = /https?:\/\/[^/\s]+(\/\S+)/.exec(text)?.[1] ?? ''; return true }
    }
    return false
  }, { timeout: 15_000 }).toBe(true)
  return link
}
const line = (at: number, text: string) => { const d = new Date(at), two = (n: number) => String(n).padStart(2, '0'); return `${['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getUTCMonth()]} ${two(d.getUTCDate())} ${two(d.getUTCHours())}:${two(d.getUTCMinutes())}:${two(d.getUTCSeconds())} web-01 ${text}` }

test('a company signs up, connects its logs, notices a break-in and handles it', async ({ page, request, browser }) => {
  test.setTimeout(240_000)
  const errors: string[] = []
  page.on('pageerror', (e) => errors.push(e.message))
  const email = `asha${Date.now()}@example.com`

  await page.goto('/register')
  await page.getByLabel('Your name').fill('Asha Rao')
  await page.getByLabel('Organization').fill('Kestrel Test')
  await page.getByLabel('Work email').fill(email)
  await page.getByLabel('Password').fill(PASSWORD)
  await page.getByRole('button', { name: 'Create account' }).click()
  await expect(page.getByRole('heading', { name: 'Check your mail' })).toBeVisible()
  await page.goto(await mail(email, /verify-email/))
  await page.getByRole('button', { name: 'Confirm' }).click()
  await page.getByRole('link', { name: 'Go to sign-in' }).click()
  await page.getByLabel('Email').fill(email)
  await page.getByLabel('Password').fill(PASSWORD)
  await page.getByRole('button', { name: 'Sign in' }).click()

  // An owner gets nowhere without two-step sign-in.
  await expect(page.getByRole('heading', { name: 'Protect your account' })).toBeVisible()
  await page.getByLabel('Your password').fill(PASSWORD)
  await page.getByRole('button', { name: 'Set up two-step sign-in' }).click()
  await expect(page.getByRole('img', { name: /authenticator/ })).toBeVisible()
  const secret = /[A-Z2-7]{32}/.exec(await page.locator('main').innerText())?.[0] ?? ''
  expect(secret).toHaveLength(32)
  let used = code(secret)
  await page.getByLabel('Code that the app shows').fill(used)
  await page.getByRole('button', { name: 'Turn on' }).click()
  await expect(page.getByRole('list', { name: 'Recovery codes' }).getByRole('listitem')).toHaveCount(10)
  await page.getByRole('button', { name: 'I have saved them' }).click()
  await expect(page.getByRole('heading', { level: 1 })).toHaveText("Let's set up your security view.")
  await expect(page.getByText('Sample data')).toHaveCount(0)

  await page.reload() // the session survives, from the cookie
  await expect(page.getByRole('heading', { level: 1 })).toHaveText("Let's set up your security view.")

  await page.getByRole('link', { name: /Add your first system/ }).click()
  await page.getByRole('button', { name: 'Add a system' }).first().click()
  await page.getByLabel('Name').fill('web-01')
  await page.getByLabel('Type').last().selectOption('server')
  await page.getByRole('dialog').getByRole('button', { name: 'Add' }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'web-01' })).toBeVisible()
  await page.getByRole('button', { name: 'Add a list' }).click()
  await page.getByLabel(/paste Python/).fill('django==4.2.1\nrequests==2.31.0')
  await page.getByRole('dialog').getByRole('button', { name: 'Save' }).click()
  await expect(page.getByText('2 packages')).toBeVisible()

  await page.goto('/settings/sources')
  await page.getByRole('button', { name: 'Add a source' }).first().click()
  await page.getByLabel('Name').fill('Linux servers')
  await page.getByRole('button', { name: 'Create key' }).click()
  await expect(page.getByText('Copy it now')).toBeVisible()
  const key = /aeg_[0-9a-f]{32}_[\w-]+/.exec(await page.getByRole('dialog').innerText())?.[0] ?? ''
  await page.getByRole('button', { name: 'I have copied it' }).click()

  // The page stays open while the attack happens, and fills by itself.
  await page.goto('/threats')
  await expect(page.getByText('Loading', { exact: true })).toHaveCount(0)
  await page.waitForTimeout(1000) // the live connection opens
  const start = Date.now() - 240_000
  const records = [...Array.from({ length: 12 }, (_, i) => line(start + i * 1000, `sshd[8]: Failed password for deploy from 203.0.113.50 port ${5000 + i} ssh2`)), line(start + 20_000, 'sshd[8]: Accepted password for deploy from 203.0.113.50 port 5099 ssh2'), line(start + 40_000, "usermod[9]: add 'support2' to group 'sudo'")]
  expect((await request.post('/api/v1/ingest/linux', { headers: { 'X-API-Key': key }, data: { records } })).status()).toBe(202)
  await expect(page.getByRole('link', { name: /Sign-in succeeded after failures: deploy/ })).toBeVisible({ timeout: 20_000 })

  await page.getByRole('link', { name: 'Incident Response' }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'Incident Response' })).toBeVisible()
  await page.getByRole('link', { name: /Related activity on web-01/ }).click()
  await page.getByRole('button', { name: /Propose.*support2/ }).click()
  await page.getByRole('button', { name: 'Approve' }).click()
  used = await freshCode(page, secret, used)
  await page.getByLabel(/authenticator app/).fill(used)
  await page.getByRole('button', { name: 'Approve' }).click()
  await expect(page.getByText(/Approved by Asha Rao. Now do it/)).toBeVisible()
  await page.getByLabel('What did you do?').fill('Removed with userdel.')
  await page.getByRole('button', { name: 'It is done' }).click()
  await expect(page.getByText(/Done by Asha Rao: Removed with userdel/)).toBeVisible()
  await page.getByLabel('Evidence file').setInputFiles({ name: 'auth.log', mimeType: 'text/plain', buffer: Buffer.from(records.join('\n')) })
  const file = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Download auth.log' }).click()
  expect(readFileSync(await (await file).path(), 'utf8')).toBe(records.join('\n'))

  await page.goto('/analyst')
  await page.getByRole('button', { name: 'What should my security team fix first?' }).click()
  await expect(page.getByRole('link', { name: 'INC-1' }).first()).toBeVisible()
  await page.goto('/reports')
  await page.getByRole('button', { name: 'Create Incidents' }).click()
  const pdf = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Download PDF' }).click()
  expect(readFileSync(await (await pdf).path()).subarray(0, 5).toString()).toBe('%PDF-')

  // A colleague with less rights, in another browser.
  await page.goto('/settings/members')
  await page.getByRole('button', { name: 'Invite someone' }).click()
  await page.getByLabel('Email').fill(`v${email}`)
  await page.getByRole('dialog').getByLabel('Role').selectOption('VIEWER')
  await page.getByRole('button', { name: 'Invite', exact: true }).click()
  const other = await (await browser.newContext()).newPage()
  await other.goto(`${new URL(page.url()).origin}${await mail(`v${email}`, /invitation/)}`)
  await other.getByLabel('Your name').fill('Vik Shah')
  await other.getByLabel('New password').fill(PASSWORD)
  await other.getByRole('button', { name: 'Join' }).click()
  await other.getByRole('link', { name: 'Go to sign-in' }).click()
  await other.getByLabel('Email').fill(`v${email}`)
  await other.getByLabel('Password').fill(PASSWORD)
  await other.getByRole('button', { name: 'Sign in' }).click()
  await other.getByRole('link', { name: 'Incident Response' }).click()
  await expect(other.getByRole('heading', { level: 1, name: 'Incident Response' })).toBeVisible()
  await other.getByRole('link', { name: /Related activity/ }).click()
  await expect(other.getByRole('heading', { level: 1, name: /INC-1/ })).toBeVisible()
  await expect(other.getByRole('button', { name: 'Resolve' })).toHaveCount(0)

  await page.goto('/settings/audit')
  await page.getByRole('button', { name: 'Check for changes' }).click()
  await expect(page.getByText(/Checked: all \d+ entries are unchanged/)).toBeVisible()

  for (const path of ['/', '/threats', '/threats/events', '/threats/rules', '/attack-surface', '/attack-surface/domains', '/vulnerabilities', '/attack-paths', '/analyst', '/cloud', '/incidents', '/compliance', '/reports', '/settings', '/settings/score', '/settings/sources', '/settings/account']) {
    await page.goto(path)
    await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible()
    await expect(page.getByText('Loading', { exact: true })).toHaveCount(0)
    await expect.soft(page.getByRole('alert'), path).toHaveCount(0)
    await expect.soft(page.getByText('ran into a problem'), path).toHaveCount(0)
    const { violations } = await new AxeBuilder({ page: page as never }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
    expect.soft(violations.map((v) => `${path} ${v.id}: ${v.nodes.map((n) => n.target.join(' ')).slice(0, 3).join(' | ')}`)).toEqual([])
  }
  await page.getByRole('button', { name: 'Your profile' }).click()
  await page.getByRole('menuitem', { name: 'Sign out' }).click()
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  await page.reload()
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  expect(errors).toEqual([])
})
