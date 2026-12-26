import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'

const PAGES = ['/', '/threats', '/threats/alt-1', '/threats/alt-8', '/threats/events', '/threats/rules', '/attack-surface', '/attack-surface/shop', '/attack-surface/domains', '/vulnerabilities', '/vulnerabilities/fnd-1', '/attack-paths', '/analyst', '/cloud', '/incidents', '/incidents/inc-12', '/compliance', '/reports', '/reports/rep-1', '/settings', '/settings/members', '/settings/score', '/settings/sources', '/settings/audit', '/settings/account', '/docs']
async function open(page: Page, path: string) {
  await page.goto(path)
  await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible()
  await expect(page.getByText('Loading', { exact: true })).toHaveCount(0)
}

for (const theme of ['dark', 'light'] as const)
  test(`every page is accessible, ${theme} theme`, async ({ page }) => {
    test.setTimeout(180_000)
    await page.addInitScript((t) => localStorage.setItem('aegis-theme', t), theme)
    await page.emulateMedia({ reducedMotion: 'reduce' })
    for (const path of PAGES) {
      await open(page, path)
      const { violations } = await new AxeBuilder({ page: page as never }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
      expect.soft(violations.map((v) => `${path} ${v.id}: ${v.nodes.map((n) => n.target.join(' ')).slice(0, 3).join(' | ')}`)).toEqual([])
    }
  })

test('no page is wider than a phone or a tablet, and none logs an error', async ({ page }) => {
  test.setTimeout(180_000)
  const errors: string[] = []
  page.on('pageerror', (e) => errors.push(e.message))
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()))
  for (const width of [360, 820]) {
    await page.setViewportSize({ width, height: 800 })
    for (const path of PAGES) { await open(page, path); expect.soft(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), `${path} at ${width}`).toBeLessThanOrEqual(0) }
  }
  expect(errors).toEqual([])
})

test('from the overview to a solved incident, and the score follows', async ({ page }) => {
  await open(page, '/')
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('1 critical incident needs attention now.')
  await page.getByRole('link', { name: /Decide: disable an account/ }).click()
  await page.getByRole('button', { name: 'Approve' }).click()
  await page.getByLabel(/authenticator app/).fill('123456')
  await page.getByRole('button', { name: 'Approve' }).click()
  await page.getByRole('button', { name: 'It is done' }).click()
  await expect(page.getByText('Approved: disable an account (support2).')).toBeVisible()
  await page.getByRole('button', { name: 'Resolve', exact: true }).click()
  await page.getByLabel('What solved it?').fill('web-01 rebuilt, passwords changed.')
  await page.getByRole('dialog').getByRole('button', { name: 'Resolve' }).click()
  await expect(page.getByText('Solved:')).toBeVisible()
  await page.getByRole('link', { name: 'Overview' }).click()
  await expect(page.getByRole('heading', { level: 1 })).not.toHaveText(/critical incident/)
  await expect(page.getByText('Held at 59')).toHaveCount(0)
})

test('search opens with the keyboard and finds a system', async ({ page }) => {
  await open(page, '/')
  await page.keyboard.press('Control+k')
  await page.getByRole('combobox').fill('db-01')
  await expect(page.getByRole('option', { name: /db-01/ }).first()).toBeVisible()
  await page.keyboard.press('Enter')
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/db-01/)
})

test('switching organization shows nothing of the other one', async ({ page }) => {
  await open(page, '/attack-surface')
  await expect(page.getByText('web-01')).toBeVisible()
  await page.getByRole('button', { name: 'Switch organization' }).click()
  await page.getByRole('menuitem', { name: /Kestrel Labs/ }).click()
  await expect(page.getByText('No systems yet')).toBeVisible()
  await expect(page.getByText('web-01')).toHaveCount(0)
})

test('reports download as a PDF and lists as CSV', async ({ page }) => {
  await open(page, '/reports')
  await page.getByRole('button', { name: 'Create Vulnerabilities' }).click()
  const pdf = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Download PDF' }).click()
  expect((await pdf).suggestedFilename()).toBe('aegis-vulnerability-report.pdf')
  await open(page, '/vulnerabilities')
  const csv = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Export CSV' }).click()
  expect((await csv).suggestedFilename()).toBe('aegis-vulnerabilities-sample.csv')
})

test('the analyst answers with sources that open', async ({ page }) => {
  await open(page, '/analyst')
  await page.getByRole('button', { name: 'Explain Log4Shell' }).click()
  await expect(page.getByText('Confirmed').first()).toBeVisible()
  await page.getByRole('link', { name: /CVE-2021-44228 on web-01/ }).first().click()
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/Log4Shell/)
})
