import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { beforeEach, expect, it } from 'vitest'
import App from '../App'
import { ToastProvider } from '../components/ui'
import { handle, resetDemo } from '../demo/server'
import { SessionProvider } from '../lib/session'

beforeEach(resetDemo)
const show = (path: string) => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter initialEntries={[path]}><ToastProvider><SessionProvider><App /></SessionProvider></ToastProvider></MemoryRouter></QueryClientProvider>)

it.each([['/', /critical incident needs attention/], ['/threats', 'Threat Monitoring'], ['/threats/alt-1', /Sign-in succeeded after failures/], ['/threats/events', 'Threat Monitoring'], ['/threats/rules', 'Threat Monitoring'], ['/attack-surface', 'Attack Surface'], ['/attack-surface/shop', 'shop.kestrelfoods.example'], ['/attack-surface/domains', 'Attack Surface'], ['/vulnerabilities', 'Vulnerabilities'], ['/vulnerabilities/fnd-1', /Log4Shell/], ['/attack-paths', 'Attack Path Analysis'], ['/analyst', 'What do you want to know?'], ['/cloud', 'Cloud Security'], ['/incidents', 'Incident Response'], ['/incidents/inc-12', /INC-12/], ['/compliance', 'Compliance'], ['/reports', 'Reports'], ['/reports/rep-1', 'Executive summary'], ['/docs', 'Documentation']])('opens %s', async (path, title) => {
  show(path)
  expect(await screen.findByRole('heading', { level: 1, name: title }, { timeout: 8000 })).toBeInTheDocument()
  expect(screen.getByText('Sample data. Nothing here is real.')).toBeInTheDocument()
  await waitFor(() => expect(screen.queryByText('Loading')).not.toBeInTheDocument(), { timeout: 5000 })
  expect(screen.queryByRole('alert')).not.toBeInTheDocument()
})

it('approves a response with a code', async () => {
  const user = userEvent.setup()
  show('/incidents/inc-12')
  await user.click(await screen.findByRole('button', { name: 'Approve' }, { timeout: 5000 }))
  await user.type(screen.getByLabelText(/authenticator app/), '123456')
  await user.click(screen.getByRole('button', { name: 'Approve' }))
  expect(await screen.findByText(/Approved by Asha Rao. Now do it/)).toBeInTheDocument()
  await user.click(screen.getByRole('button', { name: 'It is done' }))
  expect(await screen.findByText(/Done by Asha Rao/)).toBeInTheDocument()
  expect(screen.queryByText('Waiting for a decision')).not.toBeInTheDocument()
})

it('asks for a reason before accepting a risk', async () => {
  const user = userEvent.setup()
  show('/vulnerabilities/fnd-1')
  await user.click(await screen.findByRole('button', { name: 'Accept the risk' }, { timeout: 5000 }))
  const dialog = await screen.findByRole('dialog')
  await user.type(within(dialog).getByRole('textbox'), 'Server is switched off next week.')
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  expect(await screen.findByText('Server is switched off next week.')).toBeInTheDocument()
})

it('hides what a viewer cannot do', async () => {
  await handle('POST', '/demo/role', {}, { role: 'VIEWER' })
  show('/incidents/inc-12')
  await screen.findByRole('heading', { level: 1, name: /INC-12/ }, { timeout: 5000 })
  for (const name of ['Approve', 'Resolve', 'Mark as contained', 'Add a file', 'Add note']) expect(screen.queryByRole('button', { name })).not.toBeInTheDocument()
  expect(screen.queryByRole('link', { name: 'AI Security Analyst' })).not.toBeInTheDocument()
})

it('guides a new, empty organization', async () => {
  await handle('POST', '/auth/switch-organization', {}, { organization_id: 'labs' })
  show('/')
  expect(await screen.findByRole('heading', { name: "Let's set up your security view." }, { timeout: 5000 })).toBeInTheDocument()
  expect(screen.getByText('Add your first system')).toBeInTheDocument()
  expect(screen.getByRole('img', { name: 'No score yet' })).toBeInTheDocument()
})

it('saves quiet hours and refuses an empty day', async () => {
  show('/attack-surface/domains')
  fireEvent.click(await screen.findByRole('switch', { name: 'Pause checks every day' }, { timeout: 5000 }))
  fireEvent.change(screen.getByLabelText('Until'), { target: { value: '8' } })
  fireEvent.click(screen.getByRole('button', { name: 'Save' }))
  expect(await screen.findByText(/Start and end must differ/)).toBeInTheDocument()
  fireEvent.change(screen.getByLabelText('Until'), { target: { value: '18' } })
  fireEvent.click(screen.getByRole('button', { name: 'Save' }))
  expect(await screen.findByText(/No check starts in this time\.$/)).toBeInTheDocument()
  expect(await handle('GET', '/scan-quiet-hours', {}, {})).toMatchObject({ enabled: true, start_hour: 8, end_hour: 18 })
})
