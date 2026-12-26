import { defineConfig } from '@playwright/test'

// Runs the production console against the real services, started by scripts/run_stack.py. First: npm run build, and mvn package in aegis-one-backend/backend.
export default defineConfig({
  testDir: 'e2e-stack', timeout: 90_000, workers: 1, forbidOnly: !!process.env.CI, reporter: 'list',
  use: { baseURL: process.env.STACK_URL ?? 'http://127.0.0.1:4175', trace: 'retain-on-failure', launchOptions: process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {} },
  // STACK_URL and STACK_MAILS point the same test at an installation that already runs.
  webServer: process.env.STACK_URL ? undefined : [
    { command: 'python3 ../aegis-one-backend/scripts/run_stack.py', url: 'http://127.0.0.1:18080/api/v1/health/ready', timeout: 120_000, reuseExistingServer: !process.env.CI, env: { PORT: '18080', CONSOLE_URL: 'http://127.0.0.1:4175', STACK_DIR: '/tmp/aegis-stack' }, gracefulShutdown: { signal: 'SIGTERM', timeout: 10_000 } },
    { command: 'npx vite preview --port 4175 --host 127.0.0.1', url: 'http://127.0.0.1:4175', reuseExistingServer: !process.env.CI, env: { API_URL: 'http://127.0.0.1:18080' } },
  ],
})
