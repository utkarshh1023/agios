import { defineConfig } from '@playwright/test'

// Runs the console on sample data. No server or database is needed.
export default defineConfig({
  testDir: 'e2e', timeout: 40_000, forbidOnly: !!process.env.CI, reporter: 'list',
  use: { baseURL: 'http://127.0.0.1:4174', trace: 'retain-on-failure', launchOptions: process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {} },
  webServer: { command: 'npm run build:demo && npx vite preview --port 4174 --host 127.0.0.1', url: 'http://127.0.0.1:4174', reuseExistingServer: !process.env.CI, timeout: 120_000 },
})
