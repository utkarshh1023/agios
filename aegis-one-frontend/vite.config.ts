import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

const api = process.env.API_URL ?? 'http://127.0.0.1:8080'

export default defineConfig({
  base: process.env.BASE_PATH ?? '/',
  plugins: [react(), tailwindcss()],
  // Fonts stay as files, so the Content-Security-Policy never needs data: sources for them.
  build: { assetsInlineLimit: 0, chunkSizeWarningLimit: 700 },
  server: { proxy: { '/api': { target: api, ws: true } } },
  test: { environment: 'jsdom', setupFiles: './src/tests/setup.ts', include: ['src/**/*.test.{ts,tsx}'], env: { VITE_DEMO: 'true' } },
})
