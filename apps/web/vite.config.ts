import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

// The API serves the built files under /app/ with a strict browser policy that forbids inline scripts, inline styles
// and data: URLs, so the build must never inline anything. See apps/api/nexus_api/web/spa.py.
export default defineConfig({
  base: '/app/',
  plugins: [react()],
  build: { assetsInlineLimit: 0, modulePreload: { polyfill: false }, sourcemap: false },
  test: { environment: 'jsdom', globals: true, include: ['src/**/*.test.tsx', 'src/**/*.test.ts'] },
})
