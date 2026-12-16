import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

// Built files are served by the API under /app/ with a strict browser policy (no inline script, style or data: URL),
// so nothing may be inlined. See apps/api/nexus_api/web/spa.py.
export default defineConfig({
  base: '/app/',
  plugins: [react()],
  build: { assetsInlineLimit: 0, modulePreload: { polyfill: false }, sourcemap: false },
  test: { environment: 'jsdom', globals: true, include: ['src/**/*.test.tsx', 'src/**/*.test.ts'] },
})
