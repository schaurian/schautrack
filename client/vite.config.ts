/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import path from 'path';
import type { Plugin } from 'vite';

/**
 * Bundled UMD builds (quagga2's dist, decimal.js-light) find the global object
 * with `Function("return this")()`. Under the app's CSP (no 'unsafe-eval') that
 * is a `script-src` violation in the console every time the barcode scanner
 * loads — caught and harmless, but noise that buries real CSP reports. Every
 * browser the app supports has `globalThis`, so the probe becomes that.
 */
export const GLOBAL_THIS_PROBE = /(?:new\s+)?Function\(\s*(["'`])return this\1\s*\)\(\)/g;
export function noEvalGlobalProbe(): Plugin {
  return {
    name: 'no-eval-global-probe',
    enforce: 'pre',
    transform(code, id) {
      if (!id.includes('node_modules') || !code.includes('return this')) return null;
      GLOBAL_THIS_PROBE.lastIndex = 0;
      if (!GLOBAL_THIS_PROBE.test(code)) return null;
      return { code: code.replace(GLOBAL_THIS_PROBE, 'globalThis'), map: null };
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), noEvalGlobalProbe()],
  resolve: {
    alias: {
      '@': path.resolve(import.meta.dirname, 'src'),
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://localhost:3000',
      '/events': {
        target: 'http://localhost:3000',
        // SSE needs no timeout
        timeout: 0,
      },
      '/entries': 'http://localhost:3000',
      '/weight': 'http://localhost:3000',
      '/links': 'http://localhost:3000',
      '/settings/export': 'http://localhost:3000',
      '/settings/import': 'http://localhost:3000',
      '/settings/macros': 'http://localhost:3000',
      '/settings/preferences': 'http://localhost:3000',
      '/settings/ai': 'http://localhost:3000',
      '/settings/password': 'http://localhost:3000',
      '/settings/link': 'http://localhost:3000',
      '/settings/email': 'http://localhost:3000',
      '/2fa': 'http://localhost:3000',
      '/admin': 'http://localhost:3000',
      '/delete': 'http://localhost:3000',
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
  },
  test: {
    // Two projects rather than one jsdom environment for everything, so the
    // original intent here survives: pure logic needs no DOM, and paying for
    // one on every `*.test.ts` would make the fast suite slow to no purpose.
    // The split is by file extension, which needs no per-file opt-in — a
    // component test is a .tsx, a logic test is a .ts.
    projects: [
      {
        extends: true,
        test: {
          name: 'logic',
          // Pure logic modules under src/lib need no DOM; keep the runner lean.
          environment: 'node',
          // tests/ holds build/dependency-boundary tests that read the lockfile
          // and node_modules via node builtins. They live outside src so
          // `tsc -b` (which includes only src and has no @types/node) stays
          // clean.
          include: ['src/**/*.test.ts', 'tests/**/*.test.ts'],
        },
      },
      {
        extends: true,
        test: {
          name: 'components',
          environment: 'jsdom',
          include: ['src/**/*.test.tsx'],
          setupFiles: ['./src/test/setup.ts'],
          // Testing Library's auto-cleanup relies on the global afterEach.
          globals: true,
        },
      },
    ],
  },
});
