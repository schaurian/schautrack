import { describe, it, expect, beforeAll } from 'vitest';
import { gzipSync } from 'node:zlib';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, type Rollup } from 'vite';

/**
 * Size budget for the two pages people open first, /login and /dashboard.
 *
 * "Initial JS" is what the browser downloads before the page can render: the
 * entry chunk and every chunk it imports statically (Vite emits those as
 * <link rel="modulepreload">), plus the page's route chunk and its static
 * imports, which main.tsx starts loading at boot (preloadRoute). Sizes are
 * gzipped, as the Go server sends them.
 *
 * Two kinds of check, because the regressions come in two shapes:
 *
 *  - a budget per page, for slow growth;
 *  - a list of heavy modules that are loaded on demand on purpose (recharts for
 *    the plan chart, the date picker, the barcode scanner, the WebAuthn
 *    helpers, the step-up prompt, the welcome tour, the sign-in forms). One static `import` of any
 *    of them in a file the dashboard already loads puts it back on the critical
 *    path; that has happened once already (PlanCard -> PlanChart -> recharts,
 *    ~120 KB gzipped on every dashboard load), and the build stays green.
 *
 * Raise a budget only on purpose, in the PR that adds the bytes, and say why.
 *
 * Like i18nBundleSplit.test.ts, this runs the real production build in memory
 * (write: false), once for the whole file.
 */

// Gzipped bytes. Measured 2026-12-25 (vite 8.4): login 174.9 KB, dashboard
// 254.3 KB. Before the lazy-loading work: login 205 KB, dashboard 400 KB.
const BUDGET = { login: 185_000, dashboard: 264_000 };

const ON_DEMAND: { label: string; test: (id: string) => boolean; pages: ('login' | 'dashboard')[] }[] = [
  { label: 'recharts (PlanChart)', test: (id) => id.includes('/node_modules/recharts/'), pages: ['login', 'dashboard'] },
  { label: 'react-day-picker (date picker)', test: (id) => id.includes('/node_modules/react-day-picker/'), pages: ['login', 'dashboard'] },
  { label: 'quagga2 (barcode scanner)', test: (id) => id.includes('/node_modules/@ericblade/quagga2/'), pages: ['login', 'dashboard'] },
  { label: '@simplewebauthn/browser', test: (id) => id.includes('/node_modules/@simplewebauthn/'), pages: ['login', 'dashboard'] },
  { label: 'StepUpModal', test: (id) => id.endsWith('/src/components/StepUpModal.tsx'), pages: ['login', 'dashboard'] },
  { label: 'WelcomeTour', test: (id) => id.endsWith('/src/components/Onboarding/WelcomeTour.tsx'), pages: ['login', 'dashboard'] },
  { label: 'the sign-in pages', test: (id) => /\/src\/pages\/(Login|Register|ForgotPassword|ResetPassword|VerifyEmail)\//.test(id), pages: ['dashboard'] },
  { label: 'react-hook-form', test: (id) => id.includes('/node_modules/react-hook-form/'), pages: ['dashboard'] },
];

const here = dirname(fileURLToPath(import.meta.url));
const clientRoot = resolve(here, '..');

let chunks: Rollup.OutputChunk[] = [];
let html = '';
let assetNames: string[] = [];
const initial: Record<'login' | 'dashboard', Rollup.OutputChunk[]> = { login: [], dashboard: [] };

/** The given chunks plus every chunk reachable from them by static imports. */
function closure(start: Rollup.OutputChunk[]): Rollup.OutputChunk[] {
  const byName = new Map(chunks.map((c) => [c.fileName, c]));
  const seen = new Set<string>();
  const out: Rollup.OutputChunk[] = [];
  const queue = start.map((c) => c.fileName);
  while (queue.length > 0) {
    const name = queue.pop()!;
    if (seen.has(name)) continue;
    seen.add(name);
    const chunk = byName.get(name);
    if (!chunk) continue;
    out.push(chunk);
    queue.push(...chunk.imports);
  }
  return out;
}

function routeChunk(page: string): Rollup.OutputChunk {
  const c = chunks.find((x) => x.facadeModuleId?.endsWith(`/src/pages/${page}/${page}.tsx`));
  if (!c) throw new Error(`no route chunk for ${page}: is the page still lazily loaded?`);
  return c;
}

const gz = (chunks: Rollup.OutputChunk[]) => chunks.reduce((s, c) => s + gzipSync(c.code).length, 0);

beforeAll(async () => {
  // Vitest runs with NODE_ENV=test, and Vite takes the build's
  // process.env.NODE_ENV from it: React's development build would be measured.
  const nodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  let result: Awaited<ReturnType<typeof build>>;
  try {
    result = await build({
      root: clientRoot,
      mode: 'production',
      logLevel: 'silent',
      build: { write: false, sourcemap: false },
    });
  } finally {
    process.env.NODE_ENV = nodeEnv;
  }
  const outputs = (Array.isArray(result) ? result : [result]) as Rollup.RollupOutput[];
  const all = outputs.flatMap((o) => o.output);
  chunks = all.filter((o): o is Rollup.OutputChunk => o.type === 'chunk');
  const assets = all.filter((o): o is Rollup.OutputAsset => o.type === 'asset');
  assetNames = assets.map((a) => a.fileName);
  html = String(assets.find((a) => a.fileName === 'index.html')?.source ?? '');
  const entries = chunks.filter((c) => c.isEntry);
  expect(entries).toHaveLength(1);
  initial.login = closure([entries[0], routeChunk('Login')]);
  initial.dashboard = closure([entries[0], routeChunk('Dashboard')]);
}, 180_000);

describe('initial JS budget', () => {
  for (const page of ['login', 'dashboard'] as const) {
    it(`keeps /${page} under ${BUDGET[page] / 1000} KB gzipped`, () => {
      const size = gz(initial[page]);
      console.log(`/${page}: ${(size / 1000).toFixed(1)} KB gzipped initial JS in ${initial[page].length} chunks (budget ${BUDGET[page] / 1000} KB)`);
      expect(size).toBeLessThanOrEqual(BUDGET[page]);
    });
  }
});

describe('heavy modules stay off the critical path', () => {
  for (const mod of ON_DEMAND) {
    for (const page of mod.pages) {
      it(`${mod.label} is not in the initial /${page} JS`, () => {
        const hits = initial[page].flatMap((c) => c.moduleIds.filter(mod.test).map((id) => `${c.fileName}: ${id}`));
        expect(hits).toEqual([]);
        // And it still exists somewhere, so a renamed path cannot make this vacuous.
        expect(chunks.some((c) => c.moduleIds.some(mod.test)), `${mod.label} not found in any chunk`).toBe(true);
      });
    }
  }
});

describe('critical fonts are preloaded', () => {
  // Without the hint the browser finds these fonts only after the entry chunk
  // has run and rendered text, and swaps them in late (vite.config.ts,
  // preloadCriticalFonts).
  for (const weight of ['400', '600']) {
    it(`index.html preloads the Latin ${weight} cut`, () => {
      const link = new RegExp(`<link rel="preload" href="/(assets/noto-sans-latin-${weight}-normal-[\\w-]+\\.woff2)" as="font" type="font/woff2" crossorigin`);
      const m = link.exec(html);
      expect(m, html).not.toBeNull();
      expect(assetNames).toContain(m![1]);
    });
  }

  it('preloads nothing else: Latin Extended and the other weights load on demand', () => {
    expect(html.match(/rel="preload"/g)).toHaveLength(2);
  });
});
