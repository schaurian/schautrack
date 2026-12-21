import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { noEvalGlobalProbe } from '../vite.config';

// The barcode scanner's quagga2 build looked up the global object with
// `new Function("return this")()`, which the app's CSP (no 'unsafe-eval')
// reports as a script-src violation each time the scanner loads.

const require = createRequire(import.meta.url);
const EVAL_PROBE = /Function\(\s*["'`]return this["'`]\s*\)/;

function transform(code: string, id: string): string {
  const hook = noEvalGlobalProbe().transform as (code: string, id: string) => { code: string } | null;
  return hook(code, id)?.code ?? code;
}

describe('no-eval-global-probe', () => {
  it("strips every eval probe from quagga2's browser build", () => {
    const id = require.resolve('@ericblade/quagga2/dist/quagga.min.js');
    const code = readFileSync(id, 'utf8');
    // Still there upstream, or this test proves nothing.
    expect(code).toMatch(EVAL_PROBE);
    expect(transform(code, id)).not.toMatch(EVAL_PROBE);
  });

  it('rewrites both spellings to globalThis and leaves app code alone', () => {
    const src = 'a=Function("return this")();b=new Function(\'return this\')();';
    expect(transform(src, '/x/node_modules/y/index.js')).toBe('a=globalThis;b=globalThis;');
    expect(transform(src, '/x/src/app.ts')).toBe(src);
  });
});
