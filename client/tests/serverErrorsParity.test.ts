import { describe, expect, it } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { KNOWN_SERVER_ERRORS } from '../src/api/serverErrors';

// src/api/serverErrors.ts translates server error messages by their exact
// English text. Other changes reword handler strings, and a mapped message that
// no longer exists server-side silently stops being translated. This keeps the
// two in step: every mapped message must still be a string literal in a handler.
describe('server error translations', () => {
  it('maps only messages the server still sends', () => {
    const dir = resolve(dirname(fileURLToPath(import.meta.url)), '../../internal/handler');
    const source = readdirSync(dir)
      .filter((f) => f.endsWith('.go') && !f.endsWith('_test.go'))
      .map((f) => readFileSync(join(dir, f), 'utf8'))
      .join('\n');
    const missing = KNOWN_SERVER_ERRORS.filter((m) => !source.includes(`"${m}"`));
    expect(missing).toEqual([]);
  });
});
