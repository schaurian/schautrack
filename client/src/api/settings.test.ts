import { afterEach, describe, expect, it, vi } from 'vitest';

// The export is saved compact, as the server wrote it: the server holds the
// file to the size the import accepts, and re-indenting it here could double
// it past that limit.

vi.mock('./client', () => ({
  api: vi.fn().mockResolvedValue({ version: 2, user: { weight_unit: 'kg' }, entries: [{ date: '2026-01-01', amount: 0 }] }),
}));

import { exportData } from './settings';

describe('exportData', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('saves the file compact, exactly as the server wrote it', async () => {
    let saved = '';
    vi.stubGlobal(
      'Blob',
      class {
        constructor(parts: string[]) {
          saved = parts.join('');
        }
      },
    );
    const anchor = { href: '', download: '', click: vi.fn(), remove: vi.fn() };
    vi.stubGlobal('document', { createElement: () => anchor, body: { appendChild: vi.fn() } });
    vi.stubGlobal('URL', { createObjectURL: () => 'blob:export', revokeObjectURL: vi.fn() });

    await exportData();

    expect(saved).toBe('{"version":2,"user":{"weight_unit":"kg"},"entries":[{"date":"2026-01-01","amount":0}]}');
    expect(anchor.click).toHaveBeenCalled();
  });
});
