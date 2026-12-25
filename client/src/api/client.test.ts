import { afterEach, describe, expect, it, vi } from 'vitest';
import i18n, { i18nReady } from '@/i18n';
import { api } from './client';

// A failure with no JSON error body (a proxy's HTML 502, an empty 500) used to
// surface the client's own English fallback in a toast whatever the language.

function stubFetch(status: number) {
  vi.stubGlobal(
    'fetch',
    // eslint-disable-next-line @typescript-eslint/require-await -- async without await is the plainest way for this mock to satisfy fetch's Promise<Response> contract
    vi.fn(async () => new Response('<html>Bad Gateway</html>', { status, headers: { 'Content-Type': 'text/html' } })),
  );
}

describe('api() fallback error message', () => {
  afterEach(async () => {
    vi.unstubAllGlobals();
    await i18n.changeLanguage('en');
  });

  it('is translated when the server sends no error body', async () => {
    await i18nReady;
    await i18n.changeLanguage('de');
    stubFetch(502);
    await expect(api('/api/anything')).rejects.toThrow('Anfrage fehlgeschlagen');
  });

  it('prefers the server message when there is one', async () => {
    await i18nReady;
    await i18n.changeLanguage('de');
    vi.stubGlobal(
      'fetch',
      // eslint-disable-next-line @typescript-eslint/require-await -- see above
      vi.fn(async () => new Response(JSON.stringify({ error: 'Invalid date' }), { status: 400, headers: { 'Content-Type': 'application/json' } })),
    );
    await expect(api('/api/anything')).rejects.toThrow('Invalid date');
  });
});

// fetch() rejects with a bare TypeError ("Failed to fetch") when the server
// cannot be reached; that text went straight into the toast.
describe('api() when the server cannot be reached', () => {
  afterEach(async () => {
    vi.unstubAllGlobals();
    await i18n.changeLanguage('en');
  });

  it('says the user appears to be offline instead of "Failed to fetch"', async () => {
    await i18nReady;
    vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new TypeError('Failed to fetch'))));
    await expect(api('/api/anything')).rejects.toThrow('You appear to be offline. Check your connection and try again.');
  });

  it('says so on a write too, before any CSRF token is cached', async () => {
    await i18nReady;
    vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new TypeError('Failed to fetch'))));
    await expect(api('/entries', { method: 'POST', body: '{}' })).rejects.toThrow(/appear to be offline/);
  });

  it('lets an abort through unchanged', async () => {
    await i18nReady;
    vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new DOMException('aborted', 'AbortError'))));
    await expect(api('/api/anything')).rejects.toMatchObject({ name: 'AbortError' });
  });
});
