import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import i18n, { i18nReady } from '@/i18n';
import { ApiError, api, clearCsrfToken, getCsrfToken, setOn401, setSessionGuard } from './client';
import { KNOWN_SERVER_ERRORS } from './serverErrors';

type Route = (init?: RequestInit) => Response;

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

/** A fetch stub that answers each url from a queue (or a fixed handler) and records every call. */
function stubFetch(routes: Record<string, Route | Route[]>) {
  const calls: { url: string; method: string; csrf: string | null; sessionUser: string | null }[] = [];
  const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input.toString();
    const headers = new Headers(init?.headers);
    calls.push({ url, method: (init?.method ?? 'GET').toUpperCase(), csrf: headers.get('X-CSRF-Token'), sessionUser: headers.get('X-Session-User') });
    const route = routes[url];
    if (!route) return Promise.reject(new Error(`unexpected fetch ${url}`));
    const handler = Array.isArray(route) ? route.shift() : route;
    if (!handler) return Promise.reject(new Error(`no response left for ${url}`));
    return Promise.resolve(handler(init));
  });
  vi.stubGlobal('fetch', fetchMock);
  return calls;
}

let csrfCounter = 0;
const csrf: Route = () => json(200, { token: `tok-${++csrfCounter}` });
const csrfFail: Route = () => json(403, { error: 'Invalid CSRF token' });

describe('CSRF retry never crosses into another account (WEB-1)', () => {
  const on401 = vi.fn();
  const onSessionChanged = vi.fn();

  beforeEach(async () => {
    on401.mockReset();
    onSessionChanged.mockReset();
    setOn401(on401);
    setSessionGuard({ currentUserId: () => 7, onSessionChanged });
    // The tab already holds a token from account 7's session, as a tab that
    // has saved something before does.
    clearCsrfToken();
    stubFetch({ '/api/csrf': csrf, '/api/me': () => json(200, { user: { id: 7 } }) });
    await getCsrfToken();
    vi.unstubAllGlobals();
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    setSessionGuard({ currentUserId: () => null });
  });

  it('does not replay the write when the session now belongs to someone else', async () => {
    const calls = stubFetch({
      '/api/csrf': csrf,
      '/settings/macros': [csrfFail, () => json(200, { ok: true })],
      '/api/me': () => json(200, { user: { id: 8 }, isAdmin: false }),
    });

    const err = await api('/settings/macros', { method: 'POST', body: '{"calorie_goal":"1800"}' }).catch((e: unknown) => e);

    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).data.sessionChanged).toBe(true);
    expect(onSessionChanged).toHaveBeenCalledTimes(1);
    // Exactly one POST: the original. The stale form never reaches account 8.
    expect(calls.filter((c) => c.url === '/settings/macros')).toHaveLength(1);
  });

  it('treats a signed-out session like any other 401 and does not retry', async () => {
    const calls = stubFetch({
      '/api/csrf': csrf,
      '/settings/macros': [csrfFail],
      '/api/me': () => json(401, { error: 'Not authenticated' }),
    });

    await expect(api('/settings/macros', { method: 'POST', body: '{}' })).rejects.toMatchObject({ status: 401 });
    expect(on401).toHaveBeenCalledTimes(1);
    expect(calls.filter((c) => c.url === '/settings/macros')).toHaveLength(1);
  });

  it('refreshes the token and retries once when the session is still ours', async () => {
    const calls = stubFetch({
      '/api/csrf': csrf,
      '/settings/macros': [csrfFail, () => json(200, { ok: true })],
      '/api/me': () => json(200, { user: { id: 7 }, isAdmin: false }),
    });

    await expect(api('/settings/macros', { method: 'POST', body: '{}' })).resolves.toEqual({ ok: true });
    const posts = calls.filter((c) => c.url === '/settings/macros');
    expect(posts).toHaveLength(2);
    expect(posts[1].csrf).not.toBe(posts[0].csrf);
    expect(onSessionChanged).not.toHaveBeenCalled();
  });

  it('sends the retry response through the normal 401 handling', async () => {
    stubFetch({
      '/api/csrf': csrf,
      '/settings/macros': [csrfFail, () => json(401, { error: 'Not authenticated' })],
      '/api/me': () => json(200, { user: { id: 7 }, isAdmin: false }),
    });

    await expect(api('/settings/macros', { method: 'POST', body: '{}' })).rejects.toMatchObject({ status: 401 });
    expect(on401).toHaveBeenCalledTimes(1);
  });

  it('does not retry when the session owner cannot be determined', async () => {
    const calls = stubFetch({
      '/api/csrf': csrf,
      '/settings/macros': [csrfFail],
      '/api/me': () => json(502, {}),
    });

    await expect(api('/settings/macros', { method: 'POST', body: '{}' })).rejects.toMatchObject({ status: 503 });
    expect(calls.filter((c) => c.url === '/settings/macros')).toHaveLength(1);
  });

  it('checks the session owner before taking a first token, so a tab that never wrote cannot write into the new account', async () => {
    // No 403 at all here: a tab with no token cached fetches one from the new
    // session, and without the check its POST would simply succeed.
    clearCsrfToken();
    const calls = stubFetch({
      '/api/csrf': csrf,
      '/settings/macros': () => json(200, { ok: true }),
      '/api/me': () => json(200, { user: { id: 8 }, isAdmin: false }),
    });

    await expect(api('/settings/macros', { method: 'POST', body: '{}' })).rejects.toMatchObject({ status: 409 });
    expect(calls.filter((c) => c.url === '/settings/macros')).toHaveLength(0);
    expect(onSessionChanged).toHaveBeenCalledTimes(1);
  });
});

describe('a wrong 2FA setup code keeps the session (WEB-8)', () => {
  const on401 = vi.fn();
  beforeEach(() => {
    on401.mockReset();
    setOn401(on401);
  });
  afterEach(() => vi.unstubAllGlobals());

  it('rejects with the error but does not sign the user out', async () => {
    stubFetch({ '/api/csrf': csrf, '/2fa/enable': () => json(401, { error: 'Invalid 2FA code.' }) });
    await expect(api('/2fa/enable', { method: 'POST', body: '{"token":"000000"}' })).rejects.toMatchObject({ status: 401 });
    expect(on401).not.toHaveBeenCalled();
  });

  it('still signs out on a 401 from an ordinary endpoint', async () => {
    stubFetch({ '/api/csrf': csrf, '/settings/macros': () => json(401, { error: 'Not authenticated' }) });
    await expect(api('/settings/macros', { method: 'POST', body: '{}' })).rejects.toMatchObject({ status: 401 });
    expect(on401).toHaveBeenCalledTimes(1);
  });

  it('signs out when the server reports a lockout', async () => {
    stubFetch({ '/api/csrf': csrf, '/2fa/enable': () => json(401, { error: 'Too many attempts.', lockout: true }) });
    await expect(api('/2fa/enable', { method: 'POST', body: '{}' })).rejects.toMatchObject({ status: 401 });
    expect(on401).toHaveBeenCalledTimes(1);
  });
});

describe('known server errors are shown in the UI language (WEB-15)', () => {
  afterEach(async () => {
    vi.unstubAllGlobals();
    await i18n.changeLanguage('en');
  });

  it('translates a known message', async () => {
    await i18nReady;
    await i18n.changeLanguage('de');
    stubFetch({ '/api/csrf': csrf, '/api/links/request': () => json(400, { error: 'You cannot link to your own account.' }) });
    await expect(api('/api/links/request', { method: 'POST', body: '{}' })).rejects.toThrow(
      'Du kannst dich nicht mit deinem eigenen Konto verknüpfen.',
    );
  });

  it('passes an unknown message through unchanged', async () => {
    await i18nReady;
    await i18n.changeLanguage('de');
    stubFetch({ '/api/x': () => json(400, { error: 'Something new.' }) });
    await expect(api('/api/x')).rejects.toThrow('Something new.');
  });

  it('has a translation, not a raw key, for every mapped message in every locale', async () => {
    await i18nReady;
    for (const lng of ['en', 'de', 'es', 'fr', 'it', 'nl', 'pl', 'pt']) {
      await i18n.changeLanguage(lng);
      for (const message of KNOWN_SERVER_ERRORS) {
        stubFetch({ '/api/x': () => json(400, { error: message }) });
        const err = (await api('/api/x').catch((e: unknown) => e)) as ApiError;
        expect(err.message, `${lng}: ${message}`).not.toMatch(/^serverErrors\./);
        expect(err.message.length, `${lng}: ${message}`).toBeGreaterThan(0);
      }
    }
  });


  // Messages added by #895 and #896; each must read as a real translation in
  // every other locale, not fall back to the server's English.
  it.each([
    'Passkey not found.',
    'Linked account not found.',
    'This passkey was refused because it may have been copied. Sign in another way and remove it in Settings.',
    'Could not enable 2FA.',
    'Could not regenerate codes.',
    'An entry needs at least a calorie value or one macro. This saved food has neither.',
    'Calories are computed from protein, carbs and fat for this entry',
  ])('translates "%s" in every locale', async (message) => {
    await i18nReady;
    for (const lng of ['de', 'es', 'fr', 'it', 'nl', 'pl', 'pt']) {
      await i18n.changeLanguage(lng);
      stubFetch({ '/api/csrf': csrf, '/api/x': () => json(400, { error: message }) });
      const err = (await api('/api/x', { method: 'POST', body: '{}' }).catch((e: unknown) => e)) as ApiError;
      expect(err.message, lng).not.toBe(message);
      expect(err.message, lng).not.toMatch(/^(serverErrors|twofa)\./);
    }
  });

  it('shows a 403 refusal (a copied passkey) without replaying the request as a CSRF retry', async () => {
    await i18nReady;
    await i18n.changeLanguage('de');
    const calls = stubFetch({
      '/api/csrf': csrf,
      '/passkeys/login/finish': [
        () => json(403, { error: 'This passkey was refused because it may have been copied. Sign in another way and remove it in Settings.' }),
        () => json(400, { error: 'No login in progress.' }),
      ],
    });
    await expect(api('/passkeys/login/finish', { method: 'POST', body: '{}' })).rejects.toMatchObject({
      status: 403,
      message: expect.stringContaining('Passkey wurde abgelehnt'),
    });
    expect(calls.filter((c) => c.url === '/passkeys/login/finish')).toHaveLength(1);
  });
});

describe('writes are bound to the account the tab shows', () => {
  const onSessionChanged = vi.fn();

  beforeEach(() => {
    onSessionChanged.mockReset();
    clearCsrfToken();
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    setSessionGuard({ currentUserId: () => null });
  });

  it("sends the tab's user id with a write", async () => {
    setSessionGuard({ currentUserId: () => 7, onSessionChanged });
    const calls = stubFetch({
      '/api/me': () => json(200, { user: { id: 7 } }),
      '/api/csrf': csrf,
      '/settings/macros': () => json(200, { ok: true }),
    });
    await api('/settings/macros', { method: 'POST', body: '{}' });
    expect(calls.find((c) => c.url === '/settings/macros')?.sessionUser).toBe('7');
  });

  it('sends no user id when the tab does not know its user', async () => {
    setSessionGuard({ currentUserId: () => null, onSessionChanged });
    const calls = stubFetch({
      '/api/csrf': csrf,
      '/api/auth/login': () => json(200, { ok: true }),
    });
    await api('/api/auth/login', { method: 'POST', body: '{}' });
    expect(calls.find((c) => c.url === '/api/auth/login')?.sessionUser).toBeNull();
  });

  it('reloads and does not retry when the server says the session changed', async () => {
    setSessionGuard({ currentUserId: () => 7, onSessionChanged });
    const calls = stubFetch({
      '/api/me': () => json(200, { user: { id: 7 } }),
      '/api/csrf': csrf,
      '/settings/macros': [
        () => json(409, { error: 'This tab is signed in as a different account.', sessionChanged: true }),
        () => json(200, { ok: true }),
      ],
    });
    const err = await api('/settings/macros', { method: 'POST', body: '{}' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(409);
    expect((err as ApiError).data.sessionChanged).toBe(true);
    expect((err as ApiError).message).toBe(i18n.t('errors.sessionChanged', { ns: 'common' }));
    expect(onSessionChanged).toHaveBeenCalledTimes(1);
    expect(calls.filter((c) => c.url === '/settings/macros')).toHaveLength(1);
  });

  it('leaves an ordinary 409 alone', async () => {
    setSessionGuard({ currentUserId: () => 7, onSessionChanged });
    stubFetch({
      '/api/me': () => json(200, { user: { id: 7 } }),
      '/api/csrf': csrf,
      '/api/links': () => json(409, { error: 'Already linked' }),
    });
    await expect(api('/api/links', { method: 'POST', body: '{}' })).rejects.toMatchObject({ status: 409 });
    expect(onSessionChanged).not.toHaveBeenCalled();
  });
});

// The first write after a reload checks /api/me before taking a CSRF token.
// Offline, that check failed and the user saw "Request failed".
describe('the session check when the server cannot be reached', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    setSessionGuard({ currentUserId: () => null });
  });

  it('says the user appears to be offline', async () => {
    await i18nReady;
    setSessionGuard({ currentUserId: () => 7, onSessionChanged: () => {} });
    clearCsrfToken();
    vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new TypeError('Failed to fetch'))));
    const err = await api('/entries', { method: 'POST', body: '{}' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).message).toBe('You appear to be offline. Check your connection and try again.');
  });
});
