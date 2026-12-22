import { test, expect } from '@playwright/test';
import { createIsolatedUser, loginUser, psql } from './fixtures/helpers';

// WEB-1: a tab left open as account A must never write into account B after
// the browser signs out and back in as B in another tab. The stale tab's next
// save gets a CSRF 403 (its token belongs to A's dead session); the client used
// to fetch a fresh token from the browser's current session (B's) and silently
// replay A's form into B.

test.describe('stale tab after an account switch', () => {
  test('does not write the old account\'s settings into the new one', async ({ browser }) => {
    const a = createIsolatedUser('session-switch-a');
    const b = createIsolatedUser('session-switch-b');
    // createIsolatedUser turns every macro on, Fiber included, for both.

    const { context, page: tabA } = await loginUser(browser, a.email, a.password);
    await tabA.goto('/settings');
    const fiber = tabA.getByRole('switch', { name: 'Fiber', exact: true });
    await expect(fiber).toBeVisible({ timeout: 15000 });
    await expect(fiber).toBeChecked();

    // One ordinary save first, so the tab holds a CSRF token from A's session,
    // as any tab that has been used does.
    const firstSave = tabA.waitForResponse((r) => r.url().endsWith('/settings/macros') && r.request().method() === 'POST');
    await tabA.getByRole('switch', { name: 'Sugar', exact: true }).click();
    expect((await firstSave).status()).toBe(200);
    expect(psql(`SELECT macros_enabled->>'sugar' FROM users WHERE id = ${a.id}`)).toBe('false');

    // Tab 2, same browser: sign out of A and sign in as B.
    const tabB = await context.newPage();
    const csrf1 = (await (await tabB.request.get('/api/csrf')).json()) as { token: string };
    expect((await tabB.request.post('/api/auth/logout', { headers: { 'X-CSRF-Token': csrf1.token } })).ok()).toBe(true);
    const csrf2 = (await (await tabB.request.get('/api/csrf')).json()) as { token: string };
    const loginRes = await tabB.request.post('/api/auth/login', {
      headers: { 'X-CSRF-Token': csrf2.token },
      data: { email: b.email, password: b.password },
    });
    expect(loginRes.ok()).toBe(true);
    const me = (await (await tabB.request.get('/api/me')).json()) as { user: { id: number } };
    expect(String(me.user.id)).toBe(b.id);

    // Back in the stale tab: turn Fiber off. Its old token gets a 403; the save
    // must not be replayed into B, and the tab reloads onto the account that is
    // actually signed in.
    let reloadedAt = 0;
    const reloaded = tabA.waitForEvent('load', { timeout: 15000 }).then(() => { reloadedAt = Date.now(); }, () => undefined);
    const posts: number[] = [];
    tabA.on('response', (r) => {
      if (r.url().endsWith('/settings/macros') && r.request().method() === 'POST') posts.push(r.status());
    });
    await fiber.click();
    await expect.poll(() => posts.length, { timeout: 10000 }).toBeGreaterThan(0);
    await reloaded;

    // The data first: B untouched, and A's change not applied anywhere.
    expect(psql(`SELECT macros_enabled->>'fiber' FROM users WHERE id = ${b.id}`)).toBe('true');
    expect(psql(`SELECT macros_enabled->>'fiber' FROM users WHERE id = ${a.id}`)).toBe('true');
    expect(posts).toEqual([403]);
    expect(reloadedAt, 'the stale tab reloads onto the signed-in account').toBeGreaterThan(0);

    await context.close();
  });
});
