import { test, expect, type Browser, type BrowserContext, type Page } from '@playwright/test';
import crypto from 'crypto';
import { createIsolatedUser, openAddFood, psql } from './fixtures/helpers';
import { createPasswordUser, deleteUsers, freshPage, newIdentity, signInAtIdP } from './fixtures/oidc';

// The Content-Security-Policy (internal/middleware/security.go) is exact, and a
// directive that is too tight fails no functional assertion: a blocked <style>
// just renders a toast or a drawer unstyled, a blocked image leaves a gap, and a
// blocked form redirect leaves the user on the page. This spec walks every
// route and opens each surface that depends on a policy allowance — runtime
// <style> elements (toasts, dialogs, drawers, selects, the chart), the data:
// captcha image, the two server-rendered pages with their inline <style>, and
// the SSO app-confirm form whose answer is a redirect to the Android app's
// scheme — and fails on any securitypolicyviolation the browser raises.

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
const MOBILE_VIEWPORT = { width: 390, height: 844 };

interface Violation {
  page: string;
  directive: string;
  blocked: string;
  sample: string;
}

/**
 * Records every CSP violation in the context's pages: the DOM event (which
 * carries the directive) and Chromium's console report (which also covers a
 * document that navigates away while its event is still being delivered).
 */
async function watchCSP(context: BrowserContext): Promise<Violation[]> {
  const seen: Violation[] = [];
  await context.exposeBinding('__cspViolation', ({ page }, v: Omit<Violation, 'page'>) => {
    seen.push({ page: page.url(), ...v });
  });
  await context.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      (window as unknown as { __cspViolation: (v: unknown) => void }).__cspViolation({
        directive: e.effectiveDirective,
        blocked: e.blockedURI,
        sample: e.sample,
      });
    });
  });
  context.on('console', (msg) => {
    if (/Content Security Policy/i.test(msg.text())) {
      seen.push({ page: msg.page()?.url() ?? '', directive: 'console', blocked: '', sample: msg.text() });
    }
  });
  return seen;
}

async function settle(page: Page) {
  await page.waitForLoadState('load');
  // Violations are delivered asynchronously; give the last ones time to land.
  await page.waitForTimeout(300);
}

async function login(page: Page, email: string, password: string) {
  await page.goto(`${baseURL}/login`);
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.waitForURL(/\/dashboard/, { timeout: 15000 });
}

async function signedOutContext(browser: Browser, viewport?: { width: number; height: number }) {
  const context = await browser.newContext({ storageState: { cookies: [], origins: [] }, ...(viewport ? { viewport } : {}) });
  const violations = await watchCSP(context);
  return { context, page: await context.newPage(), violations };
}

test.describe('Content-Security-Policy', () => {
  test('signed-out pages, the captcha and the API docs raise no violation', async ({ browser }) => {
    const { context, page, violations } = await signedOutContext(browser);

    for (const path of ['/', '/login', '/register', '/reset-password', '/verify-email', '/imprint', '/privacy', '/terms', '/no-such-page']) {
      await page.goto(`${baseURL}${path}`);
      await settle(page);
    }

    // The captcha is a data: SVG image.
    await page.goto(`${baseURL}/forgot-password`);
    await expect(page.locator('img[src^="data:image/svg+xml"]').first()).toBeVisible({ timeout: 10000 });
    await settle(page);

    // The zero-JS API reference styles itself with one inline <style> block;
    // a blocked block leaves the browser's default white page.
    await page.goto(`${baseURL}/api/v1/docs`);
    await expect(page.locator('h1').first()).toBeVisible();
    expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).toBe('rgb(7, 13, 26)');
    await settle(page);

    expect(violations).toEqual([]);
    await context.close();
  });

  test('signed-in pages, dialogs, selects, toasts and the chart raise no violation', async ({ browser }) => {
    const user = createIsolatedUser('csp');
    // Everything the Plan page needs to show its chart instead of the setup card.
    psql(`UPDATE users SET height_cm = 180, birth_year = 1986, sex = 'male', activity_level = 'moderate' WHERE id = ${user.id};
      DELETE FROM weight_goals WHERE user_id = ${user.id};
      INSERT INTO weight_entries (user_id, entry_date, weight) VALUES
        (${user.id}, CURRENT_DATE - 14, 92), (${user.id}, CURRENT_DATE - 7, 91), (${user.id}, CURRENT_DATE, 90);
      INSERT INTO weight_goals (user_id, start_weight, start_date, target_weight, pace_mode, rate_kg_per_week)
        VALUES (${user.id}, 92, CURRENT_DATE - 14, 80, 'rate', 0.5);`);

    const { context, page, violations } = await signedOutContext(browser);
    await login(page, user.email, user.password);
    await settle(page);

    // Radix dialog (react-remove-scroll-bar inserts a <style>), then a sonner toast.
    const dialog = await openAddFood(page);
    await dialog.locator('input[placeholder="Breakfast, snack..."]').fill('CSP toast');
    await dialog.locator('[data-testid="entry-calories"]').first().fill('100');
    await dialog.getByRole('button', { name: 'Track' }).click();
    await expect(page.getByText('CSP toast')).toBeVisible({ timeout: 10000 });
    await page.getByRole('button', { name: 'Entry actions' }).first().click();
    await page.getByRole('menuitem', { name: 'Delete entry' }).click();
    await expect(page.locator('[data-sonner-toast]').first()).toBeVisible({ timeout: 10000 });
    await settle(page);

    // The chart component writes its colour variables into a <style> element.
    await page.goto(`${baseURL}/plan`);
    await expect(page.locator('[data-chart]').first()).toBeVisible({ timeout: 15000 });
    await settle(page);

    // A Radix Select popup.
    await page.goto(`${baseURL}/settings`);
    const trigger = page.locator('button[role="combobox"]').first();
    await trigger.click();
    await expect(page.getByRole('listbox')).toBeVisible();
    await page.keyboard.press('Escape');
    await settle(page);

    for (const path of ['/account', '/delete', '/imprint']) {
      await page.goto(`${baseURL}${path}`);
      await settle(page);
    }

    expect(violations).toEqual([]);
    await context.close();

    // Below 768px the same overlay is a vaul drawer, which injects its own <style>.
    const mobile = await signedOutContext(browser, MOBILE_VIEWPORT);
    await login(mobile.page, user.email, user.password);
    await openAddFood(mobile.page);
    await settle(mobile.page);
    expect(mobile.violations).toEqual([]);
    await mobile.context.close();
  });

  test('the SSO app-confirm form may hand the sign-in to the app', async ({ browser }) => {
    // The confirm page's Continue is answered with a redirect to the Android
    // app's scheme. Browsers check form-action against that redirect, so the
    // page must allow the scheme or app sign-in dead-ends here.
    const identity = newIdentity('csp-app');
    createPasswordUser(identity, { linked: true });
    const { context, page } = await freshPage(browser);
    const violations = await watchCSP(context);
    try {
      const b64url = (n: number) => crypto.randomBytes(n).toString('base64url');
      const q = new URLSearchParams({
        client: 'android',
        purpose: 'login',
        redirect_uri: 'to.schauer.schautrack:/oidc-done',
        code_challenge: crypto.createHash('sha256').update(b64url(32)).digest('base64url'),
        code_challenge_method: 'S256',
        state: b64url(24),
      });
      await page.goto(`${baseURL}/auth/oidc/login?${q}`);
      await signInAtIdP(page, identity);
      await expect(page).toHaveURL(/\/auth\/oidc\/app-confirm$/);
      // The page's own inline <style> applies (a blocked one leaves no border).
      expect(await page.evaluate(() => getComputedStyle(document.querySelector('main')!).borderTopStyle)).toBe('solid');

      const answer = page.waitForResponse((r) => r.url().endsWith('/auth/oidc/app-confirm') && r.request().method() === 'POST');
      await page.getByTestId('oidc-app-continue').click();
      const resp = await answer;
      expect(resp.status()).toBe(302);
      expect(resp.headers()['location']).toMatch(/^to\.schauer\.schautrack:\/oidc-done\?/);
      await page.waitForTimeout(1000);

      expect(violations).toEqual([]);
    } finally {
      await context.close();
      deleteUsers(identity);
    }
  });
});
