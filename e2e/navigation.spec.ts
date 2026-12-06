import { test, expect } from './fixtures/auth';
import { login } from './fixtures/auth';
import { detectAdminEmail, loginUser } from './fixtures/helpers';

test.describe('Navigation', () => {
  test('nav links work when logged in', async ({ page }) => {
    await login(page);

    // Click Settings (sidebar)
    await page.getByRole('link', { name: 'Settings' }).click();
    await expect(page).toHaveURL(/\/settings/, { timeout: 5000 });

    // Click Today (sidebar — the redesign renamed the Dashboard nav item)
    await page.getByRole('link', { name: 'Today' }).click();
    await expect(page).toHaveURL(/\/dashboard/, { timeout: 5000 });
  });

  // The app has no imprint, privacy or terms pages: nothing links to them,
  // logged out (guest footer, register) or in (Settings → Help & about).
  test('no links to the removed legal pages', async ({ browser }) => {
    const legal = 'a[href="/imprint"], a[href="/privacy"], a[href="/terms"]';
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();
    for (const path of ['/', '/login', '/register']) {
      await page.goto(path);
      await expect(page.locator('footer')).toBeVisible();
      await expect(page.locator(legal)).toHaveCount(0);
    }
    await context.close();

    const { context: authed, page: settings } = await loginUser(browser, 'test@test.com', 'test1234test');
    await settings.goto('/settings#help');
    await expect(settings.getByRole('heading', { level: 1, name: 'Settings' })).toBeVisible();
    await expect(settings.locator(legal)).toHaveCount(0);
    await authed.close();
  });

  // Same four destinations in the same order on every phone, admins included:
  // Admin is a row in Account, never a fifth tab.
  for (const who of ['user', 'admin'] as const) {
    test(`bottom nav order for ${who === 'admin' ? 'an admin' : 'a user'}`, async ({ browser }) => {
      const { context, page } = who === 'admin'
        ? await loginUser(browser, detectAdminEmail(), 'admin1234test', { viewport: { width: 390, height: 844 } })
        : await loginUser(browser, 'test@test.com', 'test1234test', { viewport: { width: 390, height: 844 } });
      await page.goto('/dashboard');
      // CSS, not role, queries: a welcome tour dialog would aria-hide the nav.
      const links = page.locator('[data-testid="bottom-nav"] a');
      await expect(links.first()).toBeVisible({ timeout: 15000 });
      expect(await links.allTextContents()).toEqual(['Today', 'Plan', 'Settings', 'Account']);
      await context.close();
    });
  }

  test('removed legal paths send a logged-in user to the dashboard', async ({ page }) => {
    await login(page);
    for (const path of ['/imprint', '/privacy', '/terms']) {
      await page.goto(path);
      await expect(page).toHaveURL(/\/dashboard$/, { timeout: 5000 });
      await expect(page.getByRole('heading', { name: /^(Imprint|Privacy Policy|Terms of Service)$/ })).toHaveCount(0);
    }
  });

  test('legal paths send guests to login and serve no imprint SVG', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    for (const path of ['/imprint', '/privacy', '/terms']) {
      await page.goto(path);
      await expect(page).toHaveURL(/\/login$/, { timeout: 5000 });
      await expect(page.getByRole('heading', { name: /^(Imprint|Privacy Policy|Terms of Service)$/ })).toHaveCount(0);
    }

    for (const path of ['/imprint/address.svg', '/imprint/email.svg']) {
      const res = await page.request.get(path);
      expect(res.headers()['content-type'] ?? '').not.toContain('image/svg+xml');
      expect(await res.text()).not.toContain('<svg');
    }

    await context.close();
  });

  test('/ redirects unauthenticated users to login', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    await page.goto('/');
    await expect(page).toHaveURL(/\/login$/, { timeout: 5000 });

    await context.close();
  });
});
