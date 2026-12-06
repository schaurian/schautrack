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

  test('landing page loads for unauthenticated users', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    await page.goto('/');
    // Should see landing page or redirect to login
    await expect(page.getByText(/schautrack|log in|track/i).first()).toBeVisible({ timeout: 5000 });

    await context.close();
  });
});
