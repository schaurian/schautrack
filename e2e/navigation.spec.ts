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

  // The authenticated shell has no footer; the legal links live in the guest
  // footer (and in Settings → Help & about).
  test('footer links work', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();
    await page.goto('/');
    const footer = page.locator('footer');

    await footer.getByRole('link', { name: 'Privacy' }).click();
    await expect(page).toHaveURL(/\/privacy/, { timeout: 5000 });
    await page.goBack();

    await page.locator('footer').getByRole('link', { name: 'Terms' }).click();
    await expect(page).toHaveURL(/\/terms/, { timeout: 5000 });
    await context.close();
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
