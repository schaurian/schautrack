import { test, expect } from './fixtures/auth';
import { login } from './fixtures/auth';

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

  test('no imprint, privacy or terms links or pages when logged in', async ({ page }) => {
    await login(page);
    await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
    // The footer still renders (version / GitHub link), just without legal links.
    await expect(page.locator('footer')).toBeVisible();
    for (const name of ['Imprint', 'Privacy', 'Terms']) {
      await expect(page.getByRole('link', { name, exact: true })).toHaveCount(0);
    }
    await expect(page.locator('a[href="/imprint"], a[href="/privacy"], a[href="/terms"]')).toHaveCount(0);

    // The removed paths fall through to the catch-all and land on the dashboard.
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

  test('landing page loads for unauthenticated users', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    await page.goto('/');
    // Should see landing page or redirect to login
    await expect(page.getByText(/schautrack|log in|track/i).first()).toBeVisible({ timeout: 5000 });

    await context.close();
  });
});
