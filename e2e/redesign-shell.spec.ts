import { test, expect, type Browser } from '@playwright/test';
import { createIsolatedUser, detectAdminEmail, loginUser, psql } from './fixtures/helpers';

// The redesigned shell: light and dark themes with a pre-paint that
// follows the OS unless the user chose, a 404 route, phone Back closing an
// overlay instead of leaving the page, and no Admin tab on phones.

const guest = (browser: Browser, colorScheme: 'light' | 'dark') =>
  browser.newContext({ storageState: { cookies: [], origins: [] }, colorScheme });

test.describe('Redesign shell', () => {
  test('(1) follows the OS colour scheme: white in light, dark grey (never black) in dark', async ({ browser }) => {
    for (const [scheme, bg, dark] of [['dark', 'rgb(26, 26, 26)', true], ['light', 'rgb(255, 255, 255)', false]] as const) {
      const context = await guest(browser, scheme);
      const page = await context.newPage();
      await page.goto('/');
      await expect(page.locator('html')).toHaveClass(dark ? /\bdark\b/ : /^(?!.*\bdark\b).*$/);
      expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).toBe(bg);
      if (dark) {
        // One variable drives the dark surfaces: change it and the page follows.
        await page.evaluate(() => document.documentElement.style.setProperty('--dark-base', '#2a2a2a'));
        expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).toBe('rgb(42, 42, 42)');
      }
      await context.close();
    }
  });

  test('(2) a stored light choice wins over a dark OS, from the first paint', async ({ browser }) => {
    const context = await guest(browser, 'dark');
    // Runs before any page script, so it sees what theme-init.js does: record
    // every moment <html> carries .dark, from the very first.
    await context.addInitScript(() => {
      localStorage.setItem('schautrack.theme', 'light');
      const w = window as unknown as { __darkSeen: boolean };
      w.__darkSeen = false;
      new MutationObserver(() => {
        if (document.documentElement.classList.contains('dark')) w.__darkSeen = true;
      }).observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
    });
    const page = await context.newPage();
    await page.goto('/');
    await page.reload();
    await expect(page.getByRole('link', { name: 'Register' }).first()).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.classList.contains('dark'))).toBe(false);
    expect(await page.evaluate(() => (window as unknown as { __darkSeen: boolean }).__darkSeen)).toBe(false);
    expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).toBe('rgb(255, 255, 255)');
    await context.close();
  });

  test('(3) an unknown path shows "Page not found", logged out and in', async ({ browser }) => {
    const out = await guest(browser, 'light');
    const page = await out.newPage();
    await page.goto('/nope');
    await expect(page.getByRole('heading', { name: 'Page not found' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Go to the start page' })).toBeVisible();
    await out.close();

    const { context, page: authed } = await loginUser(browser, 'test@test.com', 'test1234test');
    await authed.goto('/nope');
    await expect(authed.getByRole('heading', { name: 'Page not found' })).toBeVisible();
    await expect(authed.getByRole('link', { name: 'Go to Today' })).toBeVisible();
    await context.close();
  });

  test('(4) phone Back closes the welcome tour and stays on the dashboard', async ({ browser }) => {
    const user = createIsolatedUser('redesign-shell');
    psql(`UPDATE users SET onboarding_completed_at = NULL WHERE id = ${user.id}`);
    const { context, page } = await loginUser(browser, user.email, user.password, { viewport: { width: 390, height: 844 } });
    await page.goto('/settings');
    await page.goto('/dashboard');
    const tour = page.getByTestId('welcome-tour');
    await expect(tour).toBeVisible({ timeout: 15000 });

    await page.goBack();
    await expect(tour).toHaveCount(0, { timeout: 5000 });
    await expect(page).toHaveURL(/\/dashboard$/);
    await context.close();
  });

  test('(5) an admin gets no Admin tab on a phone', async ({ browser }) => {
    const { context, page } = await loginUser(browser, detectAdminEmail(), 'admin1234test', { viewport: { width: 390, height: 844 } });
    await page.goto('/dashboard');
    const nav = page.getByTestId('bottom-nav');
    await expect(nav.locator('a').first()).toBeVisible({ timeout: 15000 });
    await expect(nav.locator('a', { hasText: 'Admin' })).toHaveCount(0);
    await context.close();
  });
});
