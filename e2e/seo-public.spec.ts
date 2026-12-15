import { test, expect } from '@playwright/test';

// This file tests public-facing pages and SEO. Most tests use fresh (unauthenticated)
// contexts even though the chromium project provides a storageState, because these
// scenarios specifically test guest-facing behavior.

test.describe('Public Pages & SEO', () => {
  test('/ sends guests to the login page', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    await page.goto('/');
    await expect(page).toHaveURL(/\/login$/, { timeout: 10000 });
    await expect(page.getByLabel('Email')).toBeVisible({ timeout: 10000 });

    await context.close();
  });

  test('/ sends a logged-in user to the dashboard', async ({ page }) => {
    // Uses the project's authenticated storageState.
    await page.goto('/');
    await expect(page).toHaveURL(/\/dashboard$/, { timeout: 10000 });
  });

  test('SPA routing works for /login', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    await page.goto('/login');
    await page.waitForLoadState('domcontentloaded');

    // Login form should be present
    await expect(page.getByLabel('Email')).toBeVisible({ timeout: 10000 });
    await expect(page.getByLabel('Password')).toBeVisible({ timeout: 5000 });
    await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible({ timeout: 5000 });

    // Should not have redirected to a 404
    await expect(page).not.toHaveURL(/\/404/);

    await context.close();
  });

  test('SPA routing works for /register', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    await page.goto('/register');
    await page.waitForLoadState('domcontentloaded');

    // Register page should load (not 404) — look for form elements
    await expect(page.getByLabel('Email')).toBeVisible({ timeout: 10000 });
    await expect(page).not.toHaveURL(/\/404/);

    await context.close();
  });

  test('protected route /settings redirects unauthenticated users to login', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    await page.goto('/settings');
    // useRequireAuth redirects to /login when no session
    await expect(page).toHaveURL(/\/login/, { timeout: 10000 });

    await context.close();
  });

  test('protected route /dashboard redirects unauthenticated users to login', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    await page.goto('/dashboard');
    await expect(page).toHaveURL(/\/login/, { timeout: 10000 });

    await context.close();
  });

  test('removed marketing files are gone', async ({ page }) => {
    for (const path of ['/sitemap.xml', '/og-image.jpg', '/google-play-badge.png', '/llms.txt']) {
      const response = await page.request.get(path);
      expect(response.status(), path).toBe(404);
    }
  });

  test('robots.txt is served', async ({ page }) => {
    const response = await page.request.get('/robots.txt');
    expect(response.status()).toBe(200);
    const body = await response.text();
    expect(body).toContain('User-agent');
    expect(body).not.toContain('Sitemap');
  });

  test('health endpoint returns 200 with ok status', async ({ page }) => {
    const response = await page.request.get('/api/health');
    expect(response.status()).toBe(200);

    const body = await response.json();
    expect(body).toHaveProperty('status', 'ok');
    expect(body).toHaveProperty('app', 'schautrack');
  });
});
