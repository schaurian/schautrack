import { test, expect } from '@playwright/test';

test.describe('Authentication', () => {
  test('login redirects to dashboard', async ({ page }) => {
    await page.goto('/login');
    await page.waitForLoadState('domcontentloaded');
    await page.getByLabel('Email').fill('test@test.com');
    await page.getByLabel('Password').fill('test1234test');
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.waitForURL('/dashboard', { timeout: 15000 });
    await expect(page).toHaveURL(/\/dashboard/);
  });

  test('a failed login shows the error as an alert above the fields', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();
    await page.goto('/login');
    await page.getByLabel('Email').fill('nobody-auth-spec@test.com');
    await page.getByLabel('Password').fill('wrongpassword123');
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();

    const alert = page.getByRole('alert');
    await expect(alert).toBeVisible({ timeout: 5000 });
    await expect(alert).toContainText(/invalid credentials/i);
    // Destructive variant (light theme #b91c1c), placed above the fields.
    await expect(alert).toHaveCSS('color', 'rgb(185, 28, 28)');
    const alertBox = await alert.boundingBox();
    const emailBox = await page.getByLabel('Email').boundingBox();
    expect(alertBox && emailBox && alertBox.y + alertBox.height <= emailBox.y).toBeTruthy();
    await expect(page).toHaveURL(/\/login/);
    await context.close();
  });

  test('visiting dashboard when not logged in redirects to login', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();
    await page.goto('/dashboard');
    await expect(page).toHaveURL(/\/login/, { timeout: 10000 });
    await context.close();
  });

  test('logout redirects away from dashboard', async ({ page }) => {
    // Login first
    await page.goto('/login');
    await page.waitForLoadState('domcontentloaded');
    await page.getByLabel('Email').fill('test@test.com');
    await page.getByLabel('Password').fill('test1234test');
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.waitForURL('/dashboard', { timeout: 15000 });

    // Now logout — it lives on /account, no longer in the desktop sidebar.
    await page.goto('/account');
    await page.getByRole('button', { name: 'Sign out', exact: true }).click();
    await expect(page).not.toHaveURL(/\/dashboard/, { timeout: 10000 });
  });
});
