import { test, expect } from '@playwright/test';
import { createIsolatedUser, openAddFood } from './fixtures/helpers';

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
let user: { email: string; password: string; id: string };

test.describe('AI Photo Modal', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('ai-modal');
  });

  test('AI button opens modal with tabs', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await page.goto(`${baseURL}/login`);
    await page.waitForLoadState('domcontentloaded');
    await page.getByLabel('Email').fill(user.email);
    await page.getByLabel('Password').fill(user.password);
    await page.getByRole('button', { name: 'Log In' }).click();
    await page.waitForURL(/\/dashboard/, { timeout: 15000 });

    const dialog = await openAddFood(page);
    const aiButton = dialog.getByRole('button', { name: 'Photo' });
    await expect(aiButton).toBeVisible({ timeout: 15000 });

    await aiButton.click();

    // The photo view inside Add food (the scanner layer).
    const modal = dialog.locator('[data-modal-layer="scanner"]');
    await expect(modal).toBeVisible();
    await expect(modal.getByText('AI Calorie Estimate')).toBeVisible();

    await expect(modal.getByRole('radio', { name: 'Camera' })).toBeVisible();
    await expect(modal.getByRole('radio', { name: 'Upload' })).toBeVisible();

    await modal.getByRole('radio', { name: 'Upload' }).click();
    // Upload is a labelled button over a hidden file input.
    await expect(modal.getByRole('button', { name: 'Upload' })).toBeVisible();
    await expect(modal.locator('input[type="file"]')).toHaveCount(1);

    // Back leaves the photo view and keeps Add food open. Close is a ghost
    // icon button, never a destructive one.
    await dialog.getByRole('button', { name: 'Back', exact: true }).click();
    await expect(modal).not.toBeVisible({ timeout: 3000 });
    await expect(dialog).toBeVisible();
    await expect(dialog.locator('button.text-destructive, button.bg-destructive')).toHaveCount(0);

    await ctx.close();
  });
});
