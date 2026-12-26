import { test, expect } from '@playwright/test';
import { createIsolatedUser, openAddFood, psql } from './fixtures/helpers';

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
let user: { email: string; password: string; id: string };

test.describe('AI Photo Modal', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('ai-modal');
    psql(`UPDATE users SET ai_photo_consent_provider = NULL, ai_photo_consent_at = NULL WHERE id = :id`, { id: user.id });
  });

  test('AI button opens modal with tabs', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await page.goto(`${baseURL}/login`);
    await page.waitForLoadState('domcontentloaded');
    await page.getByLabel('Email').fill(user.email);
    await page.getByLabel('Password').fill(user.password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.waitForURL(/\/dashboard/, { timeout: 15000 });

    const dialog = await openAddFood(page);
    const aiButton = dialog.getByRole('button', { name: 'Photo' });
    await expect(aiButton).toBeVisible({ timeout: 15000 });

    await aiButton.click();

    // The photo view inside Add food (the scanner layer).
    const modal = dialog.locator('[data-modal-layer="scanner"]');
    await expect(modal).toBeVisible();

    // First use: the configured provider (compose.test.yml: openai) is named and
    // nothing is captured before the user agrees; the answer is stored.
    await expect(modal.getByTestId('ai-photo-consent')).toBeVisible();
    await expect(modal.getByText('Your food photos and descriptions will be sent to OpenAI for analysis')).toBeVisible();
    await expect(modal.getByRole('radio', { name: 'Camera' })).toHaveCount(0);
    await modal.getByRole('button', { name: 'Agree and continue' }).click();
    await expect(modal.getByTestId('ai-photo-consent')).toHaveCount(0);
    expect(psql(`SELECT ai_photo_consent_provider FROM users WHERE id = :id`, { id: user.id })).toBe('openai');
    await expect(modal.getByText('AI calorie estimate')).toBeVisible();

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
