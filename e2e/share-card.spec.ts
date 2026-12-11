import { test, expect } from '@playwright/test';
import { psql, createIsolatedUser, loginUser, openAddFood } from './fixtures/helpers';

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
let user: { email: string; password: string; id: string };

test.describe('Share Card', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('share-card');
    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);
  });

  test('share card renders "You" label and a week of day rings', async ({ browser }) => {
    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/dashboard');
    await page.waitForLoadState('domcontentloaded');

    // The share card for the logged-in user always shows "You"
    await expect(page.getByText('You', { exact: true })).toBeVisible({ timeout: 15000 });

    // A week of day rings: seven buttons, labelled with their ISO date.
    const rings = page.getByTestId('share-card').first().getByTestId('week-grid').locator('button[aria-label*=":"]');
    await expect(rings).toHaveCount(7);

    await ctx.close();
  });

  test('today dot changes from zero to non-zero after adding an entry', async ({ browser }) => {
    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);

    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/dashboard');
    await page.waitForLoadState('domcontentloaded');

    const today = new Date().toISOString().split('T')[0];
    const todayDot = page.locator(`button[aria-label^="${today}"]`);
    await expect(todayDot).toBeVisible({ timeout: 15000 });

    // Before adding entry: dot should be the "no entries" state
    const initialLabel = await todayDot.getAttribute('aria-label');
    expect(initialLabel).toMatch(/no entries/);

    // Add an entry
    await openAddFood(page);
    await page.locator('input[placeholder="Breakfast, snack..."]').fill('Share card test');
    await page.locator('[data-testid="entry-calories"]').first().fill('400');
    await page.getByRole('button', { name: 'Track' }).click();
    await expect(page.getByText('Entry tracked')).toBeVisible({ timeout: 5000 });

    // After adding: dot should no longer be the "no entries" state
    await expect(todayDot).not.toHaveAttribute('aria-label', new RegExp(`${today}:.*no entries`), { timeout: 15000 });

    // 400 kcal under the limit on a day that is still running: in progress, not yet judged.
    const updatedLabel = await todayDot.getAttribute('aria-label');
    expect(updatedLabel).toMatch(/in progress/);

    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);
    await ctx.close();
  });

  test('share card dots are rendered in the correct container', async ({ browser }) => {
    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/dashboard');
    await page.waitForLoadState('domcontentloaded');

    // "You" text should be in the same area as the dot buttons
    await expect(page.getByText('You', { exact: true })).toBeVisible({ timeout: 15000 });

    // The week arrows sit in the history strip with the cards (always open).
    const history = page.getByRole('region', { name: 'Timeline' });
    await expect(history.getByRole('button', { name: 'Previous week' })).toBeVisible({ timeout: 5000 });
    await expect(history.getByRole('button', { name: 'Next week' })).toBeDisabled();
    const card = history.getByTestId('share-card').filter({ hasText: 'You' });
    await expect(card.locator('button[aria-label*=": "]').first()).toBeVisible();

    await ctx.close();
  });
});
