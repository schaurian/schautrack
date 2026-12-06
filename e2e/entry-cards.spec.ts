import { test, expect } from '@playwright/test';
import { psql, createIsolatedUser, loginUser, openAddFood } from './fixtures/helpers';

let user: { email: string; password: string; id: string };

test.describe('Entry Cards', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('entry-cards');
  });

  test.afterAll(() => {
    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);
  });

  test('entry rows show calories and their macros', async ({ browser }) => {
    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/dashboard');
    await page.waitForLoadState('domcontentloaded');

    // Wait for the form
    await openAddFood(page);
    const nameInput = page.locator('input[placeholder="Breakfast, snack..."]');
    await expect(nameInput).toBeVisible({ timeout: 10000 });

    // Check whether macro inputs are available (protein)
    const macroInputs = page.locator('input[data-testid^="entry-macro-"]');
    const hasMacros = await macroInputs.first().isVisible({ timeout: 5000 }).catch(() => false);

    // Fill the entry form
    await nameInput.fill('Card Test');
    await page.locator('[data-testid="entry-calories"]').first().fill('300');

    if (hasMacros) {
      // First numeric input is protein
      await macroInputs.first().fill('20');
    }

    await page.getByRole('button', { name: 'Track' }).click();
    await expect(page.getByText('Entry tracked')).toBeVisible({ timeout: 5000 });

    // Find the entry name button (use .first() in case of duplicate entries from re-runs)
    const nameBtn = page.getByRole('button', { name: 'Card Test' }).first();
    await expect(nameBtn).toBeVisible({ timeout: 8000 });

    // Each entry is a one-line [data-entry-row]: name, time, calories and the
    // row menu, with the macros that have values on a muted line underneath.
    const row = page.locator('[data-entry-row]').filter({ has: nameBtn }).first();
    await expect(row).toBeVisible();
    await expect(row.getByRole('button', { name: /^Calories\b/ })).toBeVisible();

    if (hasMacros) {
      // The protein value "20" is shown on the macro line
      const protein = row.getByTestId('entry-row-macro-protein');
      await expect(protein).toHaveAccessibleName(/^Protein 20$/);
      await expect(protein).toContainText('20');
    } else {
      await expect(row.getByRole('button', { name: /^Calories 300 kcal$/ })).toBeVisible();
    }

    await ctx.close();
  });
});
