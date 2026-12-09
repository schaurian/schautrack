import { test, expect } from '@playwright/test';
import { createIsolatedUser, openAddFood } from './fixtures/helpers';

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
let user: { email: string; password: string; id: string };

test.describe('Entry with Macros', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('entry-macros');
  });

  async function loginAndGo(page: import('@playwright/test').Page, path = '/dashboard') {
    await page.goto(`${baseURL}/login`);
    await page.waitForLoadState('domcontentloaded');
    await page.getByLabel('Email').fill(user.email);
    await page.getByLabel('Password').fill(user.password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.waitForURL(/\/dashboard/, { timeout: 15000 });
    if (path !== '/dashboard') {
      await page.goto(`${baseURL}${path}`);
      await page.waitForURL(new RegExp(path), { timeout: 10000 });
    }
  }

  test('track entry with macro values', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    // Wait for form to fully render before checking for macro inputs
    await openAddFood(page);
    await page.locator('input[placeholder="Breakfast, snack..."]').waitFor({ state: 'visible', timeout: 10000 });

    // Check if macro inputs are visible (user needs macros enabled)
    const proteinInput = page.locator('input[data-testid^="entry-macro-"]').first();
    const hasMacros = await proteinInput.isVisible({ timeout: 15000 }).catch(() => false);

    if (!hasMacros) {
      test.skip(true, 'Macros not enabled for test user');
      await ctx.close();
      return;
    }

    // Fill in entry with macros
    await page.locator('input[placeholder="Breakfast, snack..."]').fill('Chicken breast');
    await page.locator('[data-testid="entry-calories"]').first().fill('250');

    // Fill macro fields (protein, carbs, fat in order)
    const macroInputs = page.locator('input[data-testid^="entry-macro-"]');
    const count = await macroInputs.count();
    if (count >= 1) await macroInputs.nth(0).fill('30');
    if (count >= 2) await macroInputs.nth(1).fill('5');
    if (count >= 3) await macroInputs.nth(2).fill('8');

    // Submit
    await page.locator('form button[type="submit"]').click();
    await expect(page.getByText('Entry tracked')).toBeVisible({ timeout: 5000 });

    // Wait for entry to appear in list (SSE updates)
    const entryText = page.getByText('Chicken breast');
    await entryText.scrollIntoViewIfNeeded({ timeout: 10000 });
    await expect(entryText).toBeVisible({ timeout: 5000 });

    // The row prints the macros that have values on its muted second line.
    const row = page.locator('[data-entry-row]').filter({ has: page.getByRole('button', { name: 'Chicken breast', exact: true }) });
    await expect(row.getByTestId('entry-row-macro-protein')).toHaveAccessibleName(/^Protein 30$/);

    // Clean up through the row's actions menu.
    await row.getByRole('button', { name: 'Entry actions' }).click();
    await page.getByRole('menuitem', { name: 'Delete entry' }).click();
    await expect(page.getByText('Chicken breast')).not.toBeVisible({ timeout: 5000 });

    await ctx.close();
  });
  test('an entry without macros shows each enabled macro as "–" and fills one by tapping it', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    await openAddFood(page);
    await page.locator('input[placeholder="Breakfast, snack..."]').waitFor({ state: 'visible', timeout: 10000 });
    const hasMacros = await page.locator('input[data-testid^="entry-macro-"]').first().isVisible({ timeout: 15000 }).catch(() => false);
    if (!hasMacros) {
      test.skip(true, 'Macros not enabled for test user');
      await ctx.close();
      return;
    }
    await page.locator('input[placeholder="Breakfast, snack..."]').fill('Plain water');
    await page.locator('[data-testid="entry-calories"]').first().fill('1');
    await page.locator('form button[type="submit"]').click();
    await expect(page.getByText('Entry tracked')).toBeVisible({ timeout: 5000 });

    const row = page.locator('[data-entry-row]').filter({ has: page.getByRole('button', { name: 'Plain water', exact: true }) });
    await expect(row).toBeVisible({ timeout: 10000 });
    const pills = row.locator('[data-testid^="entry-row-macro-"]');
    await expect(pills.first()).toBeVisible();
    const n = await pills.count();
    expect(n).toBeGreaterThan(0);
    for (let i = 0; i < n; i++) {
      await expect(pills.nth(i)).toHaveText(/–$/);
      await expect(pills.nth(i)).toHaveAccessibleName(/^Add /);
    }
    // Each macro is a 44px target below lg (this project runs at a phone width or desktop).
    const box = await row.getByTestId('entry-row-macro-protein').boundingBox();
    expect(box?.height ?? 0).toBeGreaterThanOrEqual((page.viewportSize()?.width ?? 0) < 1024 ? 44 : 36);

    // The row menu no longer has Edit.
    await row.getByRole('button', { name: 'Entry actions' }).click();
    await expect(page.getByRole('menuitem', { name: 'Delete entry' })).toBeVisible();
    await expect(page.getByRole('menuitem', { name: 'Edit' })).toHaveCount(0);
    await page.keyboard.press('Escape');

    // Tapping the protein "–" edits it in place and saves.
    await row.getByRole('button', { name: 'Add Protein' }).click();
    const input = row.getByRole('textbox', { name: 'Protein for Plain water' });
    await input.fill('7');
    await input.press('Enter');
    await expect(row.getByTestId('entry-row-macro-protein')).toHaveAccessibleName(/^Protein 7$/, { timeout: 5000 });
    await page.reload();
    const reloaded = page.locator('[data-entry-row]').filter({ has: page.getByRole('button', { name: 'Plain water', exact: true }) });
    await expect(reloaded.getByTestId('entry-row-macro-protein')).toHaveAccessibleName(/^Protein 7$/, { timeout: 10000 });

    await reloaded.getByRole('button', { name: 'Entry actions' }).click();
    await page.getByRole('menuitem', { name: 'Delete entry' }).click();
    await expect(page.getByText('Plain water')).not.toBeVisible({ timeout: 5000 });
    await ctx.close();
  });
});
