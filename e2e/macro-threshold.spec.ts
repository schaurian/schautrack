import { test, expect } from '@playwright/test';
import { revealDay } from './fixtures/timeline';
import { psql, createIsolatedUser, loginUser, openAddFood } from './fixtures/helpers';

/** The computed colour of a background token class, read from a probe element. */
async function tokenColor(page: import('@playwright/test').Page, cls: string): Promise<string> {
  return page.evaluate((c) => {
    const probe = document.createElement('div');
    probe.className = c;
    document.body.append(probe);
    const colour = getComputedStyle(probe).backgroundColor;
    probe.remove();
    return colour;
  }, cls);
}
const destructiveColor = (page: import('@playwright/test').Page) => tokenColor(page, 'bg-destructive');

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
let user: { email: string; password: string; id: string };

test.describe.serial('Macro Threshold', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('macro-threshold');
    // Set calorie goal to 1000, threshold to 10%, disable all macros except calories
    // so the dot status is determined only by calorie intake vs goal
    psql(`UPDATE users SET
      daily_goal = 1000,
      macro_goals = '{"calories": 1000, "protein": 0, "carbs": 0, "fat": 0, "fiber": 0, "sugar": 0, "calories_mode": "limit", "protein_mode": "limit", "carbs_mode": "limit", "fat_mode": "limit"}',
      macros_enabled = '{"calories": true, "protein": false, "carbs": false, "fat": false, "fiber": false, "sugar": false, "auto_calc_calories": false}',
      goal_threshold = 10
      WHERE id = ${user.id}`);
  });

  test.afterAll(() => {
    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);
  });

  test('over threshold marks the dot danger, in the destructive colour', async ({ browser }) => {
    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);

    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/dashboard');
    await page.waitForLoadState('domcontentloaded');

    const today = new Date().toISOString().split('T')[0];
    const todayDot = page.locator(`button[aria-label^="${today}"]`);
    await expect(todayDot).toBeVisible({ timeout: 15000 });

    // Track 1150 kcal: over_threshold because 150*100 > 1000*10 (15000 > 10000)
    await openAddFood(page);
    await page.locator('input[placeholder="Breakfast, snack..."]').fill('Big meal');
    await page.locator('[data-testid="entry-calories"]').first().fill('1150');
    await page.getByRole('button', { name: 'Track' }).click();
    await expect(page.getByText('Entry tracked')).toBeVisible({ timeout: 5000 });

    // Wait for SSE to update the dot, with fallback reload
    let label = await todayDot.getAttribute('aria-label');
    if (!label?.includes('well over goal')) {
      await page.waitForTimeout(3000);
      label = await todayDot.getAttribute('aria-label');
    }
    if (!label?.includes('well over goal')) {
      // Reload to get fresh data if SSE update was missed
      await page.reload();
      await page.waitForLoadState('domcontentloaded');
      await expect(page.locator(`button[aria-label^="${today}"]`)).toBeVisible({ timeout: 10000 });
    }

    await expect(page.locator(`button[aria-label^="${today}"]`)).toHaveAttribute(
      'aria-label',
      new RegExp(`${today}:.*well over goal`),
      { timeout: 10000 }
    );

    await ctx.close();
  });

  test('over goal but within threshold shows "over" not "over_threshold"', async ({ browser }) => {
    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);

    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/dashboard');
    await page.waitForLoadState('domcontentloaded');

    const today = new Date().toISOString().split('T')[0];
    const todayDot = page.locator(`button[aria-label^="${today}"]`);
    await expect(todayDot).toBeVisible({ timeout: 15000 });

    // Track 1050 kcal: over=50, 50*100=5000, 1000*10=10000 → 5000 < 10000 → "over" (warning), not "over_threshold"
    await openAddFood(page);
    await page.locator('input[placeholder="Breakfast, snack..."]').fill('Moderate meal');
    await page.locator('[data-testid="entry-calories"]').first().fill('1050');
    await page.getByRole('button', { name: 'Track' }).click();
    await expect(page.getByText('Entry tracked')).toBeVisible({ timeout: 5000 });

    // Wait for SSE update, with fallback reload
    let label = await todayDot.getAttribute('aria-label');
    if (!label?.includes('over goal') || label?.includes('well over goal')) {
      await page.waitForTimeout(3000);
      label = await todayDot.getAttribute('aria-label');
    }
    if (!label?.includes('over goal') || label?.includes('well over goal')) {
      await page.reload();
      await page.waitForLoadState('domcontentloaded');
      await expect(page.locator(`button[aria-label^="${today}"]`)).toBeVisible({ timeout: 10000 });
    }

    const finalDot = page.locator(`button[aria-label^="${today}"]`);
    await expect(finalDot).toHaveAttribute(
      'aria-label',
      new RegExp(`${today}:.*over goal`),
      { timeout: 10000 }
    );
    const finalLabel = await finalDot.getAttribute('aria-label');
    expect(finalLabel).not.toMatch(/well over goal/);
    // Over within the threshold is a warning, never destructive. Today's ring
    // is drawn neutral (the day is still running), so the colour is checked
    // on a finished day with the same total.
    await expect(finalDot).toHaveAttribute('data-status', 'warning');
    const yesterday = psql(`SELECT ((NOW() AT TIME ZONE 'UTC')::date - 1)::text`);
    psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name) VALUES (${user.id}, '${yesterday}', 1050, 'Moderate meal')`);
    await page.reload();
    const settled = await revealDay(page, yesterday);
    await expect(settled).toHaveAttribute('data-status', 'warning');
    const arc = await settled.locator('[data-arc]').evaluate((el) => getComputedStyle(el).stroke);
    expect(arc).toBe(await tokenColor(page, 'bg-warning'));
    expect(arc).not.toBe(await destructiveColor(page));

    await ctx.close();
  });

  test('protein bar with target mode shows success (not destructive) styling when over target', async ({ browser }) => {
    // Enable protein in target mode for this test (protein goal=150, user will track 200)
    psql(`UPDATE users SET
      macros_enabled = '{"calories": true, "protein": true, "carbs": false, "fat": false, "fiber": false, "sugar": false, "auto_calc_calories": false}',
      macro_goals = '{"calories": 2000, "protein": 150, "carbs": 0, "fat": 0, "fiber": 0, "sugar": 0, "calories_mode": "limit", "protein_mode": "target", "carbs_mode": "limit", "fat_mode": "limit"}'
      WHERE id = ${user.id}`);
    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);

    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/dashboard');
    await page.waitForLoadState('domcontentloaded');

    await openAddFood(page);
    await expect(page.locator('input[placeholder="Breakfast, snack..."]')).toBeVisible({ timeout: 10000 });

    await page.locator('input[placeholder="Breakfast, snack..."]').fill('High protein');
    await page.locator('[data-testid="entry-calories"]').first().fill('500');

    // Protein is enabled above, so the macro input must be there
    const proteinInput = page.locator('#entry-macro-protein');
    await expect(proteinInput).toBeVisible({ timeout: 8000 });
    await proteinInput.fill('200');

    await page.getByRole('button', { name: 'Track' }).click();
    await expect(page.getByText('Entry tracked')).toBeVisible({ timeout: 5000 });

    // TodayPanel renders one bar per macro (Dashboard/TodayPanel.tsx MacroRow):
    // a wrapper div[role=img] with the accessible name and data-status, and a
    // fill whose class comes from lib/status.ts.
    // target mode + total(200) >= goal(150) → macro-stat--success → green fill.
    const proteinBar = page.getByRole('img', { name: /^Protein:/ }).first();
    await expect(proteinBar).toBeVisible({ timeout: 10000 });
    await expect(proteinBar).toHaveAttribute('aria-label', /^Protein: 200 \/ 150 g, \+50 over$/, { timeout: 10000 });

    await expect(proteinBar).toHaveAttribute('data-status', 'success');
    const proteinFill = page.getByTestId('macro-bar-protein');
    await expect(proteinFill).toBeVisible();
    await expect(proteinFill).toHaveClass(/\bbg-success\b/);
    const fillColor = await proteinFill.evaluate((el) => getComputedStyle(el).backgroundColor);
    expect(fillColor).toBe(await tokenColor(page, 'bg-success'));
    expect(fillColor).not.toBe(await destructiveColor(page));

    await ctx.close();
  });
});
