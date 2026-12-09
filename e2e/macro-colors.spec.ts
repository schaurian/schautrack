import { test, expect } from '@playwright/test';
import { psql, createIsolatedUser, loginUser } from './fixtures/helpers';

// TodayPanel renders calories as an SVG progress ring (components/ui/Ring.tsx)
// and each macro as a bar (Dashboard/TodayPanel.tsx MacroRow). Status is
// encoded without hue (lib/status.ts): every status-bearing element carries
// data-status="success|warning|danger|none"; success is a solid foreground
// fill, warning a hatch / dashed stroke, and only danger uses the destructive
// colour. Both wrappers are <div role="img" aria-label="<Label>: <value> / <goal> <unit>">.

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

const TODAY = new Date().toLocaleDateString('en-CA', { timeZone: 'UTC' });

let targetUser: { email: string; password: string; id: string };
let limitUser: { email: string; password: string; id: string };

test.describe('Macro Status Colors', () => {
  test.beforeAll(() => {
    // User with protein in "target" mode, goal = 100
    targetUser = createIsolatedUser('macro-colors-target');
    psql(`UPDATE users SET
      macros_enabled = '{"calories": true, "protein": true, "carbs": false, "fat": false, "fiber": false, "sugar": false, "auto_calc_calories": false}',
      macro_goals = '{"calories": 2000, "protein": 100, "carbs": 0, "fat": 0, "fiber": 0, "sugar": 0, "calories_mode": "limit", "protein_mode": "target", "carbs_mode": "limit", "fat_mode": "limit"}',
      daily_goal = 2000
      WHERE id = ${targetUser.id}`);

    // User with calories in "limit" mode, goal = 1000
    limitUser = createIsolatedUser('macro-colors-limit');
    psql(`UPDATE users SET
      macros_enabled = '{"calories": true, "protein": false, "carbs": false, "fat": false, "fiber": false, "sugar": false, "auto_calc_calories": false}',
      macro_goals = '{"calories": 1000, "protein": 0, "carbs": 0, "fat": 0, "fiber": 0, "sugar": 0, "calories_mode": "limit", "protein_mode": "limit", "carbs_mode": "limit", "fat_mode": "limit"}',
      daily_goal = 1000
      WHERE id = ${limitUser.id}`);
  });

  test.afterAll(() => {
    psql(`DELETE FROM calorie_entries WHERE user_id = ${targetUser.id}`);
    psql(`DELETE FROM calorie_entries WHERE user_id = ${limitUser.id}`);
  });

  test('target mode: over goal shows success (green, not destructive) on the protein bar', async ({ browser }) => {
    // Insert entry directly to guarantee protein=120 is recorded (avoids form input fragility)
    psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, protein_g, entry_name)
          VALUES (${targetUser.id}, '${TODAY}', 500, 120, 'High protein meal')`);

    const { context: ctx, page } = await loginUser(browser, targetUser.email, targetUser.password);
    await page.goto('/dashboard');
    await page.waitForLoadState('domcontentloaded');

    // Wait for the protein bar to render with the value (120 of goal 100)
    const proteinBar = page.getByRole('img', { name: /^Protein:/ }).first();
    await expect(proteinBar).toBeVisible({ timeout: 10000 });
    await expect(proteinBar).toHaveAttribute('aria-label', /^Protein: 120 \/ 100 g, \+20 over$/, { timeout: 8000 });

    // In target mode, protein=120 >= goal=100 → success → success-green fill
    await expect(proteinBar).toHaveAttribute('data-status', 'success');
    const proteinFill = page.getByTestId('macro-bar-protein');
    await expect(proteinFill).toBeVisible();
    await expect(proteinFill).toHaveClass(/\bbg-success\b/);
    const fill = await proteinFill.evaluate((el) => getComputedStyle(el).backgroundColor);
    expect(fill).toBe(await tokenColor(page, 'bg-success'));
    expect(fill).not.toBe(await destructiveColor(page));

    await ctx.close();
  });

  test('limit mode: over goal beyond the threshold shows the destructive ring', async ({ browser }) => {
    // Insert entry directly for reliable calorie tracking
    psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name)
          VALUES (${limitUser.id}, '${TODAY}', 1200, 'Over limit meal')`);

    const { context: ctx, page } = await loginUser(browser, limitUser.email, limitUser.password);
    await page.goto('/dashboard');
    await page.waitForLoadState('domcontentloaded');

    // Wait for the calories ring with the value
    const kcalRing = page.getByRole('img', { name: /^Calories:/ }).first();
    await expect(kcalRing).toBeVisible({ timeout: 10000 });
    await expect(kcalRing.getByText('1,200')).toBeVisible({ timeout: 8000 });

    // In limit mode, calories=1200 > goal=1000 by 20% → danger → destructive ring
    await expect(kcalRing).toHaveAttribute('data-status', 'danger');
    const kcalStroke = await kcalRing.locator('circle').nth(1).evaluate((el) => getComputedStyle(el).stroke);
    expect(kcalStroke).toBe(await destructiveColor(page));
    await expect(page.getByTestId('calorie-delta')).toHaveAttribute('data-status', 'danger');

    await ctx.close();
  });
});
