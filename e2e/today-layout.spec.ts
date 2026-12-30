import { test, expect, type Page } from '@playwright/test';
import { createIsolatedUser, loginUser, psql } from './fixtures/helpers';

// Owner, 2026-12-30: an empty day's Entries card was a hero block twice as
// tall as a card with one entry, and entering a weight sat far from the weight
// goal it moves (on a phone the Timeline was between them). Real layout, so
// real heights: jsdom cannot measure either.

const PHONE = { width: 390, height: 844 };
const DESKTOP = { width: 1440, height: 900 };

let user: { email: string; password: string; id: string };

test.beforeEach(() => {
  user = createIsolatedUser('today-layout');
  psql(`UPDATE users SET onboarding_completed_at = NOW() WHERE id = ${user.id};
    DELETE FROM weight_goals WHERE user_id = ${user.id};
    INSERT INTO weight_entries (user_id, entry_date, weight) VALUES (${user.id}, CURRENT_DATE - 7, 91);
    INSERT INTO weight_goals (user_id, start_weight, start_date, target_weight, pace_mode, rate_kg_per_week)
      VALUES (${user.id}, 92, CURRENT_DATE - 14, 80, 'rate', 0.5);`);
});

const entriesCard = (page: Page) => page.locator('section[aria-labelledby="entries-heading"]');

async function open(page: Page) {
  await page.goto('/dashboard');
  await expect(page.getByRole('heading', { name: 'Weight goal' })).toBeVisible({ timeout: 15000 });
  await expect(page.getByTestId('weight-row-wrap')).toBeVisible();
}

async function height(page: Page) {
  const box = await entriesCard(page).boundingBox();
  expect(box).not.toBeNull();
  return box!.height;
}

/** The weight goal is the weight row's next sibling, inside the weight section. */
async function expectWeightNextToGoal(page: Page) {
  const adjacent = await page.getByTestId('weight-row-wrap').evaluate((row) => {
    const next = row.nextElementSibling;
    return !!next?.querySelector('#plan-card-heading') && row.closest('[data-section]')?.getAttribute('data-section') === 'weight';
  });
  expect(adjacent).toBe(true);
}

for (const [name, viewport] of [['phone', PHONE], ['desktop', DESKTOP]] as const) {
  test(`${name}: an empty day's Entries card is no taller than one with a single entry`, async ({ browser }) => {
    const { context, page } = await loginUser(browser, user.email, user.password, { viewport });
    await open(page);
    await expect(page.getByTestId('entries-empty')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Add your first food' })).toBeVisible();
    const empty = await height(page);

    const today = await page.getByTestId('day-picker-trigger').first().getAttribute('data-date');
    psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name) VALUES (${user.id}, '${today}', 300, 'Coffee')`);
    await page.reload();
    await expect(entriesCard(page).getByText('Coffee')).toBeVisible({ timeout: 15000 });
    const one = await height(page);
    expect(empty, `empty ${empty}px vs one entry ${one}px`).toBeLessThanOrEqual(one);
    await context.close();
  });
}

test('phone: weight and its goal together, after todos and before the Timeline', async ({ browser }) => {
  const { context, page } = await loginUser(browser, user.email, user.password, { viewport: PHONE });
  await open(page);
  const ids = await page.getByTestId('today-grid').locator('[data-section]').evaluateAll((els) => els.map((el) => el.getAttribute('data-section')));
  expect(ids).toEqual(['nutrition', 'entries', 'todos', 'weight', 'notes', 'timeline']);
  await expectWeightNextToGoal(page);
  const goal = await page.getByRole('heading', { name: 'Weight goal' }).boundingBox();
  const timeline = await page.getByTestId('timeline').boundingBox();
  expect(goal!.y).toBeLessThan(timeline!.y);
  await context.close();
});

test('desktop: weight and its goal in one column, Select in the Entries heading row', async ({ browser }) => {
  const { context, page } = await loginUser(browser, user.email, user.password, { viewport: DESKTOP });
  const today = await (async () => {
    await page.goto('/dashboard');
    return page.getByTestId('day-picker-trigger').first().getAttribute('data-date', { timeout: 15000 });
  })();
  psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name) VALUES (${user.id}, '${today}', 300, 'Coffee')`);
  await open(page);
  const main = page.locator('[data-column="main"]');
  await expect(main.getByRole('heading', { name: 'Weight goal' })).toBeVisible();
  await expect(main.getByTestId('weight-row-wrap')).toBeVisible();
  await expectWeightNextToGoal(page);

  // Select shares the heading's row instead of taking one of its own.
  const select = await page.getByTestId('select-entries').boundingBox();
  const heading = await page.locator('#entries-heading').boundingBox();
  expect(Math.abs((select!.y + select!.height / 2) - (heading!.y + heading!.height / 2))).toBeLessThan(8);
  await context.close();
});
