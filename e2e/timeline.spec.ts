import { test, expect } from '@playwright/test';
import { createIsolatedUser, loginUser, psql } from './fixtures/helpers';
import { revealDay } from './fixtures/timeline';

// The Timeline is a week strip: one week of day rings per person, stepped
// with ‹ ›. A past week is fetched from the server (start/end of that week),
// so these tests seed real entries and look for them, not just for buttons.

let user: { email: string; password: string; id: string };
const ENTRY = 'Week strip last week';
const OLD_ENTRY = 'Week strip three weeks back';

test.describe('Timeline', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('timeline');
    psql(`UPDATE users SET timezone = 'UTC', onboarding_completed_at = NOW() WHERE id = ${user.id}`);
    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);
    // Exactly a week back: always in last week, whatever today's weekday.
    psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name)
          VALUES (${user.id}, (NOW() AT TIME ZONE 'UTC')::date - 7, 1234, '${ENTRY}'),
                 (${user.id}, (NOW() AT TIME ZONE 'UTC')::date - 21, 987, '${OLD_ENTRY}')`);
  });
  test.afterAll(() => {
    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);
  });

  const dates = () => {
    const [today, weekAgo, threeWeeksAgo] = psql(`SELECT (NOW() AT TIME ZONE 'UTC')::date::text, ((NOW() AT TIME ZONE 'UTC')::date - 7)::text, ((NOW() AT TIME ZONE 'UTC')::date - 21)::text`).split('|');
    return { today, weekAgo, threeWeeksAgo };
  };

  async function open(browser: import('@playwright/test').Browser) {
    const { context, page } = await loginUser(browser, user.email, user.password, { timezoneId: 'UTC' });
    await page.goto('/dashboard');
    await expect(page.getByTestId('week-title')).toBeVisible({ timeout: 15000 });
    return { context, page };
  }

  test('opens on this week, always open, without presets', async ({ browser }) => {
    const { context, page } = await open(browser);
    const timeline = page.getByTestId('timeline');
    await expect(timeline.getByTestId('week-title')).toContainText('This week');
    await expect(timeline.getByRole('button', { name: 'Next week' })).toBeDisabled();
    await expect(timeline.getByRole('button', { name: 'Previous week' })).toBeEnabled();
    await expect(timeline.getByRole('radio')).toHaveCount(0);
    await expect(page.getByRole('button', { name: /^(Show|Hide) history$/ })).toHaveCount(0);
    const rings = page.getByTestId('share-card').first().getByTestId('week-grid').locator('button');
    await expect(rings).toHaveCount(7);
    await expect(page.getByTestId('share-card').first().locator('[data-testid="week-grid"] button[data-today="true"]')).toHaveCount(1);
    await context.close();
  });

  test("previous week loads that week's entries from the server", async ({ browser }) => {
    const { today, weekAgo } = dates();
    const { context, page } = await open(browser);
    const timeline = page.getByTestId('timeline');

    await timeline.getByRole('button', { name: 'Previous week' }).click();
    await expect(timeline.getByTestId('week-title')).toContainText('Last week');
    await expect(timeline.getByRole('button', { name: 'Next week' })).toBeEnabled();
    const ring = page.getByTestId('share-card').first().locator(`button[aria-label^="${weekAgo}:"]`);
    // The seeded total arrives with that week's own response.
    await expect(ring).toHaveAttribute('aria-label', /1,234 kcal/, { timeout: 10000 });
    await expect(page.getByTestId('share-card').first().getByTestId('week-summary')).toContainText('avg 1,234');
    // Browsing weeks leaves the selected day alone.
    await expect(page.getByTestId('day-picker-trigger')).toHaveAttribute('data-date', today);
    await expect(page).not.toHaveURL(/[?&]date=/);

    await ring.click();
    await expect(page).toHaveURL(new RegExp(`[?&]date=${weekAgo}`));
    await expect(page.getByTestId('day-picker-trigger')).toHaveAttribute('data-date', weekAgo);
    await expect(page.locator('[data-entry-row]').filter({ hasText: ENTRY })).toBeVisible({ timeout: 8000 });
    await expect(ring).toHaveAttribute('aria-pressed', 'true');

    // Three weeks back lies outside the default 14-day response: its total
    // can only come from that week's own request.
    const { threeWeeksAgo } = dates();
    await timeline.getByRole('button', { name: 'Previous week' }).click();
    await timeline.getByRole('button', { name: 'Previous week' }).click();
    await expect(timeline.getByTestId('week-title')).toContainText('3 weeks ago');
    await expect(page.getByTestId('share-card').first().locator(`button[aria-label^="${threeWeeksAgo}:"]`))
      .toHaveAttribute('aria-label', /987 kcal/, { timeout: 10000 });
    await timeline.getByRole('button', { name: 'Next week' }).click();
    await timeline.getByRole('button', { name: 'Next week' }).click();

    // Back to this week: the seeded day is gone from the strip again.
    await timeline.getByRole('button', { name: 'Next week' }).click();
    await expect(timeline.getByTestId('week-title')).toContainText('This week');
    await expect(page.getByTestId('share-card').first().locator(`button[aria-label^="${weekAgo}:"]`)).toHaveCount(0);
    await context.close();
  });

  test('a day picked elsewhere brings its week into the strip', async ({ browser }) => {
    const { weekAgo } = dates();
    const { context, page } = await open(browser);
    await page.goto(`/dashboard?date=${weekAgo}`);
    await expect(page.getByTestId('week-title')).toContainText('Last week', { timeout: 15000 });
    await expect(page.getByTestId('share-card').first().locator(`button[aria-label^="${weekAgo}:"]`)).toHaveAttribute('aria-pressed', 'true');
    await context.close();
  });

  test('revealDay walks back to a seeded day and the ring selects it', async ({ browser }) => {
    const { weekAgo } = dates();
    const { context, page } = await open(browser);
    const ring = await revealDay(page, weekAgo, page.getByTestId('share-card').first());
    await ring.click();
    await expect(page.getByTestId('day-picker-trigger')).toHaveAttribute('data-date', weekAgo);
    await context.close();
  });
});
