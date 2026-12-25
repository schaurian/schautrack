import { test, expect, type Page } from '@playwright/test';
import { createIsolatedUser, loginUser, psql } from './fixtures/helpers';

// "Log it again": copy entries from a past day (selected ones, one from its
// menu, or the whole day) to today, and re-log a recent food from Add food.
// Every copy is one server call; the database is the witness.
const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
let user: { email: string; password: string; id: string };

const day = (offset: number) => psql(`SELECT ((now() AT TIME ZONE 'UTC')::date + ${offset})::text`);
const count = (sql: string) => psql(`SELECT count(*) FROM calorie_entries WHERE user_id = ${user.id} AND ${sql}`);

test.describe('Copy entries and recent foods', () => {
  test.describe.configure({ mode: 'serial' });

  test.beforeAll(() => {
    user = createIsolatedUser('copy-entries');
    psql(`UPDATE users SET timezone = 'UTC' WHERE id = ${user.id}`);
  });

  test.beforeEach(() => {
    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);
    const y = day(-1);
    psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name, protein_g, fiber_g, created_at) VALUES
      (${user.id}, '${y}', 300, 'Copy Oats', 10, 4, now() - interval '30 hours'),
      (${user.id}, '${y}', 20, 'Copy Tea', NULL, NULL, now() - interval '29 hours')`);
  });

  async function openYesterday(viewport: { width: number; height: number }, browser: import('@playwright/test').Browser): Promise<Page> {
    const { page } = await loginUser(browser, user.email, user.password, { viewport, timezoneId: 'UTC' });
    await page.goto(`${baseURL}/dashboard?date=${day(-1)}`);
    await expect(page.locator('[data-entry-row]')).toHaveCount(2, { timeout: 15000 });
    return page;
  }

  test('select entries on a past day and copy them to today (desktop)', async ({ browser }) => {
    const page = await openYesterday({ width: 1440, height: 900 }, browser);

    await page.getByRole('button', { name: 'Select', exact: true }).click();
    // Focus moves to the first row's checkbox (the newest entry, Copy Tea).
    await expect(page.getByTestId('entry-select').first()).toBeFocused();
    await page.getByRole('checkbox', { name: 'Select Copy Oats' }).check();
    await expect(page.getByTestId('copy-selected-count')).toHaveText('1 selected');
    await page.getByTestId('copy-to-today').click();

    await expect.poll(() => count(`entry_date = '${day(0)}' AND entry_name = 'Copy Oats' AND amount = 300 AND protein_g = 10 AND fiber_g = 4`)).toBe('1');
    await expect.poll(() => count(`entry_date = '${day(0)}'`)).toBe('1');
    // The dashboard opens the day the copy landed on.
    await expect(page.locator('[data-entry-row]').filter({ hasText: 'Copy Oats' })).toHaveCount(1);
    await expect(page.locator('[data-entry-row]')).toHaveCount(1);
  });

  test('copy a whole past day, then undo it', async ({ browser }) => {
    const page = await openYesterday({ width: 1440, height: 900 }, browser);

    await page.getByTestId('copy-day').click();
    await expect.poll(() => count(`entry_date = '${day(0)}'`)).toBe('2');
    await page.locator('[data-sonner-toast] button', { hasText: 'Undo' }).click();
    await expect.poll(() => count(`entry_date = '${day(0)}'`)).toBe('0');
    await expect.poll(() => count(`entry_date = '${day(-1)}'`)).toBe('2');
  });

  test('on a phone a tap on the row selects it, and Copy to… takes a date', async ({ browser }) => {
    const page = await openYesterday({ width: 390, height: 844 }, browser);

    await page.getByRole('button', { name: 'Select', exact: true }).click();
    // A real, hit-tested tap on the row. Its name and kcal are controls outside
    // select mode; inside it they let the tap through to the row (Playwright
    // refuses the click if anything else would receive it).
    await page.locator('[data-entry-row]').filter({ hasText: 'Copy Tea' }).click();
    await expect(page.getByRole('checkbox', { name: 'Select Copy Tea' })).toBeChecked();
    await expect(page.getByRole('checkbox', { name: 'Select Copy Oats' })).not.toBeChecked();

    await page.getByRole('button', { name: 'Copy to…' }).click();
    await page.getByLabel('Copy to date').fill(day(-2));
    await page.getByTestId('copy-to-date-confirm').click();
    await expect.poll(() => count(`entry_date = '${day(-2)}' AND entry_name = 'Copy Tea'`)).toBe('1');
    await expect.poll(() => count(`entry_date = '${day(0)}'`)).toBe('0');
  });

  test('Add food offers recent foods and logs one again with one tap', async ({ browser }) => {
    const { page } = await loginUser(browser, user.email, user.password, { viewport: { width: 1440, height: 900 }, timezoneId: 'UTC' });
    await page.goto(`${baseURL}/dashboard`);
    await page.getByRole('button', { name: 'Add food' }).first().click();
    const sheet = page.getByRole('dialog', { name: 'Add food' });
    const recent = sheet.getByTestId('recent-foods-row');
    await expect(recent.getByTestId('recent-food-chip')).toHaveCount(2);
    await recent.getByRole('button', { name: /Copy Oats/ }).click();

    await expect.poll(() => count(`entry_date = '${day(0)}' AND entry_name = 'Copy Oats' AND protein_g = 10`)).toBe('1');
    await expect(sheet).toBeHidden();
  });
});
