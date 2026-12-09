import { test, expect } from '@playwright/test';
import { createIsolatedUser } from './fixtures/helpers';

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
let user: { email: string; password: string; id: string };

test.describe('Timeline', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('timeline');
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

  // The history strip (range presets + day squares) is a collapsible section:
  // open at lg, collapsed below it. Open it if it is closed.
  async function openRangePicker(page: import('@playwright/test').Page) {
    const show = page.getByRole('button', { name: 'Show history' });
    const hide = page.getByRole('button', { name: 'Hide history' });
    await expect(show.or(hide)).toBeVisible({ timeout: 15000 });
    if (await show.isVisible()) await show.click();
    await expect(hide).toHaveAttribute('aria-expanded', 'true');
  }
  const preset = (page: import('@playwright/test').Page, name: string) =>
    page.getByRole('region', { name: 'Timeline' }).getByRole('radio', { name, exact: true });

  test('range preset buttons switch the timeline', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    // Click 7d
    await openRangePicker(page);
    await preset(page, '7d').click();
    await expect(preset(page, '7d')).toHaveAttribute('aria-checked', 'true');
    const card = page.getByTestId('share-card').first();
    await expect(card.locator('button[aria-label*=": "]')).toHaveCount(7);

    // Click 30d
    await preset(page, '30d').click();
    await expect(preset(page, '30d')).toHaveAttribute('aria-checked', 'true');
    await expect(preset(page, '7d')).toHaveAttribute('aria-checked', 'false');
    await expect(card.locator('button[aria-label*=": "]')).toHaveCount(30);

    await ctx.close();
  });

  test('clicking a day dot updates the entry list', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    await openRangePicker(page);
    // Day dots have aria-label "YYYY-MM-DD: status"; pick one that is not
    // today (today is the default and carries no ?date).
    const dots = page.getByTestId('share-card').first().locator('button[aria-label*=": "]:not([data-today])');
    await expect(dots.nth(1)).toBeVisible({ timeout: 10000 });
    const dotDate = (await dots.nth(0).getAttribute('aria-label'))!.split(':')[0].trim();
    await dots.nth(0).click();

    // The day lives in the URL, and the day control shows it.
    await expect(page).toHaveURL(new RegExp(`[?&]date=${dotDate}`));
    await expect(page.getByTestId('day-picker-trigger')).toHaveAttribute('data-date', dotDate);
    await expect(dots.nth(0)).toHaveAttribute('aria-pressed', 'true');

    await ctx.close();
  });

  test('custom date range works', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    await openRangePicker(page);
    await preset(page, 'Custom').click();

    // The start/end inputs and Apply appear
    await expect(page.getByTestId('range-start')).toBeVisible({ timeout: 3000 });
    await expect(page.getByTestId('range-end')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Apply' })).toBeVisible();

    await ctx.close();
  });

  test('clicking a timeline dot updates the selected date', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    // Use a 30-day range so there are more dots to click
    await openRangePicker(page);
    await preset(page, '30d').click();
    await expect(preset(page, '30d')).toHaveAttribute('aria-checked', 'true');

    // Day dots use aria-label="YYYY-MM-DD: status"; skip today, the default.
    const dots = page.getByTestId('share-card').first().locator('button[aria-label*=": "]:not([data-today])');
    const count = await dots.count();

    if (count < 2) {
      await ctx.close();
      test.skip();
      return;
    }

    // Click the first dot and capture which date it represents
    const firstDot = dots.first();
    const ariaLabel = await firstDot.getAttribute('aria-label');
    // aria-label format: "YYYY-MM-DD: status"
    const dotDate = ariaLabel?.split(':')[0]?.trim() ?? '';

    await firstDot.click();
    await page.waitForTimeout(300);

    // The Entries section header shows the selected date, formatted like the
    // date pill (src/lib/format.ts DAY_STYLES.short) in the app's English.
    if (dotDate) {
      const [y, m, d] = dotDate.split('-').map(Number);
      const shown = new Intl.DateTimeFormat('en', { weekday: 'short', month: 'short', day: 'numeric' }).format(new Date(y, m - 1, d));
      await expect(page.getByText(`${shown} — You`, { exact: true })).toBeVisible({ timeout: 5000 });
      await expect(page.getByTestId('day-picker-trigger')).toContainText(shown);
    }

    await ctx.close();
  });

  test('custom date range picker applies and updates the timeline', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    // Build a 14-day range ending today
    const today = new Date();
    const start = new Date(today);
    start.setDate(today.getDate() - 13);
    const fmt = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
    const startStr = fmt(start);
    const endStr = fmt(today);

    await openRangePicker(page);
    await preset(page, 'Custom').click();

    await page.getByTestId('range-start').fill(startStr);
    await page.getByTestId('range-end').fill(endStr);
    await page.getByRole('button', { name: 'Apply' }).click();

    // Custom stays the active choice, and the strip now spans exactly that range
    await expect(preset(page, 'Custom')).toHaveAttribute('aria-checked', 'true');
    const card = page.getByTestId('share-card').first();
    await expect(card.locator(`button[aria-label^="${startStr}:"]`)).toBeVisible({ timeout: 5000 });
    await expect(card.locator('button[aria-label*=": "]')).toHaveCount(14);

    await ctx.close();
  });
});
