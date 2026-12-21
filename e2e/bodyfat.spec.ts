import { test, expect } from '@playwright/test';
import { createIsolatedUser, psql } from './fixtures/helpers';

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
let user: { email: string; password: string; id: string };

type Page = import('@playwright/test').Page;

// Weight and body fat are edited in the weight card's dialog, with an explicit Save.
const weightInput = '#weight-input';
const bodyFatInput = '#body-fat-input';
const weightDialog = (page: Page) => page.getByRole('dialog', { name: /^(Add|Edit) weight$/ });

async function openWeight(page: Page) {
  await page.getByRole('button', { name: /^(Add|Edit) weight$/ }).click({ timeout: 15000 });
  await expect(weightDialog(page)).toBeVisible();
  return weightDialog(page);
}

async function saveWeight(page: Page, toast: string) {
  await weightDialog(page).getByRole('button', { name: 'Save', exact: true }).click();
  await expect(page.getByText(toast)).toBeVisible({ timeout: 5000 });
  await expect(weightDialog(page)).toBeHidden();
}

test.describe.serial('Body Fat Tracking', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('bodyfat');
    // The field is opt-in. The first test drives the toggle through the UI;
    // the rest start from it already on, so they cover the tracking flow
    // instead of re-testing the setting.
    psql(`UPDATE users SET body_fat_enabled = true WHERE id = ${user.id}`);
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

  test('the settings toggle governs whether the field appears', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    psql(`UPDATE users SET body_fat_enabled = false WHERE id = ${user.id}`);
    await loginAndGo(page);

    await openWeight(page);
    await expect(page.locator(weightInput)).toBeVisible();
    await expect(page.locator(bodyFatInput)).toHaveCount(0);
    await page.keyboard.press('Escape');

    await page.goto(`${baseURL}/settings`);
    await page.waitForURL(/\/settings/);
    const toggle = page.locator('[data-testid="body-fat-settings-card"] [role="switch"]');
    await expect(toggle).toHaveAttribute('aria-checked', 'false', { timeout: 10000 });
    await toggle.click();
    await expect(toggle).toHaveAttribute('aria-checked', 'true', { timeout: 5000 });

    await page.goto(`${baseURL}/dashboard`);
    await openWeight(page);
    await expect(page.getByLabel('Body fat percentage')).toHaveCount(1, { timeout: 10000 });

    await ctx.close();
  });

  test('body fat is disabled until the day has a weight', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    // A body-fat reading belongs to a weight: with no weight for the day (and
    // none typed) there is nothing to attach it to, and the dialog never
    // pre-fills the *previous* weight, which would write a stale one to today.
    await openWeight(page);
    const bodyFat = page.locator(bodyFatInput);
    await expect(page.locator(weightInput)).toHaveValue('');
    await expect(bodyFat).toBeDisabled({ timeout: 10000 });

    await page.locator(weightInput).fill('80');
    await expect(bodyFat).toBeEnabled();
    await page.locator(weightInput).fill('');
    await expect(bodyFat).toBeDisabled();

    await page.locator(weightInput).fill('80');
    await saveWeight(page, 'Weight tracked');
    await expect(page.getByTestId('weight-value')).toContainText('80');

    // The day has a weight now: the field is usable straight away.
    await openWeight(page);
    await expect(page.locator(bodyFatInput)).toBeEnabled();
    await page.keyboard.press('Escape');

    await ctx.close();
  });

  test('track, persist and clear a body-fat reading', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    await openWeight(page);
    await page.locator(bodyFatInput).fill('24.3');
    await saveWeight(page, 'Body fat tracked');

    // Reload rather than trusting the in-memory value — this is the assertion
    // that it reached the database.
    await page.reload();
    await expect(page.getByTestId('body-fat-value')).toHaveText(/24\.3/, { timeout: 10000 });
    await openWeight(page);
    await expect(page.locator(bodyFatInput)).toHaveValue('24.3');

    // A weight-only save must not wipe the reading: the upsert leaves body fat
    // alone unless the request explicitly carries the field.
    await page.locator(weightInput).fill('79.5');
    await saveWeight(page, 'Weight tracked');
    await page.reload();
    await expect(page.getByTestId('body-fat-value')).toHaveText(/24\.3/, { timeout: 10000 });

    // Emptying the field clears the column rather than being ignored.
    await openWeight(page);
    await page.locator(bodyFatInput).fill('');
    await saveWeight(page, 'Body fat removed');
    await page.reload();
    await expect(page.getByTestId('weight-value')).toBeVisible({ timeout: 10000 });
    await expect(page.getByTestId('body-fat-value')).toHaveCount(0);
    await openWeight(page);
    await expect(page.locator(bodyFatInput)).toHaveValue('');

    await ctx.close();
  });

  test('plan shows composition derived from the reading', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    await openWeight(page);
    await page.locator(bodyFatInput).fill('25');
    await saveWeight(page, 'Body fat tracked');

    await page.goto(`${baseURL}/plan`);
    await page.waitForURL(/\/plan/);

    await expect(page.getByText('Body fat', { exact: true })).toBeVisible({ timeout: 10000 });
    await expect(page.getByText('25.0')).toBeVisible({ timeout: 5000 });
    // 79.5 kg at 25% -> 59.6 lean / 19.9 fat (rounded to one decimal server-side).
    await expect(page.getByText('59.6 kg lean · 19.9 kg fat')).toBeVisible({ timeout: 5000 });

    await ctx.close();
  });
});
