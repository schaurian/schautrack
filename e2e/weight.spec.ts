import { test, expect } from '@playwright/test';
import { createIsolatedUser } from './fixtures/helpers';
import { chooseOption, selectedValue } from './fixtures/select';

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
let user: { email: string; password: string; id: string };

test.describe.serial('Weight Tracking', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('weight');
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

  // Weight is edited in the weight card's dialog with an explicit Save.
  const weightDialog = (page: import('@playwright/test').Page) => page.getByRole('dialog', { name: /^(Add|Edit) weight$/ });
  async function openWeight(page: import('@playwright/test').Page) {
    await page.getByRole('button', { name: /^(Add|Edit) weight$/ }).click({ timeout: 15000 });
    await expect(weightDialog(page)).toBeVisible();
    return weightDialog(page).getByLabel(/^Weight in (kg|lb)$/);
  }
  async function saveWeight(page: import('@playwright/test').Page) {
    await weightDialog(page).getByRole('button', { name: 'Save', exact: true }).click();
    await expect(page.getByText('Weight tracked')).toBeVisible({ timeout: 5000 });
    await expect(weightDialog(page)).toBeHidden();
  }
  async function deleteWeight(page: import('@playwright/test').Page) {
    await openWeight(page);
    await weightDialog(page).getByRole('button', { name: 'Delete weight entry' }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete', exact: true }).click();
    await expect(page.getByRole('alertdialog')).toBeHidden();
  }

  test('track and delete weight entry', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    // Nothing tracked yet: the card offers "Add weight" and no delete exists.
    await expect(page.getByRole('button', { name: 'Add weight' })).toBeVisible({ timeout: 10000 });
    const weightInput = await openWeight(page);
    await expect(weightDialog(page).getByRole('button', { name: 'Delete weight entry' })).toHaveCount(0);
    await weightInput.fill('75.5');
    await saveWeight(page);
    await expect(page.getByTestId('weight-value')).toContainText('75.5');

    // The delete control only exists in the dialog once the day has a weight,
    // and asks for confirmation before removing it.
    await openWeight(page);
    await weightDialog(page).getByRole('button', { name: 'Delete weight entry' }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Cancel' }).click();
    await expect(weightDialog(page)).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('weight-value')).toContainText('75.5');

    await deleteWeight(page);
    await expect(page.getByTestId('weight-value')).toHaveCount(0, { timeout: 5000 });
    await expect(page.getByRole('button', { name: 'Add weight' })).toBeVisible();

    await ctx.close();
  });

  test('weight entry overwrites on same day', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    await (await openWeight(page)).fill('70');
    await saveWeight(page);
    await expect(page.getByTestId('weight-value')).toContainText('70');
    // Wait for toast to clear before second save to avoid overlap
    await expect(page.getByText('Weight tracked')).not.toBeVisible({ timeout: 8000 });

    const again = await openWeight(page);
    await expect(again).toHaveValue('70');
    await again.fill('75');
    await saveWeight(page);
    await expect(page.getByTestId('weight-value')).toContainText('75', { timeout: 5000 });

    // Cleanup
    await deleteWeight(page);

    await ctx.close();
  });

  test('weight unit label reflects settings selection', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    // Go to Settings and switch the weight unit
    await page.goto(`${baseURL}/settings`);
    await page.waitForURL(/\/settings/);
    const weightUnitSelect = page.locator('#pref-weight-unit');
    await expect(weightUnitSelect).toBeVisible({ timeout: 5000 });
    const currentValue = await selectedValue(weightUnitSelect);
    const newValue = currentValue === 'kg' ? 'lb' : 'kg';
    await chooseOption(page, weightUnitSelect, newValue);
    await page.waitForTimeout(1500); // autosave debounce

    // Navigate to dashboard
    await page.goto(`${baseURL}/dashboard`);
    await page.waitForURL(/\/dashboard/);

    // Verify the weight input label changed
    const expectedLabel = newValue === 'kg' ? 'Weight in kg' : 'Weight in lb';
    await openWeight(page);
    await expect(weightDialog(page).getByLabel(expectedLabel, { exact: true })).toBeVisible({ timeout: 5000 });
    await page.keyboard.press('Escape');

    // Restore
    await page.goto(`${baseURL}/settings`);
    await page.waitForURL(/\/settings/);
    const restoreSelect = page.locator('#pref-weight-unit');
    await chooseOption(page, restoreSelect, currentValue);
    await page.waitForTimeout(1500);

    await ctx.close();
  });
});
