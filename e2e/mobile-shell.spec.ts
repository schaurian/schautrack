import { test, expect } from '@playwright/test';
import { createIsolatedUser, psql } from './fixtures/helpers';

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
const MOBILE_VIEWPORT = { width: 390, height: 844 };
let user: { email: string; password: string; id: string };

test.describe('Mobile shell (redesign)', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('mobile-shell');
  });

  async function login(page: import('@playwright/test').Page) {
    await page.goto(`${baseURL}/login`);
    await page.waitForLoadState('domcontentloaded');
    await page.getByLabel('Email').fill(user.email);
    await page.getByLabel('Password').fill(user.password);
    await page.getByRole('button', { name: 'Log In' }).click();
    await page.waitForURL(/\/dashboard/, { timeout: 15000 });
  }

  test('bottom tabs navigate', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] }, viewport: MOBILE_VIEWPORT });
    const page = await ctx.newPage();
    await login(page);

    await page.getByRole('link', { name: 'Settings' }).click();
    await expect(page).toHaveURL(/\/settings/, { timeout: 10000 });
    await page.getByRole('link', { name: 'Today' }).click();
    await expect(page).toHaveURL(/\/dashboard/, { timeout: 10000 });
    await ctx.close();
  });

  test('FAB opens sheet and tracks an entry', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] }, viewport: MOBILE_VIEWPORT });
    const page = await ctx.newPage();
    await login(page);

    await page.getByRole('button', { name: 'Add food' }).click();
    const dialog = page.getByRole('dialog', { name: 'Add food' });
    await expect(dialog).toBeVisible();

    await dialog.locator('input[placeholder="Breakfast, snack..."]').fill('Sheet test food');
    await dialog.locator('[data-testid="entry-calories"]').first().fill('123');
    await dialog.getByRole('button', { name: 'Track' }).click();

    await expect(dialog).not.toBeVisible({ timeout: 10000 });
    await expect(page.getByText('Sheet test food')).toBeVisible({ timeout: 10000 });
    await ctx.close();
  });

  test('tracking a quick-add chip closes the sheet', async ({ browser }) => {
    // Quick add only exists inside the sheet, and tracking a chip
    // completes the task — so the sheet must go down, exactly as it does when
    // the form is submitted.
    psql(`DELETE FROM saved_foods WHERE user_id = ${user.id} AND name = 'Chip Food'`);
    psql(`INSERT INTO saved_foods (user_id, name, amount) VALUES (${user.id}, 'Chip Food', 210)`);

    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] }, viewport: MOBILE_VIEWPORT });
    const page = await ctx.newPage();
    await login(page);

    await page.getByRole('button', { name: 'Add food' }).click();
    const dialog = page.getByRole('dialog', { name: 'Add food' });
    await expect(dialog).toBeVisible();

    const chip = dialog.getByRole('button', { name: /Chip Food/ }).first();
    await expect(chip).toBeVisible({ timeout: 10000 });
    await chip.click();

    await expect(dialog).not.toBeVisible({ timeout: 10000 });
    // and it actually tracked
    await expect(page.getByText('Chip Food').first()).toBeVisible({ timeout: 10000 });

    psql(`DELETE FROM saved_foods WHERE user_id = ${user.id} AND name = 'Chip Food'`);
    await ctx.close();
  });

  // Add food never stacks a second dialog: the scanner and the saved-foods
  // manager are views inside it. Leaving one (Escape or phone Back) returns to
  // the form with what was typed still there; only then does Escape close.
  async function openScanner(page: import('@playwright/test').Page) {
    await page.getByRole('button', { name: 'Add food' }).click();
    const dialog = page.getByRole('dialog', { name: 'Add food' });
    await expect(dialog).toBeVisible();
    const name = dialog.getByRole('textbox', { name: 'Food name' });
    await name.fill('Typed before scanning');
    await dialog.getByRole('group', { name: 'Ways to add' }).getByRole('button', { name: 'Scan barcode' }).click();
    const scanner = dialog.locator('[data-modal-layer="scanner"]');
    await expect(scanner).toBeVisible({ timeout: 10000 });
    await expect(scanner.getByRole('heading', { name: 'Scan Barcode' })).toBeVisible({ timeout: 10000 });
    return { dialog, name, scanner };
  }

  test('the barcode scanner is a view inside Add food; Escape returns to the form', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] }, viewport: MOBILE_VIEWPORT });
    const page = await ctx.newPage();
    await login(page);
    const { dialog, name, scanner } = await openScanner(page);

    // One dialog on screen, not two.
    await expect(page.getByRole('dialog')).toHaveCount(1);

    await page.keyboard.press('Escape');
    await expect(scanner).toBeHidden({ timeout: 5000 });
    await expect(dialog).toBeVisible();
    await expect(name).toHaveValue('Typed before scanning');

    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden({ timeout: 5000 });
    await ctx.close();
  });

  test('phone Back in the scanner returns to the form, not off the dashboard', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] }, viewport: MOBILE_VIEWPORT });
    const page = await ctx.newPage();
    await login(page);
    const { dialog, name, scanner } = await openScanner(page);

    await page.goBack();
    await expect(scanner).toBeHidden({ timeout: 5000 });
    await expect(dialog).toBeVisible();
    await expect(name).toHaveValue('Typed before scanning');
    await expect(page).toHaveURL(/\/dashboard/);

    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden({ timeout: 5000 });
    await ctx.close();
  });

  test('managing quick foods is a view inside Add food; Escape returns to the form', async ({ browser }) => {
    psql(`DELETE FROM saved_foods WHERE user_id = ${user.id} AND name = 'Quick Oats'`);
    psql(`INSERT INTO saved_foods (user_id, name, amount) VALUES (${user.id}, 'Quick Oats', 180)`);

    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] }, viewport: MOBILE_VIEWPORT });
    const page = await ctx.newPage();
    await login(page);

    await page.getByRole('button', { name: 'Add food' }).click();
    const dialog = page.getByRole('dialog', { name: 'Add food' });
    await expect(dialog).toBeVisible();
    const name = dialog.getByRole('textbox', { name: 'Food name' });
    await name.fill('Typed before managing');

    await dialog.getByTestId('saved-foods-row').getByRole('button', { name: 'Manage', exact: true }).click();
    const manage = dialog.locator('[data-modal-layer="saved-foods"]');
    await expect(manage).toBeVisible({ timeout: 10000 });
    await expect(manage.getByRole('button', { name: 'Quick Oats', exact: true })).toBeVisible({ timeout: 10000 });
    await expect(page.getByRole('dialog')).toHaveCount(1);

    await page.keyboard.press('Escape');
    await expect(manage).toBeHidden({ timeout: 5000 });
    await expect(dialog).toBeVisible();
    await expect(name).toHaveValue('Typed before managing');

    // Phone Back works the same way from the manager.
    await dialog.getByRole('button', { name: 'Saved foods', exact: true }).click();
    await expect(manage).toBeVisible({ timeout: 10000 });
    await page.goBack();
    await expect(manage).toBeHidden({ timeout: 5000 });
    await expect(dialog).toBeVisible();
    await expect(name).toHaveValue('Typed before managing');

    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden({ timeout: 5000 });

    psql(`DELETE FROM saved_foods WHERE user_id = ${user.id} AND name = 'Quick Oats'`);
    await ctx.close();
  });

  test('phone Back closes Add food and stays on the dashboard', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] }, viewport: MOBILE_VIEWPORT });
    const page = await ctx.newPage();
    await login(page);

    await page.getByRole('button', { name: 'Add food' }).click();
    const dialog = page.getByRole('dialog', { name: 'Add food' });
    await expect(dialog).toBeVisible();

    await page.goBack();
    await expect(dialog).toBeHidden({ timeout: 5000 });
    await expect(page).toHaveURL(/\/dashboard/);
    await expect(page.getByRole('button', { name: 'Add food' })).toBeVisible();
    await ctx.close();
  });

  test('a new quick food is created with its values in one step', async ({ browser }) => {
    psql(`DELETE FROM saved_foods WHERE user_id = ${user.id} AND name = 'Rye Toast'`);
    // Seeded so the manager has a list to sit above (Saved foods is always one
    // tap away in Add food, but the chips row only renders with foods).
    psql(`INSERT INTO saved_foods (user_id, name, amount) VALUES (${user.id}, 'Seed Food', 100)
          ON CONFLICT DO NOTHING`);

    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] }, viewport: MOBILE_VIEWPORT });
    const page = await ctx.newPage();
    await login(page);

    await page.getByRole('button', { name: 'Add food' }).click();
    await page.getByRole('dialog', { name: 'Add food' }).getByRole('button', { name: 'Saved foods', exact: true }).click();
    const manage = page.locator('[data-modal-layer="saved-foods"]');
    await expect(manage).toBeVisible({ timeout: 10000 });

    // The draft is a saved-food row: same frame, same pills, name focused. Its
    // values are fillable through the very same pills as a saved row's.
    await manage.getByRole('button', { name: /New/ }).click();
    const draft = manage.getByTestId('saved-food-draft');
    await page.keyboard.type('Rye Toast');

    await draft.getByRole('button', { name: /^Calories/ }).click();
    await page.keyboard.type('160');
    await page.keyboard.press('Enter');
    await draft.getByRole('button', { name: /^Protein/ }).click();
    await page.keyboard.type('6');
    await page.keyboard.press('Enter');

    await draft.getByRole('button', { name: 'Add', exact: true }).click();

    await expect(manage.getByRole('button', { name: 'Rye Toast', exact: true })).toBeVisible({ timeout: 10000 });

    // Persisted with the values, not just the name.
    await expect.poll(() => psql(
      `SELECT amount || '/' || protein_g FROM saved_foods WHERE user_id = ${user.id} AND name = 'Rye Toast'`,
    ), { timeout: 10000 }).toBe('160/6');

    psql(`DELETE FROM saved_foods WHERE user_id = ${user.id} AND name IN ('Rye Toast', 'Seed Food')`);
    await ctx.close();
  });

  test('sheet closes via Escape and backdrop stays consistent', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] }, viewport: MOBILE_VIEWPORT });
    const page = await ctx.newPage();
    await login(page);

    await page.getByRole('button', { name: 'Add food' }).click();
    const dialog = page.getByRole('dialog', { name: 'Add food' });
    await expect(dialog).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(dialog).not.toBeVisible();
    await ctx.close();
  });

  test('the undo toast clears the FAB', async ({ browser }) => {
    // Toast and FAB are both bottom-right fixed; the toast paints above the FAB
    // (z-200 vs z-60), so at equal offsets Undo lands on top of the + button.
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] }, viewport: MOBILE_VIEWPORT });
    const page = await ctx.newPage();
    await login(page);

    await page.getByRole('button', { name: 'Add food' }).click();
    const dialog = page.getByRole('dialog', { name: 'Add food' });
    await dialog.locator('input[placeholder="Breakfast, snack..."]').fill('Undo overlap');
    await dialog.locator('[data-testid="entry-calories"]').first().fill('123');
    await dialog.getByRole('button', { name: 'Track' }).click();
    await expect(page.getByText('Undo overlap')).toBeVisible({ timeout: 10000 });

    // Delete lives in the row's "Entry actions" menu; the newest row is first.
    await page.getByRole('button', { name: 'Entry actions' }).first().click();
    await page.getByRole('menuitem', { name: 'Delete entry' }).click();
    // Scope Undo to the toast and match its label exactly. Accessible-name
    // matching is substring-based and case-insensitive, so a bare
    // `{ name: 'Undo' }` on the page also matches the entry button named
    // "Undo overlap" this test just created — and the two genuinely coexist,
    // because handleDelete() shows the toast before the invalidated entry
    // query has refetched the row away. That is a strict-mode violation, not a
    // wait: the locator resolves to 2 elements.
    const toast = page.locator('[data-sonner-toast]').first();
    const undo = toast.getByRole('button', { name: 'Undo', exact: true });
    await expect(undo).toBeVisible({ timeout: 10000 });

    const fabBox = await page.getByRole('button', { name: 'Add food' }).boundingBox();
    expect(fabBox).not.toBeNull();
    // Measured once the toast has slid in: mid-animation it is still on its
    // way up from the bottom edge.
    await expect
      .poll(async () => { const b = await toast.boundingBox(); return b ? b.y + b.height : Infinity; })
      .toBeLessThanOrEqual(fabBox!.y);
    const toastBox = await toast.boundingBox();
    expect(toastBox).not.toBeNull();
    // The toast stack sits fully above the FAB, so Undo stays tappable.
    expect(toastBox!.y + toastBox!.height).toBeLessThanOrEqual(fabBox!.y);

    await ctx.close();
  });

  test('account tab reaches logout in one tap', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] }, viewport: MOBILE_VIEWPORT });
    const page = await ctx.newPage();
    await login(page);

    // Account is its own tab, so /account is one tap from anywhere — it is not
    // reached by going through Settings.
    await page.getByRole('link', { name: 'Account' }).click();
    await page.waitForURL(/\/account/, { timeout: 10000 });
    await page.getByRole('button', { name: 'Logout' }).click();
    await expect(page).toHaveURL(/\/login/, { timeout: 10000 });
    await ctx.close();
  });
});
