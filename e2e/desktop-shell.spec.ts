import { test, expect } from '@playwright/test';
import { createIsolatedUser, psql } from './fixtures/helpers';

// Desktop used to get an always-open inline entry form while mobile got the FAB
// and a sheet. There is one flow now: at lg the FAB is hidden and the header's
// "Add food" button (same name, same dialog) opens it, so only one is ever
// visible. The toast must not cover that header button.
const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
const DESKTOP_VIEWPORT = { width: 1440, height: 900 };
let user: { email: string; password: string; id: string };

test.describe('Desktop shell', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('desktop-shell');
    // The quick-add row renders nothing for a user with no saved foods, so seed
    // one — the point of the first test is that the row rides in the sheet.
    psql(`INSERT INTO saved_foods (user_id, name, amount) VALUES (${user.id}, 'Desk Oats', 190)`);
  });

  test.afterAll(() => {
    psql(`DELETE FROM saved_foods WHERE user_id = ${user.id}`);
  });

  async function login(page: import('@playwright/test').Page) {
    await page.goto(`${baseURL}/login`);
    await page.waitForLoadState('domcontentloaded');
    await page.getByLabel('Email').fill(user.email);
    await page.getByLabel('Password').fill(user.password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.waitForURL(/\/dashboard/, { timeout: 15000 });
  }

  test('the entry form is behind the header Add food button, not inline on the page', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] }, viewport: DESKTOP_VIEWPORT });
    const page = await ctx.newPage();
    await login(page);

    const fab = page.getByRole('button', { name: 'Add food' });
    await expect(fab).toBeVisible({ timeout: 15000 });
    // The one visible Add food is the header's; the FAB is lg:hidden.
    await expect(fab).not.toHaveAttribute('data-fab');
    await expect(page.locator('[data-fab]')).toBeHidden();
    expect(await fab.evaluate((el) => !!el.closest('header'))).toBe(true);
    // Nothing of the form is on the page until the sheet is opened.
    await expect(page.locator('input[placeholder="Breakfast, snack..."]')).toHaveCount(0);

    await fab.click();
    const dialog = page.getByRole('dialog', { name: 'Add food' });
    await expect(dialog).toBeVisible();
    await expect(dialog.locator('input[placeholder="Breakfast, snack..."]')).toBeVisible();
    // Quick add rides along in the sheet, same as on mobile.
    await expect(dialog.getByTestId('saved-foods-row')).toBeVisible();
    await expect(dialog.getByRole('button', { name: /Desk Oats/ })).toBeVisible();

    await page.keyboard.press('Escape');
    await expect(dialog).not.toBeVisible();
    await ctx.close();
  });

  test('the header button opens the dialog and tracks an entry', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] }, viewport: DESKTOP_VIEWPORT });
    const page = await ctx.newPage();
    await login(page);

    await page.getByRole('button', { name: 'Add food' }).click();
    const dialog = page.getByRole('dialog', { name: 'Add food' });
    await expect(dialog).toBeVisible();

    await dialog.locator('input[placeholder="Breakfast, snack..."]').fill('Desktop sheet food');
    await dialog.locator('[data-testid="entry-calories"]').first().fill('321');
    await dialog.getByRole('button', { name: 'Track' }).click();

    // Tracking closes the sheet and the entry lands in the list without a reload.
    await expect(dialog).not.toBeVisible({ timeout: 10000 });
    await expect(page.getByText('Desktop sheet food')).toBeVisible({ timeout: 10000 });

    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);
    await ctx.close();
  });

  test('the undo toast does not cover the header Add food button', async ({ browser }) => {
    // The toast sits bottom-centre, the button top-right: they must never meet,
    // so Add food stays tappable while Undo is offered.
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] }, viewport: DESKTOP_VIEWPORT });
    const page = await ctx.newPage();
    await login(page);

    await page.getByRole('button', { name: 'Add food' }).click();
    const dialog = page.getByRole('dialog', { name: 'Add food' });
    await dialog.locator('input[placeholder="Breakfast, snack..."]').fill('Desktop undo overlap');
    await dialog.locator('[data-testid="entry-calories"]').first().fill('123');
    await dialog.getByRole('button', { name: 'Track' }).click();
    await expect(page.getByText('Desktop undo overlap')).toBeVisible({ timeout: 10000 });

    await page.getByRole('button', { name: 'Entry actions' }).first().click();
    await page.getByRole('menuitem', { name: 'Delete entry' }).click();
    // Scope Undo to the toast and match its label exactly. Accessible-name
    // matching is substring-based and case-insensitive, so a bare
    // `{ name: 'Undo' }` on the page also matches the entry button named
    // "Desktop undo overlap" this test just created — and the two genuinely
    // coexist, because handleDelete() shows the toast before the invalidated
    // entry query has refetched the row away. That is a strict-mode violation,
    // not a wait: the locator resolves to 2 elements.
    const toast = page.locator('[data-sonner-toast]').first();
    const undo = toast.getByRole('button', { name: 'Undo', exact: true });
    await expect(undo).toBeVisible({ timeout: 10000 });

    const addBox = await page.getByRole('button', { name: 'Add food' }).boundingBox();
    expect(addBox).not.toBeNull();
    // Measured once the toast has slid in: mid-animation it is still moving.
    await expect.poll(async () => (await toast.boundingBox())?.y ?? -1).toBeGreaterThan(addBox!.y + addBox!.height);
    const toastBox = await toast.boundingBox();
    expect(toastBox).not.toBeNull();
    const overlaps = toastBox!.x < addBox!.x + addBox!.width && addBox!.x < toastBox!.x + toastBox!.width
      && toastBox!.y < addBox!.y + addBox!.height && addBox!.y < toastBox!.y + toastBox!.height;
    expect(overlaps, 'toast overlaps the header Add food button').toBe(false);
    // And the button still takes a click while the toast is up.
    await page.getByRole('button', { name: 'Add food' }).click();
    await expect(page.getByRole('dialog', { name: 'Add food' })).toBeVisible();

    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);
    await ctx.close();
  });
});
