import { test, expect } from '@playwright/test';
import { psql, createIsolatedUser, loginUser } from './fixtures/helpers';

/**
 * Keyboard and focus behaviour axe cannot see: where focus goes after a
 * delete, the add-food dialog's focus handling, the date pill, inline-edit
 * feedback. The axe passes themselves, over every screen in both themes and
 * both sizes, live in a11y-matrix.spec.ts and a11y-register.spec.ts.
 */

const TODAY = new Date().toLocaleDateString('en-CA', { timeZone: 'UTC' });

let user: { email: string; password: string; id: string };

function seedEntries(names: string[]) {
  psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);
  for (const [i, name] of names.entries()) {
    psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, protein_g, entry_name, created_at)
          VALUES (${user.id}, '${TODAY}', ${100 * (i + 1)}, 10, '${name}', now() - interval '${names.length - i} minutes')`);
  }
}

test.describe('Accessibility', () => {
  test.describe.configure({ mode: 'serial' });

  test.beforeAll(() => {
    user = createIsolatedUser('a11y');
    psql(`UPDATE users SET timezone = 'UTC', onboarding_completed_at = now() WHERE id = ${user.id}`);
  });

  test.afterAll(() => {
    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);
  });

  test('day picker is a named, focus-ringed button and Tab never lands on a hidden date input', async ({ browser }) => {
    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/dashboard');
    const trigger = page.getByRole('button', { name: 'Choose a date, Today selected' });
    await expect(trigger).toBeVisible({ timeout: 15000 });

    // Tab from the top of the page until the day picker takes focus. On the
    // way, focus must never sit on a date input that is not a visible field
    // of a form: the old date pill hid one behind itself.
    let reached = false;
    for (let i = 0; i < 40 && !reached; i++) {
      await page.keyboard.press('Tab');
      const where = await page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        if (el?.matches('input[type="date"]') && !el.closest('form')) return 'hidden-date-input';
        if (el?.getAttribute('data-testid') === 'day-picker-trigger') return 'trigger';
        return '';
      });
      expect(where).not.toBe('hidden-date-input');
      reached = where === 'trigger';
    }
    expect(reached).toBe(true);
    // The shadcn focus ring is a box-shadow (ring-[3px]), not the UA outline.
    const shadow = await trigger.evaluate((el) => getComputedStyle(el).boxShadow);
    expect(shadow).not.toBe('none');
    // The next Tab moves on to "Next day" (disabled on today) or past it, never into a date input.
    await page.keyboard.press('Tab');
    expect(await page.evaluate(() => (document.activeElement as HTMLElement | null)?.matches('input[type="date"]'))).toBe(false);
    await ctx.close();
  });

  test('add-food dialog focuses the first field and returns focus to the FAB', async ({ browser }) => {
    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/dashboard');
    const fab = page.getByRole('button', { name: 'Add food' });
    await fab.focus();
    await page.keyboard.press('Enter');
    const dialog = page.getByRole('dialog', { name: 'Add food' });
    await expect(dialog.getByRole('textbox', { name: 'Food name' })).toBeFocused();

    // Shift+Tab from the first tabbable element wraps to the last, inside.
    for (let i = 0; i < 30; i++) {
      await page.keyboard.press('Shift+Tab');
      expect(await dialog.evaluate((d) => d.contains(document.activeElement))).toBe(true);
    }

    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden();
    await expect(fab).toBeFocused();
    await ctx.close();
  });

  test('on touch the add-food dialog focuses its heading, so no keyboard pops up', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] }, hasTouch: true, isMobile: true, viewport: { width: 390, height: 844 } });
    const page = await ctx.newPage();
    await page.goto('/login');
    await page.getByLabel('Email').fill(user.email);
    await page.getByLabel('Password').fill(user.password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.waitForURL('**/dashboard', { timeout: 15000 });
    expect(await page.evaluate(() => matchMedia('(pointer: coarse)').matches)).toBe(true);

    await page.getByRole('button', { name: 'Add food' }).tap();
    const dialog = page.getByRole('dialog', { name: 'Add food' });
    await expect(dialog.getByRole('heading', { name: 'Add food' })).toBeFocused();
    expect(await page.evaluate(() => document.activeElement?.tagName)).not.toBe('INPUT');
    await ctx.close();
  });

  test('deleting an entry keeps keyboard focus in the list', async ({ browser }) => {
    seedEntries(['Apple', 'Oatmeal']);
    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/dashboard');
    await expect(page.getByRole('button', { name: 'Oatmeal' })).toBeVisible({ timeout: 15000 });

    // Delete lives in each row's "Entry actions" menu: Enter opens it, End
    // reaches Delete (the last item), Enter selects it.
    const actions = page.getByRole('button', { name: 'Entry actions' });
    const deleteFromMenu = async () => {
      await page.keyboard.press('Enter');
      // Wait for the menu to take focus before End, or End lands on the page.
      await expect(page.getByRole('menuitem').first()).toBeFocused();
      await page.keyboard.press('End');
      await expect(page.getByRole('menuitem', { name: 'Delete entry' })).toBeFocused();
      await page.keyboard.press('Enter');
    };
    await actions.first().focus();
    await deleteFromMenu();
    await expect(actions).toHaveCount(1);
    await expect(actions.first()).toBeFocused();

    // Past the double-press window, a deliberate second delete goes through.
    await page.waitForTimeout(500);
    await deleteFromMenu();
    await expect(actions).toHaveCount(0);
    await expect(page.getByRole('heading', { name: 'Entries' })).toBeFocused();
    await ctx.close();
  });

  test('a held Enter deletes only one entry', async ({ browser }) => {
    seedEntries(['Apple', 'Oatmeal', 'Pasta']);
    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/dashboard');
    const deletes = page.getByRole('button', { name: 'Entry actions' });
    await expect(deletes).toHaveCount(3, { timeout: 15000 });

    // Open the first row's menu and move to Delete; then hold Enter on it.
    // keyboard.down on a key that is already down sends repeat: true, spaced
    // like a real key repeat (well past the double-press window).
    await deletes.first().focus();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('menuitem').first()).toBeFocused();
    await page.keyboard.press('End');
    await expect(page.getByRole('menuitem', { name: 'Delete entry' })).toBeFocused();
    await page.keyboard.down('Enter');
    for (let i = 0; i < 3; i++) {
      await page.waitForTimeout(500);
      await page.keyboard.down('Enter');
    }
    await page.keyboard.up('Enter');
    await expect(deletes).toHaveCount(2);
    await page.waitForTimeout(500);
    await expect(deletes).toHaveCount(2);
    await expect(deletes.first()).toBeFocused();

    // The double-press window (a second keyboard delete within 400ms) is
    // covered by EntryList.focus.test.tsx with a controlled clock: here the
    // gap would depend on how fast the delete request returns.
    await ctx.close();
  });

  test('an inline edit confirms the save without a toast', async ({ browser }) => {
    seedEntries(['Apple']);
    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/dashboard');
    await page.getByRole('button', { name: /^Calories.*kcal$/ }).first().click({ timeout: 15000 });
    const input = page.getByRole('textbox', { name: 'Calories for Apple' });
    await input.fill('321');
    await input.press('Enter');

    await expect(page.getByTestId('entry-saved')).toBeVisible();
    await expect(page.locator('[aria-live="polite"]').filter({ hasText: 'Calories for Apple saved' })).toHaveCount(1);
    await expect(page.getByRole('button', { name: /^Calories.*kcal$/ }).first()).toBeFocused();
    await ctx.close();
  });
});
