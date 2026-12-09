import { test, expect } from '@playwright/test';
import { createIsolatedUser } from './fixtures/helpers';

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
let user: { email: string; password: string; id: string };

/** Find the Daily Notes settings card and its toggle button. */
async function getNotesToggle(page: import('@playwright/test').Page) {
  // Settings -> Goals & tracking: a switch row (data-testid="note-settings-card")
  // with no heading of its own; scroll to the row, toggle the switch.
  const heading = page.getByTestId('note-settings-card');
  const toggle = page.getByRole('switch', { name: 'Daily notes' });
  return { heading, toggle };
}

type Page = import('@playwright/test').Page;

/**
 * The note is a card on the dashboard; "Add a note" / "Edit note" opens the
 * editor in a dialog with an explicit Save. Returns the dialog's textarea, or
 * null when the day has no note card (notes disabled).
 */
async function openNoteEditor(page: Page) {
  const opener = page.getByRole('button', { name: /^(Add a note|Edit note)$/ });
  await opener.scrollIntoViewIfNeeded({ timeout: 15000 }).catch(() => {});
  if (!(await opener.isVisible({ timeout: 15000 }).catch(() => false))) return null;
  await opener.click();
  const dialog = page.getByRole('dialog', { name: /^(Add a note|Edit note)$/ });
  await expect(dialog).toBeVisible();
  return dialog.locator('textarea[placeholder*="Write a note"]');
}

/** Save the open note dialog and wait for it to close with the Saved toast. */
async function saveNote(page: Page) {
  const dialog = page.getByRole('dialog', { name: /^(Add a note|Edit note)$/ });
  await dialog.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(dialog).toBeHidden({ timeout: 5000 });
}

/** Write `text` as the day's note through the dialog. */
async function writeNote(page: Page, text: string) {
  const textarea = await openNoteEditor(page);
  expect(textarea, 'note card is on the dashboard').not.toBeNull();
  await textarea!.fill(text);
  await saveNote(page);
}

test.describe.serial('Daily notes', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('notes');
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

  test('enable notes and write a note', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page, '/settings');

    const { heading, toggle } = await getNotesToggle(page);
    await heading.scrollIntoViewIfNeeded();

    // Ensure notes are enabled
    // The switch's own state says whether notes are on; its description is always shown.
    await expect(toggle).toBeVisible({ timeout: 10000 });
    if ((await toggle.getAttribute('aria-checked')) !== 'true') {
      await toggle.click();
      await expect(toggle).toBeChecked();
    }

    // Go to dashboard
    await page.goto(`${baseURL}/dashboard`);
    await page.waitForURL(/\/dashboard/);

    // Write a note through the dialog; Save confirms with a toast.
    const testNote = `E2E test note ${Date.now()}`;
    await writeNote(page, testNote);
    await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 5000 });
    await expect(page.getByTestId('note-text')).toHaveText(testNote);

    // Reload and verify persistence: the card shows it and the editor starts from it.
    await page.reload();
    await page.waitForURL(/\/dashboard/);
    await page.waitForLoadState('domcontentloaded');
    await expect(page.getByTestId('note-text')).toHaveText(testNote, { timeout: 10000 });
    const reloaded = await openNoteEditor(page);
    await expect(reloaded!).toHaveValue(testNote);

    // Cancel discards the draft.
    await reloaded!.fill('not kept');
    await page.getByRole('dialog', { name: 'Edit note' }).getByRole('button', { name: 'Cancel' }).click();
    await expect(page.getByTestId('note-text')).toHaveText(testNote);

    // Clear the note
    const again = await openNoteEditor(page);
    await again!.fill('');
    await saveNote(page);
    await expect(page.getByTestId('note-text')).toHaveCount(0);

    await ctx.close();
  });

  test('notes are date-specific', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    if (!(await openNoteEditor(page))) {
      test.skip(true, 'Notes not enabled for test user');
      return;
    }
    await page.keyboard.press('Escape');

    // Write note for today
    const todayNote = `Today note ${Date.now()}`;
    await writeNote(page, todayNote);
    await expect(page.getByTestId('note-text')).toHaveText(todayNote);

    // The previous day has its own (empty) note.
    await page.getByRole('button', { name: 'Previous day' }).click();
    await expect(page.getByTestId('note-text')).toHaveCount(0, { timeout: 5000 });
    const other = await openNoteEditor(page);
    await expect(other!).toHaveValue('');
    await page.keyboard.press('Escape');

    // And today's is still there.
    await page.getByRole('button', { name: 'Next day' }).click();
    await expect(page.getByTestId('note-text')).toHaveText(todayNote, { timeout: 5000 });
    await writeNote(page, '');

    await ctx.close();
  });

  test('disable notes hides editor', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page, '/settings');

    const { heading, toggle } = await getNotesToggle(page);
    await heading.scrollIntoViewIfNeeded();

    // Ensure notes are enabled first
    await expect(toggle).toBeVisible({ timeout: 10000 });
    if ((await toggle.getAttribute('aria-checked')) !== 'true') {
      await toggle.click();
      await expect(toggle).toBeChecked();
    }

    // Disable notes
    await toggle.click();
    await expect(toggle).not.toBeChecked();

    // Go to dashboard — note editor should not be visible
    await page.goto(`${baseURL}/dashboard`);
    await page.waitForURL(/\/dashboard/);
    await expect(page.getByTestId('day-picker-trigger')).toBeVisible({ timeout: 10000 });
    await expect(page.getByRole('button', { name: /^(Add a note|Edit note)$/ })).toHaveCount(0);
    await expect(page.getByTestId('note-text')).toHaveCount(0);

    // Re-enable notes for other tests
    await page.goto(`${baseURL}/settings`);
    await page.waitForURL(/\/settings/);
    const { heading: h2, toggle: t2 } = await getNotesToggle(page);
    await h2.scrollIntoViewIfNeeded();
    await t2.click();
    await expect(t2).toBeChecked();

    await ctx.close();
  });

  test('Save shows the Saved confirmation', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    const textarea = await openNoteEditor(page);
    if (!textarea) {
      test.skip(true, 'Notes not enabled for test user');
      return;
    }
    await textarea.fill(`Save test ${Date.now()}`);
    await saveNote(page);
    await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 8000 });

    // Clean up
    await writeNote(page, '');
    await ctx.close();
  });

  test('clearing note removes it after reload', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    if (!(await openNoteEditor(page))) {
      test.skip(true, 'Notes not enabled for test user');
      return;
    }
    await page.keyboard.press('Escape');

    const noteContent = `Clear test ${Date.now()}`;
    await writeNote(page, noteContent);
    await expect(page.getByTestId('note-text')).toHaveText(noteContent);

    await writeNote(page, '');
    await expect(page.getByTestId('note-text')).toHaveCount(0);

    // Reload and verify the note is empty
    await page.reload();
    await page.waitForURL(/\/dashboard/);
    await page.waitForLoadState('domcontentloaded');
    const reloaded = await openNoteEditor(page);
    await expect(reloaded!).toHaveValue('', { timeout: 10000 });
    await expect(page.getByTestId('note-text')).toHaveCount(0);

    await ctx.close();
  });

  test('character limit is enforced', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await loginAndGo(page);

    const textarea = await openNoteEditor(page);
    if (!textarea) {
      test.skip(true, 'Notes not enabled for test user');
      return;
    }

    // Check maxLength attribute
    await expect(textarea).toHaveAttribute('maxLength', '10000');

    // The counter shows only near the limit (design review r1 #10).
    await textarea.fill('abc');
    await expect(page.getByTestId('note-count')).toHaveCount(0);
    await textarea.fill('x'.repeat(9000));
    await expect(page.getByRole('dialog').getByTestId('note-count')).toContainText('9000');
    await page.keyboard.press('Escape');

    await ctx.close();
  });
});
