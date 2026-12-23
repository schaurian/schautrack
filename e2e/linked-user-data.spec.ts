import { test, expect } from '@playwright/test';
import { psql, createIsolatedUser } from './fixtures/helpers';

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
let viewer: { email: string; password: string; id: string };
let owner: { email: string; password: string; id: string };

const TODAY = new Date().toLocaleDateString('en-CA', { timeZone: 'UTC' });

const TEST_NOTE_CONTENT = 'E2E linked-user note test';
const TEST_ENTRY_AMOUNT = 500;
const TEST_WEIGHT = 70.5;
const TEST_TODO_NAME = 'E2E linked-user todo';

test.describe('Linked User Data', () => {
  test.describe.configure({ mode: 'serial' });

  test.beforeAll(() => {
    viewer = createIsolatedUser('linked-data-viewer');
    owner = createIsolatedUser('linked-data-owner');

    // Enable todos and notes for the owner. The two log weight in different
    // units: the friend's reading must carry the friend's unit, not the viewer's.
    psql(`UPDATE users SET todos_enabled = true, notes_enabled = true, weight_unit = 'lb' WHERE id = ${owner.id}`);
    psql(`UPDATE users SET weight_unit = 'kg' WHERE id = ${viewer.id}`);

    // Ensure an accepted link exists from viewer to owner
    psql(`
      INSERT INTO account_links (requester_id, target_id, status)
      VALUES (${viewer.id}, ${owner.id}, 'accepted')
      ON CONFLICT DO NOTHING
    `);

    // Sharing is opt-in and defaults off; grant full sharing in both directions
    // so this spec's existing assertions (which predate granular sharing) pass.
    psql(`UPDATE account_links
      SET requester_shares = '{"nutrition":true,"weight":true,"todos":true,"notes":true}'::jsonb,
          target_shares    = '{"nutrition":true,"weight":true,"todos":true,"notes":true}'::jsonb
      WHERE (requester_id = ${viewer.id} AND target_id = ${owner.id})
         OR (requester_id = ${owner.id} AND target_id = ${viewer.id})`);

    // createIsolatedUser already cleaned data — insert fresh test data for the owner
    psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name) VALUES (${owner.id}, '${TODAY}', ${TEST_ENTRY_AMOUNT}, 'E2E test meal')`);
    psql(`INSERT INTO weight_entries (user_id, entry_date, weight) VALUES (${owner.id}, '${TODAY}', ${TEST_WEIGHT}) ON CONFLICT (user_id, entry_date) DO UPDATE SET weight = ${TEST_WEIGHT}`);
    psql(`INSERT INTO daily_notes (user_id, note_date, content) VALUES (${owner.id}, '${TODAY}', '${TEST_NOTE_CONTENT}') ON CONFLICT (user_id, note_date) DO UPDATE SET content = '${TEST_NOTE_CONTENT}'`);
    psql(`INSERT INTO todos (user_id, name, schedule) VALUES (${owner.id}, '${TEST_TODO_NAME}', '{"type":"daily"}') ON CONFLICT DO NOTHING`);
  });

  test.afterAll(() => {
    if (!viewer?.id || !owner?.id) return;
    psql(`DELETE FROM account_links WHERE (requester_id = ${viewer.id} AND target_id = ${owner.id}) OR (requester_id = ${owner.id} AND target_id = ${viewer.id})`);
  });

  /** Log in as the viewer and switch dashboard to the owner's data. */
  async function switchToOwner(page: import('@playwright/test').Page) {
    await page.goto(`${baseURL}/login`);
    await page.waitForLoadState('domcontentloaded');
    await page.getByLabel('Email').fill(viewer.email);
    await page.getByLabel('Password').fill(viewer.password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.waitForURL(/\/dashboard/, { timeout: 15000 });

    const timeline = page.getByText('Timeline');
    await timeline.scrollIntoViewIfNeeded({ timeout: 5000 });

    // Scope by the ShareCard root (data-testid), not by styling classes or DOM depth:
    // both move whenever the card's markup is restyled.
    const ownerCard = page.getByTestId('share-card').filter({ hasText: new RegExp(owner.email.split('@')[0], 'i') });
    await expect(ownerCard).toBeVisible({ timeout: 8000 });
    const todayDot = ownerCard.locator(`button[aria-label^="${TODAY}:"]`);
    await expect(todayDot).toBeVisible({ timeout: 5000 });
    await todayDot.click();

    await page.waitForTimeout(500);
  }

  test('view linked user entries — read-only, no Track button', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await switchToOwner(page);

    const entries = page.getByRole('region', { name: /^Entries\b/ });
    await entries.scrollIntoViewIfNeeded({ timeout: 5000 });
    await expect(entries).toBeVisible({ timeout: 5000 });
    await expect(entries.getByText('E2E test meal')).toBeVisible({ timeout: 5000 });
    await expect(entries.getByText(String(TEST_ENTRY_AMOUNT))).toBeVisible({ timeout: 5000 });

    // A friend's day is read-only: no add-food FAB or header button, so no way
    // into the entry form, and the view says so.
    await expect(page.getByText('Read-only', { exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Add food' })).toHaveCount(0);
    await expect(entries.getByRole('button', { name: 'Entry actions' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Track' })).not.toBeVisible({ timeout: 3000 });

    const deleteButton = entries.getByRole('button', { name: /delete/i });
    await expect(deleteButton).not.toBeVisible({ timeout: 2000 });
    await ctx.close();
  });

  test('view linked user weight', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await switchToOwner(page);

    const weightSection = page.getByRole('region', { name: /^Weight\b/ });
    await weightSection.scrollIntoViewIfNeeded({ timeout: 5000 });
    await expect(weightSection).toBeVisible({ timeout: 5000 });

    const value = weightSection.getByTestId('weight-value');
    await expect(value).toContainText(String(Number(TEST_WEIGHT)), { timeout: 5000 });
    // The friend logs in lb and the viewer in kg: "70.5 kg" would be a
    // different weight from the one they logged.
    await expect(value).toContainText('lb');
    await expect(value).not.toContainText('kg');

    // Read-only: no way to edit or delete their weight.
    await expect(weightSection.getByRole('button')).toHaveCount(0);
    await ctx.close();
  });

  test('view linked user todos', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await switchToOwner(page);

    const todosSection = page.locator('section').filter({ hasText: /Todos/ }).last();
    await todosSection.scrollIntoViewIfNeeded({ timeout: 5000 });
    await expect(todosSection).toBeVisible({ timeout: 5000 });

    await expect(page.getByText(TEST_TODO_NAME).first()).toBeVisible({ timeout: 8000 });
    await ctx.close();
  });

  test('view linked user notes — visible but not editable', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await switchToOwner(page);

    const notesSection = page.locator('section').filter({ hasText: /Notes/ }).last();
    await notesSection.scrollIntoViewIfNeeded({ timeout: 5000 });
    await expect(notesSection).toBeVisible({ timeout: 5000 });

    // The note card shows their note, with no way to edit it.
    await expect(notesSection.getByTestId('note-text')).toHaveText(TEST_NOTE_CONTENT, { timeout: 8000 });
    await expect(notesSection.getByRole('button')).toHaveCount(0);
    await expect(page.locator('textarea')).toHaveCount(0);
    await ctx.close();
  });
});
