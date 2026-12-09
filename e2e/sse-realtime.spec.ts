import { test, expect } from '@playwright/test';
import { psql, createIsolatedUser, openAddFood } from './fixtures/helpers';

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
let user: { email: string; password: string; id: string };

test.describe('SSE Real-time Updates', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('sse');
  });

  /**
   * Log in and wait until the tab is actually *subscribed* to the event stream.
   *
   * The broker fans out only to clients it currently holds a channel for
   * (internal/sse/broker.go: Subscribe / getTargets). An event broadcast before
   * a tab's EventSource exists is therefore lost for good — nothing replays it
   * on connect, so the observing tab waits out its whole timeout on an update
   * that will never arrive.
   *
   * Reaching /dashboard is far too early a signal: `useSSE` only opens
   * `/events/entries` once App has mounted, several hundred ms of hydration and
   * initial queries later. Every "propagates via SSE" test was racing that gap,
   * and the todo test papered over it with `waitForTimeout(2000)`.
   *
   * Waiting on the stream's response instead closes the gap deterministically:
   * the handler flushes those headers and then subscribes the channel with no
   * I/O in between. Armed before the login so a fast connect cannot slip past.
   */
  async function loginAndGo(page: import('@playwright/test').Page, targetPath = '/dashboard') {
    const streamOpen = page.waitForResponse(
      (res) => res.url().includes('/events/entries') && res.status() === 200,
      { timeout: 30000 },
    );
    await page.goto(`${baseURL}/login`);
    await page.waitForLoadState('domcontentloaded');
    await page.getByLabel('Email').fill(user.email);
    await page.getByLabel('Password').fill(user.password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.waitForURL(/\/dashboard/, { timeout: 15000 });
    await streamOpen;
    if (targetPath !== '/dashboard') {
      await page.goto(`${baseURL}${targetPath}`);
      await page.waitForURL(new RegExp(targetPath), { timeout: 10000 });
    }
  }

  test('entry appears in second tab via SSE', async ({ browser }) => {
    const contextA = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const contextB = await browser.newContext({ storageState: { cookies: [], origins: [] } });

    const pageA = await contextA.newPage();
    const pageB = await contextB.newPage();

    await loginAndGo(pageA);
    await loginAndGo(pageB);

    // Add an entry on page A
    await openAddFood(pageA);
    await pageA.locator('input[placeholder="Breakfast, snack..."]').fill('SSE Test Entry');

    const calInput = pageA.locator('[data-testid="entry-calories"]').first();
    const isReadonly = await calInput.getAttribute('readonly');
    if (isReadonly !== null) {
      await pageA.locator('input[data-testid^="entry-macro-"]').first().fill('25');
    } else {
      await calInput.fill('123');
    }

    await pageA.locator('form button[type="submit"]').click();
    await expect(pageA.getByText('Entry tracked')).toBeVisible({ timeout: 5000 });

    // Page B should receive the update via SSE without reloading
    await expect(pageB.getByText('SSE Test Entry')).toBeVisible({ timeout: 10000 });

    // Clean up: delete the entry on page A
    const entryText = pageA.getByText('SSE Test Entry');
    await entryText.scrollIntoViewIfNeeded({ timeout: 5000 });
    const entryRow = pageA.locator('[data-entry-row]').filter({ hasText: 'SSE Test Entry' });
    await entryRow.getByRole('button', { name: 'Entry actions' }).click();
    await pageA.getByRole('menuitem', { name: 'Delete entry' }).click();
    await expect(pageA.getByText('SSE Test Entry')).not.toBeVisible({ timeout: 5000 });

    await contextA.close();
    await contextB.close();
  });

  test('todo completion propagates via SSE', async ({ browser }) => {
    const todoId = psql(
      `INSERT INTO todos (user_id, name, schedule) VALUES (${user.id}, 'SSE Todo Test', '{"type":"daily"}') RETURNING id`
    );

    const contextA = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const contextB = await browser.newContext({ storageState: { cookies: [], origins: [] } });

    const pageA = await contextA.newPage();
    const pageB = await contextB.newPage();

    await loginAndGo(pageA);
    await loginAndGo(pageB);

    // No sleep needed to let the streams settle — loginAndGo already waited for
    // each tab's /events/entries response, which is what that guessed at.

    // Complete the todo on page A
    const todoRowA = pageA.locator('li').filter({ hasText: 'SSE Todo Test' });
    await todoRowA.scrollIntoViewIfNeeded({ timeout: 5000 }).catch(() => {});
    await expect(todoRowA).toBeVisible({ timeout: 10000 });

    const checkboxA = todoRowA.getByRole('checkbox');
    await checkboxA.click();

    // The todo should appear completed (line-through) on page A
    await expect(todoRowA.locator('.line-through')).toBeVisible({ timeout: 5000 });

    // Page B should receive todo-change via SSE and show the same todo as completed
    const todoRowB = pageB.locator('li').filter({ hasText: 'SSE Todo Test' });
    await todoRowB.scrollIntoViewIfNeeded({ timeout: 5000 }).catch(() => {});
    await expect(todoRowB.locator('.line-through')).toBeVisible({ timeout: 20000 });

    await contextA.close();
    await contextB.close();

    // Cleanup
    psql(`DELETE FROM todos WHERE id = ${todoId}`);
  });

  test('note change propagates via SSE', async ({ browser }) => {
    // notes_enabled is already set by createIsolatedUser — no conditional needed
    const contextA = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const contextB = await browser.newContext({ storageState: { cookies: [], origins: [] } });

    const pageA = await contextA.newPage();
    const pageB = await contextB.newPage();

    await loginAndGo(pageA);
    await loginAndGo(pageB);

    // Write a note on page A (the note card's dialog, explicit Save)
    const openerA = pageA.getByRole('button', { name: /^(Add a note|Edit note)$/ });
    await openerA.scrollIntoViewIfNeeded({ timeout: 5000 }).catch(() => {});
    const hasNotes = await openerA.isVisible({ timeout: 15000 }).catch(() => false);
    if (!hasNotes) {
      await contextA.close();
      await contextB.close();
      test.skip(true, 'Notes not visible on dashboard — notes may not be enabled');
      return;
    }

    const noteContent = `SSE Note Test ${Date.now()}`;
    await openerA.click();
    const dialogA = pageA.getByRole('dialog', { name: /^(Add a note|Edit note)$/ });
    await dialogA.locator('textarea[placeholder*="Write a note"]').fill(noteContent);
    await dialogA.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(pageA.getByText('Saved', { exact: true })).toBeVisible({ timeout: 8000 });

    // Page B should receive the note-change SSE event and refetch — the card shows the note
    await expect(pageB.getByTestId('note-text')).toHaveText(noteContent, { timeout: 10000 });

    // Cleanup: clear the note
    await pageA.getByRole('button', { name: 'Edit note' }).click();
    await dialogA.locator('textarea[placeholder*="Write a note"]').fill('');
    await dialogA.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(dialogA).toBeHidden({ timeout: 5000 });

    await contextA.close();
    await contextB.close();
  });

  // NOTE: Testing that a linked user's entry propagates via SSE to a viewer is not straightforward
  // because SSE is only fired when the *app itself* creates an entry via the API (see handler/entries.go
  // calling broker.BroadcastEntryChange). Inserting a row directly into the DB via psql bypasses the
  // Go handler, so no SSE event is emitted and the viewer's page will not update automatically.
  // This scenario is therefore not covered by an automated E2E test.

  test('weight update propagates via SSE', async ({ browser }) => {
    const contextA = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const contextB = await browser.newContext({ storageState: { cookies: [], origins: [] } });

    const pageA = await contextA.newPage();
    const pageB = await contextB.newPage();

    await loginAndGo(pageA);
    await loginAndGo(pageB);

    // Enter weight on page A (the weight card's dialog, explicit Save)
    await pageA.getByRole('button', { name: /^(Add|Edit) weight$/ }).click({ timeout: 15000 });
    const dialogA = pageA.getByRole('dialog', { name: /^(Add|Edit) weight$/ });
    await dialogA.getByLabel(/Weight in/).fill('75');
    await dialogA.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(pageA.getByText('Weight tracked')).toBeVisible({ timeout: 5000 });

    // Page B should show the weight updated via SSE
    await expect(pageB.getByTestId('weight-value')).toContainText('75', { timeout: 10000 });

    // Clean up: delete the weight entry on page A (confirmed)
    await pageA.getByRole('button', { name: 'Edit weight' }).click();
    await dialogA.getByRole('button', { name: 'Delete weight entry' }).click();
    await pageA.getByRole('alertdialog').getByRole('button', { name: 'Delete', exact: true }).click();
    await expect(pageA.getByTestId('weight-value')).toHaveCount(0, { timeout: 5000 });
    await expect(pageB.getByTestId('weight-value')).toHaveCount(0, { timeout: 10000 });

    await contextA.close();
    await contextB.close();
  });
});
