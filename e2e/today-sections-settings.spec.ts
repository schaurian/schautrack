import { test, expect, type Page } from '@playwright/test';
import { createIsolatedUser, loginUser, psql } from './fixtures/helpers';

// Settings -> Today page: reorder and hide sections there, and the Today page
// follows (phone and desktop), with Reset to default bringing the default back.

const PHONE = { width: 390, height: 844 };
const DESKTOP = { width: 1440, height: 900 };

let user: { email: string; password: string; id: string };

test.beforeEach(() => {
  user = createIsolatedUser('today-sections');
  psql(`UPDATE users SET onboarding_completed_at = NOW(), todos_enabled = TRUE, notes_enabled = TRUE, today_sections = NULL WHERE id = ${user.id}`);
});

const sectionIds = (page: Page, root = '[data-testid="today-grid"]') =>
  page.locator(root).locator('[data-section]').evaluateAll((els) => els.map((el) => el.getAttribute('data-section')));

async function openSettingsCard(page: Page) {
  await page.goto('/settings');
  const card = page.getByTestId('today-sections-card');
  await expect(card).toBeVisible({ timeout: 15000 });
  await card.scrollIntoViewIfNeeded();
  return card;
}

const rowOrder = (page: Page) =>
  page.getByTestId('today-section-row').evaluateAll((els) => els.map((el) => el.getAttribute('data-section')));

/** One autosave round trip: wait for the POST to answer. */
async function saving(page: Page, act: () => Promise<void>) {
  const done = page.waitForResponse((r) => r.url().endsWith('/settings/today-sections') && r.request().method() === 'POST');
  await act();
  expect((await done).status()).toBe(200);
}

test('phone: move the Timeline to the top and hide weight, then Today follows; Reset restores it', async ({ browser }) => {
  const { context, page } = await loginUser(browser, user.email, user.password, { viewport: PHONE });
  const card = await openSettingsCard(page);
  expect(await rowOrder(page)).toEqual(['nutrition', 'entries', 'todos', 'weight', 'notes', 'timeline']);

  // Five presses of Move up from the keyboard: focus stays on the moved row.
  await card.getByRole('button', { name: 'Move Timeline up' }).focus();
  for (let i = 0; i < 5; i++) {
    await saving(page, () => page.keyboard.press('Enter'));
  }
  await expect.poll(() => rowOrder(page)).toEqual(['timeline', 'nutrition', 'entries', 'todos', 'weight', 'notes']);
  await expect(card.getByRole('button', { name: 'Move Timeline up' })).toBeDisabled();
  await saving(page, () => card.getByRole('switch', { name: 'Show Weight and goal' }).click());

  await page.goto('/dashboard');
  await expect(page.getByTestId('timeline')).toBeVisible({ timeout: 15000 });
  await expect.poll(() => sectionIds(page)).toEqual(['timeline', 'nutrition', 'entries', 'todos', 'notes']);
  await expect(page.getByTestId('weight-row-wrap')).toHaveCount(0);
  const timeline = await page.getByTestId('timeline').boundingBox();
  const entries = await page.locator('#entries-heading').boundingBox();
  expect(timeline!.y).toBeLessThan(entries!.y);

  await openSettingsCard(page);
  await saving(page, () => page.getByTestId('today-sections-reset').click());
  await page.goto('/dashboard');
  await expect(page.getByTestId('weight-row-wrap')).toBeVisible({ timeout: 15000 });
  await expect.poll(() => sectionIds(page)).toEqual(['nutrition', 'entries', 'todos', 'weight', 'notes', 'timeline']);
  await context.close();
});

test('desktop: the columns keep the order chosen in Settings, and hiding todos turns the todo switch off', async ({ browser }) => {
  const { context, page } = await loginUser(browser, user.email, user.password, { viewport: DESKTOP });
  const card = await openSettingsCard(page);
  // Notes above weight, and the Timeline above todos.
  await saving(page, () => card.getByRole('button', { name: 'Move Daily note up' }).click());
  await saving(page, () => card.getByRole('button', { name: 'Move Timeline up' }).click());
  await saving(page, () => card.getByRole('button', { name: 'Move Timeline up' }).click());
  expect(await rowOrder(page)).toEqual(['nutrition', 'entries', 'todos', 'timeline', 'notes', 'weight']);
  await saving(page, () => card.getByRole('switch', { name: 'Show Todos' }).click());
  // The Todos switch under Tracking features is the same setting.
  await expect(page.getByTestId('todo-settings-card').getByRole('switch')).not.toBeChecked();

  await page.goto('/dashboard');
  await expect(page.getByTestId('timeline')).toBeVisible({ timeout: 15000 });
  await expect.poll(() => sectionIds(page, '[data-column="main"]')).toEqual(['nutrition', 'entries', 'notes', 'weight']);
  await expect.poll(() => sectionIds(page, '[data-column="side"]')).toEqual(['timeline']);
  await context.close();
});
