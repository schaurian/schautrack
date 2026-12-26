import { test, expect } from '@playwright/test';
import { createIsolatedUser, loginUser, psql } from './fixtures/helpers';

// WEB-4: keepPreviousData left today's rows on screen, editable, under the
// previous day's header while that day loaded on a slow network. Deleting
// the first row removed TODAY's entry. The stale rows are now inert.

test('a slow day switch leaves the old day visible but not actionable', async ({ browser }) => {
  const u = createIsolatedUser('day-switch-stale');
  psql(`UPDATE users SET onboarding_completed_at = NOW() WHERE id = ${u.id}`);
  psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name) VALUES (${u.id}, CURRENT_DATE, 300, 'Stale m5')`);

  const { context, page } = await loginUser(browser, u.email, u.password);
  await page.goto('/dashboard');
  const row = page.getByRole('button', { name: 'Stale m5' });
  await expect(row).toBeVisible({ timeout: 15000 });

  // Hold every day other than today for 4 s.
  const today = psql(`SELECT to_char(CURRENT_DATE AT TIME ZONE 'UTC', 'YYYY-MM-DD')`);
  let release: () => void = () => {};
  const held = new Promise<void>((r) => { release = r; });
  await page.route('**/entries/day?*', async (route) => {
    const date = new URL(route.request().url()).searchParams.get('date');
    if (date !== today) await Promise.race([held, new Promise((r) => setTimeout(r, 4000))]);
    await route.continue();
  });

  await page.getByRole('button', { name: 'Previous day' }).click();
  // Still on screen (no flash of an empty list), but inert and dimmed.
  await expect(row).toBeVisible();
  await expect.poll(() => row.evaluate((el) => !!el.closest('[inert]'))).toBe(true);
  // Nothing on the stale row takes a click: no editor, no row menu.
  await expect(row.click({ timeout: 1000 })).rejects.toThrow();
  await expect(page.locator('[data-entry-row] input')).toHaveCount(0);

  release();
  await expect(row).toHaveCount(0, { timeout: 10000 });
  expect(psql(`SELECT count(*) FROM calorie_entries WHERE user_id = ${u.id} AND entry_name = 'Stale m5'`)).toBe('1');
  await context.close();
});

// Walkthrough follow-up: offline, the day query pauses and keepPreviousData
// kept today's rows and ring total under the previous day's header for good.
test('an offline day switch shows an error, not the previous day', async ({ browser }) => {
  const u = createIsolatedUser('day-switch-stale');
  psql(`UPDATE users SET onboarding_completed_at = NOW() WHERE id = ${u.id}`);
  psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name) VALUES (${u.id}, CURRENT_DATE, 300, 'Stale m5')`);

  const { context, page } = await loginUser(browser, u.email, u.password);
  await page.goto('/dashboard');
  const row = page.getByRole('button', { name: 'Stale m5' });
  await expect(row).toBeVisible({ timeout: 15000 });

  await context.setOffline(true);
  await page.getByRole('button', { name: 'Previous day' }).click();
  await expect(page.getByTestId('day-unavailable').getByRole('alert')).toBeVisible();
  await expect(page.getByTestId('day-unavailable')).toContainText(/offline/i);
  await expect(row).toHaveCount(0);

  // Back online, the day loads by itself.
  await context.setOffline(false);
  await expect(page.getByTestId('day-unavailable')).toHaveCount(0, { timeout: 15000 });
  await expect(page.getByRole('heading', { name: /Entries/ })).toBeVisible();
  await context.close();
});
