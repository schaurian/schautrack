import { test, expect, type Locator } from '@playwright/test';
import { createIsolatedUser, loginUser, openAddFood, psql } from './fixtures/helpers';

// Walkthrough follow-up: on a phone the "Entry tracked" toast sits low on the
// screen for its lifetime, and an entry's ⋯ menu opened near it put Delete
// under the toast (sonner's layer is above every menu). The open menu now
// sits above the toaster.

const box = async (l: Locator) => {
  const b = await l.boundingBox();
  if (!b) throw new Error('no bounding box');
  return b;
};

test('the entry menu Delete is not covered by a toast at 390px', async ({ browser }, testInfo) => {
  const u = createIsolatedUser('entry-menu-toast');
  psql(`UPDATE users SET onboarding_completed_at = NOW() WHERE id = ${u.id}`);
  // Enough rows that one can be scrolled down to the toast.
  psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name, created_at)
    SELECT ${u.id}, CURRENT_DATE, 100 + g, 'Seed ' || g, NOW() - (g || ' minutes')::interval FROM generate_series(1, 8) g`);

  const { context, page } = await loginUser(browser, u.email, u.password);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/dashboard');
  await expect(page.getByRole('button', { name: 'Seed 8' })).toBeVisible({ timeout: 15000 });

  const dialog = await openAddFood(page);
  await dialog.locator('input[placeholder="Breakfast, snack..."]').fill('Toast maker');
  await dialog.locator('[data-testid="entry-calories"]').first().fill('50');
  await dialog.getByRole('button', { name: 'Track' }).click();
  const toast = page.locator('[data-sonner-toast]').filter({ hasText: /tracked/i }).first();
  await expect(toast).toBeVisible({ timeout: 10000 });
  // Keep it on screen however long the steps below take.
  await toast.hover();
  // Settled: mid-animation it is still sliding up.
  await expect.poll(async () => (await box(toast)).y, { timeout: 5000 }).toBeLessThan(844 - 136 - 20);
  const toastBox = await box(toast);

  // Put the last row's ⋯ just above the toast, open its menu, then shift the
  // page so Delete's centre lands on the middle of the toast.
  const trigger = page.locator('[data-entry-row]').filter({ hasText: 'Seed 8' }).getByRole('button', { name: 'Entry actions' });
  const t0 = await box(trigger);
  await page.evaluate((dy) => window.scrollBy(0, dy), t0.y + t0.height - (toastBox.y - 4));
  await trigger.click();
  const del = page.getByRole('menuitem', { name: 'Delete entry' });
  await expect(del).toBeVisible();
  const d0 = await box(del);
  const shift = d0.y + d0.height / 2 - (toastBox.y + toastBox.height / 2);
  await page.keyboard.press('Escape');
  await expect(del).toHaveCount(0);
  await page.evaluate((dy) => window.scrollBy(0, dy), shift);
  await trigger.click();
  await expect(del).toBeVisible();
  // Let the open animation finish (it fades and zooms in).
  await page.waitForTimeout(400);
  const d = await box(del);
  const tb = await box(toast);
  const cx = d.x + d.width / 2;
  const cy = d.y + d.height / 2;
  // Precondition: Delete's centre really is on the toast.
  expect(cy > tb.y && cy < tb.y + tb.height && cx > tb.x && cx < tb.x + tb.width, `Delete centre ${cx},${cy} inside toast ${JSON.stringify(tb)}`).toBe(true);

  await page.screenshot({ path: testInfo.outputPath('entry-menu-over-toast-390.png') });
  const hitsDelete = await del.evaluate((el, [x, y]) => el.contains(document.elementFromPoint(x, y)), [cx, cy]);
  expect(hitsDelete, 'the point at Delete’s centre is Delete, not the toast').toBe(true);

  await page.mouse.click(cx, cy);
  await expect(page.getByRole('button', { name: 'Seed 8' })).toHaveCount(0, { timeout: 10000 });
  await context.close();
});
