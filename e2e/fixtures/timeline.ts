import { expect, type Locator, type Page } from '@playwright/test';

/**
 * The Timeline shows one week at a time. Step back with "Previous week" until
 * the week holding `date` ("YYYY-MM-DD") is on screen, and return that day's
 * ring button, inside `scope` (a share card) when given.
 *
 * Whether a date a few days back is still in this week depends on today's
 * weekday and the browser's first weekday, so callers must not assume either.
 */
export async function revealDay(page: Page, date: string, scope?: Locator, maxWeeks = 8): Promise<Locator> {
  const timeline = page.getByTestId('timeline');
  const root = scope ?? timeline;
  const ring = root.locator(`button[aria-label^="${date}:"]`).first();
  await expect(timeline.getByTestId('week-title')).toBeVisible({ timeout: 15000 });
  for (let i = 0; i <= maxWeeks; i++) {
    // Wait for the shown week's own data (aria-busy clears) before judging it.
    await expect(timeline.locator('[data-testid="week-grid"][aria-busy="true"]')).toHaveCount(0, { timeout: 10000 });
    if (await ring.count()) return ring;
    const first = (await timeline.locator('[data-testid="week-grid"] button').first().getAttribute('aria-label'))?.slice(0, 10) ?? '';
    if (first && first < date) break; // the date is later than this week: it is in the future
    await timeline.getByRole('button', { name: 'Previous week' }).click();
  }
  throw new Error(`no day ring for ${date} in the timeline`);
}
