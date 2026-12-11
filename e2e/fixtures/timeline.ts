import { expect, type Locator, type Page } from '@playwright/test';

/**
 * The Timeline shows one week at a time. Step through the weeks ("Previous
 * week" / "Next week") until the one holding `date` ("YYYY-MM-DD") is on
 * screen, and return that day's ring button, inside `scope` (a share card)
 * when given.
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
    const days = timeline.locator('[data-testid="week-grid"]').first().locator('button');
    const first = (await days.first().getAttribute('aria-label'))?.slice(0, 10) ?? '';
    const last = (await days.last().getAttribute('aria-label'))?.slice(0, 10) ?? '';
    const step = date < first ? 'Previous week' : date > last ? 'Next week' : null;
    const button = step && timeline.getByRole('button', { name: step });
    if (!button || !(await button.isEnabled())) break; // in this week but not in scope, or in the future
    await button.click();
  }
  throw new Error(`no day ring for ${date} in the timeline`);
}
