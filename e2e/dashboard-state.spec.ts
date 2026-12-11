import { test, expect } from './fixtures/auth';
import { login } from './fixtures/auth';

test.describe('Dashboard State', () => {
  test('calorie panel shows current total', async ({ page }) => {
    await login(page);

    // The calories ring should be visible with a number in its center
    const kcalRing = page.getByRole('img', { name: /^Calories:/ }).first();
    await expect(kcalRing).toBeVisible({ timeout: 5000 });

    // Should contain a number
    const text = await kcalRing.textContent();
    expect(text).toMatch(/\d+/);
  });

  test('entry list header shows date and user', async ({ page }) => {
    await login(page);

    // The entries header shows the selected day in the shared short style
    // ("Tue, Nov 3" — month and weekday names vary by locale and ICU version,
    // so only the shape is pinned: a day number, no ISO date) and the self label.
    const header = page.locator('span').filter({ hasText: /^(?!\d{4}-\d{2}-\d{2})\D*\d{1,2}\D* — You$/ });
    await expect(header).toBeVisible({ timeout: 5000 });
  });

  test('share card shows "You" label', async ({ page }) => {
    await login(page);

    // The user's share card should show "You"
    await expect(page.getByText('You', { exact: true })).toBeVisible({ timeout: 5000 });
  });

  test('today dot is marked as today and, by default, as the selected day', async ({ page }) => {
    await login(page);

    // Today carries data-today (an outlined ring button); the selected day is
    // aria-pressed (accent background, primary border). On a fresh load they
    // coincide, and selected wins the border.
    const todayDot = page.getByTestId('share-card').first().locator('button[data-today="true"]');
    await expect(todayDot).toBeVisible({ timeout: 5000 });
    await expect(todayDot).toHaveAttribute('aria-pressed', 'true');
    await expect(todayDot).toHaveClass(/\bbg-accent\b/);
    await expect(todayDot).toHaveClass(/\bborder-primary\b/);
  });

  test('the day and the viewed user live in the URL and survive a reload', async ({ page }) => {
    await login(page);
    const trigger = page.getByTestId('day-picker-trigger');
    const today = await trigger.getAttribute('data-date', { timeout: 10000 });
    expect(today).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    const [y, m, d] = today!.split('-').map(Number);
    const yesterday = new Date(Date.UTC(y, m - 1, d - 1)).toISOString().slice(0, 10);

    // A deep link opens that day ...
    await page.goto(`/dashboard?date=${yesterday}`);
    await expect(trigger).toHaveAttribute('data-date', yesterday, { timeout: 10000 });
    await expect(trigger).not.toContainText('Today');
    await expect(page.getByRole('button', { name: 'Back to today' })).toBeVisible();

    // ... and a reload keeps it.
    await page.reload();
    await expect(trigger).toHaveAttribute('data-date', yesterday, { timeout: 10000 });

    // Back to today drops the parameter.
    await page.getByRole('button', { name: 'Back to today' }).click();
    await expect(trigger).toHaveAttribute('data-date', today!);
    await expect(page).not.toHaveURL(/[?&]date=/);

    // A user id that is not you or linked to you falls back to your own day.
    await page.goto('/dashboard?user=999999999');
    await expect(trigger).toHaveAttribute('data-date', today!, { timeout: 10000 });
    await expect(page.getByText('Read-only', { exact: true })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Add food' }).first()).toBeVisible();
  });
});
