import { test, expect } from '@playwright/test';
import { psql, createIsolatedUser, loginUser, openAddFood } from './fixtures/helpers';

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
let user: { email: string; password: string; id: string };

test.describe('Share Card', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('share-card');
    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);
  });

  test('share card renders "You" label and a week of day rings', async ({ browser }) => {
    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/dashboard');
    await page.waitForLoadState('domcontentloaded');

    // The share card for the logged-in user always shows "You"
    await expect(page.getByText('You', { exact: true })).toBeVisible({ timeout: 15000 });

    // A week of day rings: seven buttons, labelled with their ISO date.
    const rings = page.getByTestId('share-card').first().getByTestId('week-grid').locator('button[aria-label*=":"]');
    await expect(rings).toHaveCount(7);

    await ctx.close();
  });

  test('today dot changes from zero to non-zero after adding an entry', async ({ browser }) => {
    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);

    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/dashboard');
    await page.waitForLoadState('domcontentloaded');

    const today = new Date().toISOString().split('T')[0];
    const todayDot = page.locator(`button[aria-label^="${today}"]`);
    await expect(todayDot).toBeVisible({ timeout: 15000 });

    // Before adding entry: dot should be the "no entries" state
    const initialLabel = await todayDot.getAttribute('aria-label');
    expect(initialLabel).toMatch(/no entries/);

    // Add an entry
    await openAddFood(page);
    await page.locator('input[placeholder="Breakfast, snack..."]').fill('Share card test');
    await page.locator('[data-testid="entry-calories"]').first().fill('400');
    await page.getByRole('button', { name: 'Track' }).click();
    await expect(page.getByText('Entry tracked')).toBeVisible({ timeout: 5000 });

    // After adding: dot should no longer be the "no entries" state
    await expect(todayDot).not.toHaveAttribute('aria-label', new RegExp(`${today}:.*no entries`), { timeout: 15000 });

    // 400 kcal under the limit on a day that is still running: in progress, not yet judged.
    const updatedLabel = await todayDot.getAttribute('aria-label');
    expect(updatedLabel).toMatch(/in progress/);

    psql(`DELETE FROM calorie_entries WHERE user_id = ${user.id}`);
    await ctx.close();
  });

  test('share card dots are rendered in the correct container', async ({ browser }) => {
    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/dashboard');
    await page.waitForLoadState('domcontentloaded');

    // "You" text should be in the same area as the dot buttons
    await expect(page.getByText('You', { exact: true })).toBeVisible({ timeout: 15000 });

    // The week arrows sit in the history strip with the cards (always open).
    const history = page.getByRole('region', { name: 'Timeline' });
    await expect(history.getByRole('button', { name: 'Previous week' })).toBeVisible({ timeout: 5000 });
    await expect(history.getByRole('button', { name: 'Next week' })).toBeDisabled();
    const card = history.getByTestId('share-card').filter({ hasText: 'You' });
    await expect(card.locator('button[aria-label*=": "]').first()).toBeVisible();

    await ctx.close();
  });
});

// A friend's label in the week strip. jsdom has no layout, so only a real
// browser can tell whether the label fits: #863 capped the label button at
// `max-w-full` while it also carries `-ml-1.5`, which left the button 6px (the
// margin) narrower than its text and turned "Alex" into "A…" at desktop width.
// The cap must still keep a long label (the server allows 120 characters)
// inside the card.
test.describe('Share Card friend label', () => {
  let viewer: { email: string; password: string; id: string };
  let friend: { email: string; password: string; id: string };

  const setLabel = (label: string) => psql(
    `UPDATE account_links SET requester_label = :'label', target_label = :'label'
     WHERE requester_id = ${viewer.id} AND target_id = ${friend.id}`,
    { label },
  );

  test.beforeAll(() => {
    viewer = createIsolatedUser('share-label');
    friend = createIsolatedUser('share-label-friend');
    psql(`DELETE FROM account_links WHERE requester_id IN (${viewer.id}, ${friend.id}) OR target_id IN (${viewer.id}, ${friend.id});
      INSERT INTO account_links (requester_id, target_id, status, requester_shares, target_shares)
      VALUES (${viewer.id}, ${friend.id}, 'accepted', '{"nutrition":true}'::jsonb, '{"nutrition":true}'::jsonb);`);
  });

  test.afterAll(() => {
    psql(`DELETE FROM account_links WHERE requester_id = ${viewer.id} AND target_id = ${friend.id}`);
  });

  const LONG = 'L'.repeat(120);

  for (const viewport of [{ width: 1280, height: 800 }, { width: 390, height: 844 }]) {
    test(`a short label is not clipped and a long one stays in the card at ${viewport.width}px`, async ({ browser }) => {
      const { context: ctx, page } = await loginUser(browser, viewer.email, viewer.password, { viewport });

      for (const label of ['Alex', 'Alexandra Schmidt', LONG]) {
        setLabel(label);
        await page.goto('/dashboard');
        const button = page.getByRole('button', { name: `Edit label for ${label}`, exact: true });
        await expect(button).toBeVisible({ timeout: 15000 });
        const card = page.getByTestId('share-card').filter({ has: button });

        const m = await button.evaluate((btn) => {
          const span = btn.querySelector('span')!;
          const c = btn.closest('[data-testid="share-card"]')!.getBoundingClientRect();
          const b = btn.getBoundingClientRect();
          const t = span.getBoundingClientRect();
          return {
            scrollWidth: span.scrollWidth, clientWidth: span.clientWidth,
            textLeft: t.left, btnRight: b.right, cardLeft: c.left, cardRight: c.right,
            docOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          };
        });

        if (label === LONG) {
          // Truncated, but inside its card and without a horizontal page scroll.
          expect(m.scrollWidth, 'a 120-char label should truncate').toBeGreaterThan(m.clientWidth);
          expect(m.btnRight, 'label overflows the card').toBeLessThanOrEqual(m.cardRight + 0.5);
          // (The button box itself hangs into the card's padding on the left by
          // design, -ml-1.5, so the text lines up with the rings; its text does not.)
          expect(m.textLeft, 'label text starts outside the card').toBeGreaterThanOrEqual(m.cardLeft - 0.5);
          expect(m.docOverflow, 'page scrolls horizontally').toBeLessThanOrEqual(0);
        } else {
          expect(m.scrollWidth, `"${label}" is clipped to an ellipsis`).toBeLessThanOrEqual(m.clientWidth);
          await expect(card).toBeVisible();
        }
      }

      await ctx.close();
    });
  }
});
