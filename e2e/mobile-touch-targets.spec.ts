import { test, expect, type Locator, type Page } from '@playwright/test';
import { createIsolatedUser, loginUser, psql } from './fixtures/helpers';

// Mobile layout guarantees for the dashboard (the Android app is a WebView of
// this client, so this is the app's layout):
//  - every frequently tapped control has a hit area of at least 44x44 CSS px;
//  - at the end of the page nothing interactive, and not the last card, sits
//    under the floating add-food button.
// Bounding boxes are what is asserted: a class name says nothing about layout.

const MIN_TARGET = 44;
let user: { email: string; password: string; id: string };

type Box = { x: number; y: number; width: number; height: number };

async function box(locator: Locator): Promise<Box> {
  const b = await locator.boundingBox();
  if (!b) throw new Error('element has no bounding box');
  return b;
}

const intersects = (a: Box, b: Box) =>
  a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;

async function openDashboard(browser: import('@playwright/test').Browser, width: number): Promise<{ page: Page; close: () => Promise<void> }> {
  const { context, page } = await loginUser(browser, user.email, user.password);
  await page.setViewportSize({ width, height: 844 });
  await page.goto('/dashboard');
  await expect(page.getByRole('button', { name: 'Entry actions' }).first()).toBeVisible({ timeout: 15000 });
  await expect(page.getByRole('checkbox', { name: /^Check / }).first()).toBeVisible({ timeout: 15000 });
  // Below lg the history strip starts collapsed; open it to measure the dots.
  const show = page.getByRole('button', { name: 'Show history' });
  await expect(show.or(page.getByRole('button', { name: 'Hide history' }))).toBeVisible();
  if (await show.isVisible()) await show.click();
  await expect(page.getByTestId('share-card').first()).toBeVisible();
  return { page, close: () => context.close() };
}

test.describe('Mobile touch targets and Add food placement', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('touch-targets');
    psql(`UPDATE users SET onboarding_completed_at = NOW() WHERE id = ${user.id}`);
    psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name)
          SELECT ${user.id}, CURRENT_DATE, 100 + g, 'Touch entry ' || g FROM generate_series(1, 4) g`);
    psql(`INSERT INTO todos (user_id, name, sort_order)
          VALUES (${user.id}, 'Touch todo one', 1), (${user.id}, 'Touch todo two', 2)`);
  });

  for (const width of [360, 390]) {
    test(`dashboard targets are at least 44x44 at ${width}px`, async ({ browser }) => {
      const { page, close } = await openDashboard(browser, width);

      const targets: [string, Locator][] = [
        ['previous day', page.getByRole('button', { name: 'Previous day' })],
        ['next day', page.getByRole('button', { name: 'Next day' })],
        ['date picker', page.getByTestId('day-picker-trigger')],
        ['entry row menu', page.getByRole('button', { name: 'Entry actions' }).first()],
        ['todo checkbox', page.getByRole('checkbox', { name: /^Check / }).first()],
        ['add or edit weight', page.getByRole('button', { name: /^(Add|Edit) weight$/ })],
        ['timeline day dot', page.getByTestId('share-card').first().locator('button[title]').first()],
      ];
      for (const [name, locator] of targets) {
        const b = await box(locator);
        expect(b.width, `${name} width`).toBeGreaterThanOrEqual(MIN_TARGET);
        expect(b.height, `${name} height`).toBeGreaterThanOrEqual(MIN_TARGET);
      }

      // Neighbouring todo checkboxes and day dots must not share hit area.
      const checks = page.getByRole('checkbox', { name: /^Check / });
      expect(intersects(await box(checks.nth(0)), await box(checks.nth(1))), 'todo hit areas overlap').toBe(false);
      const dots = page.getByTestId('share-card').first().locator('button[title]');
      expect(intersects(await box(dots.nth(0)), await box(dots.nth(1))), 'day-dot hit areas overlap').toBe(false);

      // No day-of-month number: each dot button holds only its 22px square
      // and carries no text (the date is in its title and label).
      const contents = await dots.evaluateAll((els) => els.map((el) => ({ children: el.children.length, text: el.textContent ?? '' })));
      expect(contents.length, 'day dots rendered').toBeGreaterThan(0);
      for (const c of contents) {
        expect(c.children, 'day dot children (square only, no day number)').toBe(1);
        expect(c.text, 'day dot text (no day number)').toBe('');
      }
      // Compact as before the 44px hit areas: 8px under the last row of
      // squares plus the card's 6px padding (it was 21px with the grid's own
      // padding on top of the hit-area margin).
      const tail = await page.getByTestId('share-card').first().evaluate((card) => {
        const squares = [...card.querySelectorAll('button[title] > span')].map((s) => s.getBoundingClientRect().bottom);
        return card.getBoundingClientRect().bottom - Math.max(...squares);
      });
      expect(tail, 'space under the last row of day squares').toBeLessThanOrEqual(15);

      // Save as quick-add and Delete now share the row menu, so the old
      // "8px dead zone between them" check has nothing left to measure; the
      // menu items themselves are 44px tall below lg.
      await page.getByRole('button', { name: 'Entry actions' }).first().click();
      // Measured once the menu's zoom-in has finished (it opens at 95% scale).
      for (const name of ['Add to saved foods', 'Delete entry']) {
        const item = page.getByRole('menuitem', { name });
        await expect.poll(async () => (await item.boundingBox())?.height ?? 0, { message: `${name} menu item height` })
          .toBeGreaterThanOrEqual(MIN_TARGET);
      }
      await page.keyboard.press('Escape');

      await close();
    });

    test(`Add food covers nothing on first open at ${width}px`, async ({ browser }) => {
      // The resting state counts, not only the scrolled end: a floating button
      // over the page always sat on some card's control (a todo checkbox, Add
      // weight). Add food lives in the sticky header instead, so nothing that
      // scrolls can ever be under it.
      const { page, close } = await openDashboard(browser, width);
      await expect(page.locator('[data-fab]')).toHaveCount(0);
      const add = page.getByTestId('add-food-mobile');
      await expect(add).toBeVisible();
      expect(await add.evaluate((el) => !!el.closest('header'))).toBe(true);
      const a = await box(add);
      expect(a.width, 'Add food width').toBeGreaterThanOrEqual(44);
      expect(a.height, 'Add food height').toBeGreaterThanOrEqual(44);
      const covered = await page.evaluate((f) => {
        const hit = (r: DOMRect) => r.width > 0 && r.left < f.x + f.width && f.x < r.right && r.top < f.y + f.height && f.y < r.bottom;
        const out: string[] = [];
        for (const el of document.querySelectorAll('main a[href], main button, main input, main textarea, main [role=button], main [role=checkbox]')) {
          if (el.getAttribute('data-testid') === 'add-food-mobile' || el.contains(document.querySelector('[data-testid="add-food-mobile"]'))) continue;
          if (hit(el.getBoundingClientRect())) out.push(el.getAttribute('aria-label') || el.textContent?.trim() || el.tagName);
        }
        return out;
      }, a);
      expect(covered, 'controls overlapping Add food at rest').toEqual([]);
      await close();
    });
  }

  for (const width of [768, 1280]) {
    test(`timeline dots spread across the full card width at ${width}px`, async ({ browser }) => {
      const { page, close } = await openDashboard(browser, width);
      const card = page.getByTestId('share-card').first();
      const cardBox = await box(card);
      const rights = await card.locator('button[title]').evaluateAll((els) => els.map((el) => el.getBoundingClientRect().right));
      const lastRight = Math.max(...rights);
      // The rightmost hit area reaches the card's right edge; with empty grid
      // tracks kept (auto-fill) it stopped hundreds of px short on wide screens.
      expect(cardBox.x + cardBox.width - lastRight, 'gap right of the last day dot').toBeLessThanOrEqual(12);
      await close();
    });
  }

  test('desktop keeps no tab-bar clearance under main at 1280px', async ({ browser }) => {
    const { page, close } = await openDashboard(browser, 1280);
    const pb = await page.locator('main').evaluate((el) => getComputedStyle(el).paddingBottom);
    expect(pb).toBe('40px'); // lg:pb-10, no tab bar to clear
    await close();
  });
});
