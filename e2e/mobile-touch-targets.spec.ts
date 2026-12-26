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

// Every pair of day dots, not just the first two (in the week grid those can
// sit in different rows): no two hit areas overlap, and nothing clips or
// covers one, since a point just inside the middle of each edge hits that
// dot's own button. (Edge midpoints, not corners: hit testing follows the
// button's rounded corners.)
async function expectDotsApart(dots: Locator) {
  const dotBoxes = await dots.evaluateAll((els) => els.map((el) => {
    const r = el.getBoundingClientRect();
    return { x: r.x, y: r.y, width: r.width, height: r.height };
  }));
  expect(dotBoxes.length, 'day dots rendered').toBeGreaterThan(1);
  const overlapping = dotBoxes.flatMap((a, i) => dotBoxes.slice(i + 1).filter((b) => intersects(a, b)).map(() => i));
  expect(overlapping, 'day-dot hit areas overlap').toEqual([]);
  const missed = await dots.evaluateAll((els) => els.flatMap((el, i) => {
    el.scrollIntoView({ block: 'center', behavior: 'instant' });
    const r = el.getBoundingClientRect();
    const cx = r.left + r.width / 2;
    const cy = r.top + r.height / 2;
    const edges = [[r.left + 1, cy], [r.right - 1, cy], [cx, r.top + 1], [cx, r.bottom - 1]];
    return edges.flatMap(([x, y]) => {
      const hit = document.elementFromPoint(x, y);
      if (el.contains(hit)) return [];
      return [`dot ${i} at ${Math.round(x)},${Math.round(y)} hits ${hit ? `${hit.tagName.toLowerCase()}.${String(hit.className).slice(0, 40)}` : 'nothing'}`];
    });
  }));
  expect(missed, 'day dots whose hit-area edges land elsewhere').toEqual([]);
}

async function openDashboard(browser: import('@playwright/test').Browser, width: number): Promise<{ page: Page; close: () => Promise<void> }> {
  const { context, page } = await loginUser(browser, user.email, user.password);
  await page.setViewportSize({ width, height: 844 });
  await page.goto('/dashboard');
  await expect(page.getByRole('button', { name: 'Entry actions' }).first()).toBeVisible({ timeout: 15000 });
  await expect(page.getByRole('checkbox', { name: /^Check / }).first()).toBeVisible({ timeout: 15000 });
  // The week strip is always open (no collapse below lg any more).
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
        ['timeline day ring', page.getByTestId('share-card').first().locator('button[title]').first()],
        ['previous week', page.getByRole('button', { name: 'Previous week' })],
        ['next week', page.getByRole('button', { name: 'Next week' })],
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
      await expectDotsApart(dots);

      // Each ring button holds its ring and the day of the month inside it
      // (the full date is in its title and label).
      const contents = await dots.evaluateAll((els) => els.map((el) => ({
        svgs: el.querySelectorAll('svg').length,
        text: el.textContent ?? '',
        day: String(Number((el.getAttribute('aria-label') ?? '').slice(8, 10))),
      })));
      expect(contents.length, 'day rings rendered').toBe(7);
      for (const c of contents) {
        expect(c.svgs, 'one ring per day').toBe(1);
        expect(c.text, 'day-of-month number inside the ring').toBe(c.day);
      }
      // Compact: under the last ring only the button's own margin around the
      // 40px ring plus the card's 6px padding.
      const tail = await page.getByTestId('share-card').first().evaluate((card) => {
        const rings = [...card.querySelectorAll('button[title] > svg')].map((s) => s.getBoundingClientRect().bottom);
        return card.getBoundingClientRect().bottom - Math.max(...rings);
      });
      expect(tail, 'space under the row of day rings').toBeLessThanOrEqual(15);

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

  // The timeline is a week strip: seven columns that fill the card, under a
  // weekday header. (Before the week grid it was one row of dots and
  // this asserted that the last dot reached the card's right edge; in a week
  // grid the last dot sits under its weekday, so that no longer holds.)
  for (const width of [360, 768, 1024, 1280]) {
    test(`timeline week strip fills the card under its weekday header at ${width}px`, async ({ browser }) => {
      const { page, close } = await openDashboard(browser, width);
      const card = page.getByTestId('share-card').first();
      const cardBox = await box(card);
      const rings = card.locator('button[title]');
      await expectDotsApart(rings);
      // Below lg every day is a full touch target; at lg (pointer, narrow
      // right column) the buttons narrow with their columns instead of
      // overlapping, and the ring scales down inside its button.
      const sizes = await rings.evaluateAll((els) => els.map((el) => {
        const b = el.getBoundingClientRect();
        const r = el.querySelector('svg')!.getBoundingClientRect();
        return { w: b.width, h: b.height, inside: r.left >= b.left - 0.5 && r.right <= b.right + 0.5 && r.top >= b.top - 0.5 && r.bottom <= b.bottom + 0.5 };
      }));
      expect(sizes.length, 'day rings rendered').toBe(7);
      for (const sz of sizes) {
        if (width < 1024) {
          expect(sz.w, 'day ring hit-area width').toBeGreaterThanOrEqual(MIN_TARGET);
          expect(sz.h, 'day ring hit-area height').toBeGreaterThanOrEqual(MIN_TARGET);
        }
        expect(sz.inside, 'ring drawn inside its button').toBe(true);
      }
      const gridBox = await box(card.getByTestId('week-grid'));
      // The grid's hit areas bleed a few px past the card on both sides,
      // never more than 12 (it once stopped hundreds of px short).
      expect(Math.abs(cardBox.x - gridBox.x), 'grid left edge vs card').toBeLessThanOrEqual(12);
      expect(Math.abs(cardBox.x + cardBox.width - (gridBox.x + gridBox.width)), 'grid right edge vs card').toBeLessThanOrEqual(12);

      // Each dot is centred under its column's weekday letter.
      const headerCentres = await page.getByTestId('week-header').evaluate((h) =>
        [...h.children].map((c) => { const r = c.getBoundingClientRect(); return r.x + r.width / 2; }));
      expect(headerCentres.length, 'weekday header columns').toBe(7);
      const offsets = await card.getByTestId('week-grid').evaluate((g, centres) =>
        [...g.children].flatMap((c, i) => {
          if (c.tagName !== 'BUTTON') return [];
          const r = c.getBoundingClientRect();
          return [Math.abs(r.x + r.width / 2 - centres[i % 7])];
        }), headerCentres);
      expect(offsets.length, 'day dots rendered').toBeGreaterThan(0);
      expect(Math.max(...offsets), 'dot centre vs its weekday letter').toBeLessThanOrEqual(1);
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

// WEB-17 and WEB-18 (sweep): long unbroken text stays inside its card, and the
// small inline-edit buttons reach 44px through an ::after (their own box stays
// the size of the inline editor, see inline-edit-typography.spec).
test.describe('Mobile overflow and small targets at 390px', () => {
  let u: { email: string; password: string; id: string };
  const LONG = 'https://example.org/' + 'x'.repeat(100);

  test.beforeAll(() => {
    u = createIsolatedUser('touch-overflow');
    psql(`UPDATE users SET onboarding_completed_at = NOW() WHERE id = ${u.id}`);
    psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name) VALUES (${u.id}, CURRENT_DATE, 250, 'Toast')`);
    psql(`INSERT INTO todos (user_id, name, sort_order) VALUES (${u.id}, :'name', 1)`, { name: LONG });
    psql(`INSERT INTO saved_foods (user_id, name, amount, protein_g) VALUES (${u.id}, 'Summary Oats', 150, 5)`);
  });

  // Soft assertions: each guarantee reports on its own, so one run shows every
  // regression rather than the first.
  test('todo names wrap, entry and saved-food targets are 44px, settings chips and the delete checkbox are 44px', async ({ browser }) => {
    const { context, page } = await loginUser(browser, u.email, u.password);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/dashboard');

    // A 120-character URL as a todo name stays inside the card.
    const todo = page.locator('li[data-state]').first();
    await expect(todo).toBeVisible({ timeout: 15000 });
    const fit = await todo.evaluate((li) => {
      const card = li.closest('section')!.getBoundingClientRect();
      const text = li.firstElementChild!.firstElementChild!.getBoundingClientRect();
      const controls = li.lastElementChild!.getBoundingClientRect();
      const box = li.querySelector('button[role="checkbox"]')!.getBoundingClientRect();
      // The name ends before the time/checkbox group starts, and the checkbox
      // stays inside the card.
      return { textClearOfControls: text.right <= controls.left + 0.5, checkboxInside: box.right <= card.right + 0.5 };
    });
    expect.soft(fit, 'todo overflow').toEqual({ textClearOfControls: true, checkboxInside: true });

    // The entry's name and kcal buttons answer 21px above and below their
    // centre: a 44px target around a 30px box.
    for (const field of ['name', 'amount']) {
      const btn = page.locator(`[data-entry-row] button[data-edit-field="${field}"]`).first();
      const misses = await btn.evaluate((el) => {
        const r = el.getBoundingClientRect();
        const cx = r.left + r.width / 2;
        const cy = r.top + r.height / 2;
        return [cy - 21, cy + 21].flatMap((y) => (el.contains(document.elementFromPoint(cx, y)) ? [] : [Math.round(y - cy)]));
      });
      expect.soft(misses, `${field} button hit area`).toEqual([]);
    }

    // The saved food's values line (the only way into its values) is 44px tall.
    await page.getByRole('button', { name: 'Add food' }).click();
    await page.getByRole('dialog', { name: 'Add food' }).getByRole('button', { name: 'Manage', exact: true }).click();
    const summary = page.getByTestId('saved-food-summary').first();
    await expect(summary).toBeVisible();
    expect.soft((await summary.boundingBox())!.height, 'saved-food summary height').toBeGreaterThanOrEqual(MIN_TARGET);
    await page.keyboard.press('Escape');
    await page.keyboard.press('Escape');

    // Settings section chips, the short "AI" one included.
    await page.goto('/settings');
    const chips = page.getByTestId('settings-nav-chips').getByRole('link');
    await expect(chips.first()).toBeVisible({ timeout: 15000 });
    for (const b of await chips.evaluateAll((els) => els.map((el) => el.getBoundingClientRect().toJSON() as { width: number; height: number }))) {
      expect.soft(b.width, 'settings chip width').toBeGreaterThanOrEqual(MIN_TARGET);
      expect.soft(b.height, 'settings chip height').toBeGreaterThanOrEqual(MIN_TARGET);
    }

    // The delete-account confirmation: the whole 44px row toggles the box.
    await page.goto('/delete');
    const box = page.getByRole('checkbox');
    await expect(box).toBeVisible({ timeout: 15000 });
    const row = box.locator('xpath=..');
    expect.soft((await row.boundingBox())!.height, 'delete confirm row height').toBeGreaterThanOrEqual(MIN_TARGET);
    await row.click({ position: { x: 5, y: (await row.boundingBox())!.height - 3 } });
    await expect(box).toBeChecked();

    await context.close();
  });
});

// The toast's Undo is the only way back from a delete; sonner draws its action
// 24px tall, under the 44px minimum on a phone.
test.describe('Undo toast at 390px', () => {
  test('the Undo action after deleting an entry is a 44px target', async ({ browser }) => {
    const u = createIsolatedUser('touch-undo');
    psql(`UPDATE users SET onboarding_completed_at = NOW() WHERE id = ${u.id}`);
    psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name) VALUES (${u.id}, CURRENT_DATE, 250, 'Toast test')`);
    const { context, page } = await loginUser(browser, u.email, u.password);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/dashboard');
    await page.locator('[data-entry-actions]').first().click();
    await page.getByRole('menuitem', { name: /delete/i }).click();
    const undo = page.getByRole('button', { name: 'Undo', exact: true });
    await expect(undo).toBeVisible();
    const b = await box(undo);
    expect(b.height).toBeGreaterThanOrEqual(MIN_TARGET);
    expect(b.width).toBeGreaterThanOrEqual(MIN_TARGET);
    await context.close();
  });
});
