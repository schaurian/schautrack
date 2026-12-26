import { test, expect, type Locator, type Page } from '@playwright/test';
import { psql, createIsolatedUser, detectAdminEmail, loginUser } from './fixtures/helpers';
import { VARIANTS, checkAxe, checkHeadings, type Variant } from './fixtures/axe';

/**
 * axe over every screen, drawer and dialog of the web app, in both themes at
 * desktop size and on a 390px phone, plus the keyboard behaviour axe cannot
 * see: each overlay keeps Tab inside itself and hands focus back to what
 * opened it, and the main landmark is one Tab away (the skip link).
 *
 * Nothing is waived (e2e/fixtures/axe.ts). Each test collects every finding of
 * its screens as soft failures, so one run lists them all.
 *
 * /register lives in a11y-register.spec.ts: it reads enable_registration, so it
 * runs in the settings-readers lane (see playwright.config.ts).
 *
 * Read-only on purpose: nothing here saves, so the tests can run in parallel
 * on the per-worker users the beforeAll seeds.
 */

const TODAY = new Date().toLocaleDateString('en-CA', { timeZone: 'UTC' });
const FRIEND_LABEL = 'Alex';
const ADMIN_PASSWORD = 'admin1234test';

let me: { email: string; password: string; id: string };
let friend: { email: string; password: string; id: string };

test.beforeAll(() => {
  me = createIsolatedUser('a11y-matrix');
  friend = createIsolatedUser('a11y-matrix-friend');
  for (const u of [me, friend]) {
    psql(`UPDATE users SET timezone = 'UTC', onboarding_completed_at = now(), body_fat_enabled = true WHERE id = ${u.id}`);
  }
  // An accepted link, everything shared both ways: with a second person the
  // timeline's cards become "switch person" controls, the structure axe used
  // to flag (a button holding buttons).
  psql(`DELETE FROM account_links WHERE requester_id IN (${me.id}, ${friend.id}) OR target_id IN (${me.id}, ${friend.id})`);
  psql(`INSERT INTO account_links (requester_id, target_id, status, requester_label, requester_shares, target_shares)
        VALUES (${me.id}, ${friend.id}, 'accepted', '${FRIEND_LABEL}',
                '{"nutrition":true,"weight":true,"todos":true,"notes":true}'::jsonb,
                '{"nutrition":true,"weight":true,"todos":true,"notes":true}'::jsonb)`);
  for (const u of [me, friend]) {
    psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, protein_g, carbs_g, fat_g, entry_name, created_at)
          VALUES (${u.id}, '${TODAY}', 450, 20, 60, 12, 'Oatmeal', now() - interval '2 hours'),
                 (${u.id}, '${TODAY}', 2100, 90, 200, 80, 'Pasta', now() - interval '1 hour'),
                 (${u.id}, DATE '${TODAY}' - 1, 1900, 120, 180, 60, 'Curry', now() - interval '1 day')`);
    psql(`INSERT INTO weight_entries (user_id, entry_date, weight, body_fat) VALUES (${u.id}, '${TODAY}', 72.4, 18.5)`);
    psql(`INSERT INTO daily_notes (user_id, note_date, content) VALUES (${u.id}, '${TODAY}', 'Felt good') ON CONFLICT (user_id, note_date) DO UPDATE SET content = 'Felt good'`);
    psql(`INSERT INTO todos (user_id, name, schedule) VALUES (${u.id}, 'Walk', '{"type":"daily"}')`);
    psql(`INSERT INTO saved_foods (user_id, name, amount, protein_g) VALUES (${u.id}, 'Banana', 105, 1)`);
  }
});

test.afterAll(() => {
  if (!me?.id || !friend?.id) return;
  psql(`DELETE FROM account_links WHERE requester_id IN (${me.id}, ${friend.id}) OR target_id IN (${me.id}, ${friend.id})`);
});

/** The one visible match: the shell renders some controls once per layout. */
const visible = (l: Locator) => l.filter({ visible: true }).first();

async function openDashboard(page: Page) {
  await page.goto('/dashboard');
  await expect(visible(page.getByRole('button', { name: 'Pasta' }))).toBeVisible({ timeout: 15000 });
  await expect(page.getByTestId('share-card')).toHaveCount(2);
  await page.waitForLoadState('networkidle');
}

async function openPage(page: Page, path: string, ready: Locator) {
  await page.goto(path);
  await expect(ready).toBeVisible({ timeout: 15000 });
  await page.waitForLoadState('networkidle');
}

/**
 * Click a timeline card the way a person does: on its summary text, which is
 * no control. The point must hit the card's select button (the content above
 * it lets pointer events through), and the click selects that card.
 */
async function clickCardText(page: Page, card: Locator) {
  const summary = card.getByTestId('week-summary');
  await summary.scrollIntoViewIfNeeded();
  const b = (await summary.boundingBox())!;
  const [x, y] = [b.x + b.width / 2, b.y + b.height / 2];
  expect(await page.evaluate(([px, py]) => document.elementFromPoint(px, py)?.hasAttribute('data-card-select') ?? false, [x, y])).toBe(true);
  await page.mouse.click(x, y);
}

/**
 * Every open dialog, including one aria-hidden under another (a role query
 * skips those, so it reads 0 while an AlertDialog sits on top of a dialog).
 */
const openOverlays = (page: Page) => page.locator('[role="dialog"], [role="alertdialog"]');

/** Open an overlay from `trigger`, run axe on it, close it with Escape. */
async function checkOverlay(page: Page, trigger: Locator, name: string | RegExp, where: string, v: Variant, role: 'dialog' | 'alertdialog' = 'dialog') {
  await visible(trigger).click();
  const dialog = page.getByRole(role, { name });
  await expect(dialog).toBeVisible();
  await checkAxe(page, where, v);
  await page.keyboard.press('Escape');
  await expect(openOverlays(page)).toHaveCount(0);
}

for (const v of VARIANTS) {
  test.describe(`axe, ${v.name}`, () => {
    // Each test runs axe a dozen times; a run takes seconds on a busy runner.
    test.describe.configure({ timeout: 180_000 });

    test('signed out: login, forgot password, not found', async ({ browser }) => {
      const ctx = await browser.newContext({ ...v.options, storageState: { cookies: [], origins: [] } });
      const page = await ctx.newPage();
      for (const [path, heading] of [['/login', 'Sign in'], ['/forgot-password', /password/i], ['/no-such-page', 'Page not found']] as const) {
        await openPage(page, path, page.getByRole('heading', { level: 1, name: heading }));
        await checkAxe(page, path, v);
        await checkHeadings(page, path);
      }
      await ctx.close();
    });

    test('own dashboard, inline edit, and its drawers', async ({ browser }) => {
      const { context: ctx, page } = await loginUser(browser, me.email, me.password, v.options);
      await openDashboard(page);
      await checkAxe(page, 'dashboard', v);
      await checkHeadings(page, 'dashboard');

      // An entry being edited in place.
      await visible(page.getByRole('button', { name: /^Calories.*kcal$/ })).click();
      await expect(page.getByRole('textbox', { name: /^Calories for / })).toBeFocused();
      await checkAxe(page, 'dashboard, inline entry edit', v);
      await page.keyboard.press('Escape');

      // Select mode, for copying entries: a checkbox per row and the toolbar.
      await visible(page.getByRole('button', { name: 'Select', exact: true })).click();
      await expect(page.getByTestId('copy-toolbar')).toBeVisible();
      await checkAxe(page, 'dashboard, select entries to copy', v);
      await page.keyboard.press('Escape');
      await expect(page.getByTestId('copy-toolbar')).toHaveCount(0);

      // A friend's card label being renamed in place.
      await page.getByRole('button', { name: `Edit label for ${FRIEND_LABEL}` }).click();
      await checkAxe(page, 'dashboard, share-card label edit', v);
      await page.keyboard.press('Escape');

      const addFood = page.getByRole('button', { name: 'Add food' });
      await checkOverlay(page, addFood, 'Add food', 'add food', v);
      await visible(addFood).click();
      await page.getByRole('dialog', { name: 'Add food' }).getByRole('button', { name: 'Saved foods', exact: true }).click();
      await expect(page.getByRole('dialog', { name: 'Saved foods' })).toBeVisible();
      await checkAxe(page, 'add food, saved foods', v);
      // Escape steps back to the form first, then closes. Each press waits for
      // the last one to land: a press during an exit animation goes to the
      // overlay that is leaving.
      await page.keyboard.press('Escape');
      await expect(page.getByRole('dialog', { name: 'Add food' })).toBeVisible();
      await page.keyboard.press('Escape');
      await expect(openOverlays(page)).toHaveCount(0);

      await checkOverlay(page, page.getByRole('button', { name: 'Edit weight' }), 'Edit weight', 'weight', v);
      await visible(page.getByRole('button', { name: 'Edit weight' })).click();
      await page.getByRole('dialog', { name: 'Edit weight' }).getByRole('button', { name: /delete/i }).click();
      await expect(page.getByRole('alertdialog')).toBeVisible();
      await checkAxe(page, 'weight, delete confirmation', v);
      await page.keyboard.press('Escape');
      await expect(page.locator('[role="alertdialog"]')).toHaveCount(0);
      await page.keyboard.press('Escape');
      await expect(openOverlays(page)).toHaveCount(0);

      await checkOverlay(page, page.getByRole('button', { name: 'Manage todos' }), 'Manage todos', 'todos', v);
      await checkOverlay(page, page.getByRole('button', { name: 'Edit note' }), 'Edit note', 'note', v);
      await ctx.close();
    });

    test("a linked friend's day", async ({ browser }) => {
      const { context: ctx, page } = await loginUser(browser, me.email, me.password, v.options);
      await openDashboard(page);
      await clickCardText(page, page.getByTestId('share-card').filter({ has: page.getByRole('button', { name: `View ${FRIEND_LABEL}'s day` }) }));
      await expect(page).toHaveURL(new RegExp(`[?&]user=${friend.id}\\b`));
      await expect(visible(page.getByRole('button', { name: 'Add food' }))).toBeHidden();
      await page.waitForLoadState('networkidle');
      await checkAxe(page, "friend's day", v);
      await checkHeadings(page, "friend's day");
      await ctx.close();
    });

    test('settings, plan and their dialogs', async ({ browser }) => {
      const { context: ctx, page } = await loginUser(browser, me.email, me.password, v.options);
      await openPage(page, '/settings', page.getByRole('heading', { level: 1, name: 'Settings' }));
      await checkAxe(page, 'settings', v);
      await checkHeadings(page, 'settings');
      await checkOverlay(page, page.getByTestId('replay-tour'), /./, 'welcome tour', v);

      await openPage(page, '/plan', page.getByRole('heading', { level: 1, name: 'Plan' }));
      await checkAxe(page, 'plan', v);
      await checkHeadings(page, 'plan');
      await checkOverlay(page, page.getByTestId('plan-details-edit'), /./, 'plan, body details', v);
      await checkOverlay(page, page.getByTestId('plan-goal-edit'), /./, 'plan, goal', v);
      await ctx.close();
    });

    test('account and its dialogs', async ({ browser }) => {
      const { context: ctx, page } = await loginUser(browser, me.email, me.password, v.options);
      await openPage(page, '/account', page.getByRole('heading', { level: 1, name: 'Account' }));
      await checkAxe(page, 'account', v);
      await checkHeadings(page, 'account');
      for (const name of ['Change email', 'Change password', 'Two-factor authentication', 'API tokens', 'Import', 'Report an issue']) {
        await checkOverlay(page, page.getByRole('button', { name, exact: true }), name, `account, ${name}`, v);
      }
      await ctx.close();
    });

    test('admin', async ({ browser }) => {
      const { context: ctx, page } = await loginUser(browser, detectAdminEmail(), ADMIN_PASSWORD, v.options);
      await openPage(page, '/admin', page.getByRole('heading', { level: 1, name: 'Admin' }));
      await checkAxe(page, 'admin, users', v);
      await checkHeadings(page, 'admin, users');
      // Each tab panel is only in the DOM while selected.
      for (const tab of ['Invites', 'Settings']) {
        await page.getByRole('tab', { name: tab }).click();
        await expect(page.getByRole('tab', { name: tab })).toHaveAttribute('aria-selected', 'true');
        await page.waitForLoadState('networkidle');
        await checkAxe(page, `admin, ${tab}`, v);
        await checkHeadings(page, `admin, ${tab}`);
      }
      await ctx.close();
    });
  });
}

/**
 * Every overlay keeps Tab and Shift+Tab inside itself, and closing it with
 * Escape puts focus back on the control that opened it. Desktop dialogs and
 * phone-width drawers are different components (Radix Dialog vs vaul), so
 * both are walked; keyboard only, so no touch emulation.
 */
async function expectTrapAndReturn(page: Page, trigger: Locator, role: 'dialog' | 'alertdialog' = 'dialog') {
  const t = visible(trigger);
  await t.focus();
  await page.keyboard.press('Enter');
  const dialog = page.getByRole(role).last();
  await expect(dialog).toBeVisible();
  await expect.poll(() => dialog.evaluate((d) => d.contains(document.activeElement))).toBe(true);
  for (const key of ['Tab', 'Shift+Tab']) {
    for (let i = 0; i < 25; i++) {
      await page.keyboard.press(key);
      expect(await dialog.evaluate((d) => d.contains(document.activeElement)), `${key} #${i + 1} stays inside`).toBe(true);
    }
  }
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(t).toBeFocused();
}

for (const [label, viewport] of [['desktop', { width: 1280, height: 900 }], ['390px', { width: 390, height: 844 }]] as const) {
  test.describe(`keyboard, ${label}`, () => {
    test.describe.configure({ timeout: 120_000 });

    test('every dashboard drawer and dialog traps focus and returns it', async ({ browser }) => {
      const { context: ctx, page } = await loginUser(browser, me.email, me.password, { viewport });
      await openDashboard(page);
      for (const name of ['Add food', 'Edit weight', 'Manage todos', 'Edit note']) {
        await test.step(name, () => expectTrapAndReturn(page, page.getByRole('button', { name, exact: true })));
      }
      // An AlertDialog over a dialog: focus returns to the dialog's Delete.
      await visible(page.getByRole('button', { name: 'Edit weight' })).click();
      const del = page.getByRole('dialog', { name: 'Edit weight' }).getByRole('button', { name: /delete/i });
      await test.step('delete weight confirmation', () => expectTrapAndReturn(page, del, 'alertdialog'));
      await ctx.close();
    });

    test('settings, plan and account dialogs trap focus and return it', async ({ browser }) => {
      const { context: ctx, page } = await loginUser(browser, me.email, me.password, { viewport });
      await openPage(page, '/settings', page.getByRole('heading', { level: 1, name: 'Settings' }));
      await test.step('welcome tour', () => expectTrapAndReturn(page, page.getByTestId('replay-tour')));
      await openPage(page, '/plan', page.getByRole('heading', { level: 1, name: 'Plan' }));
      await test.step('plan, body details', () => expectTrapAndReturn(page, page.getByTestId('plan-details-edit')));
      await test.step('plan, goal', () => expectTrapAndReturn(page, page.getByTestId('plan-goal-edit')));
      await openPage(page, '/account', page.getByRole('heading', { level: 1, name: 'Account' }));
      for (const name of ['Change email', 'Change password', 'Two-factor authentication', 'API tokens', 'Import', 'Report an issue']) {
        await test.step(name, () => expectTrapAndReturn(page, page.getByRole('button', { name, exact: true })));
      }
      await ctx.close();
    });

    test('a timeline card is one toggle, reachable by Tab, ringed on focus, and still selects on a click anywhere', async ({ browser }) => {
      const { context: ctx, page } = await loginUser(browser, me.email, me.password, { viewport });
      await openDashboard(page);
      const friendCard = page.getByTestId('share-card').filter({ has: page.getByRole('button', { name: `Edit label for ${FRIEND_LABEL}` }) });
      const select = page.getByRole('button', { name: `View ${FRIEND_LABEL}'s day` });
      await expect(select).toHaveAttribute('aria-pressed', 'false');
      // Keyboard: the toggle takes focus, the CARD draws the ring, Enter selects.
      await select.focus();
      await page.keyboard.press('Shift+Tab');
      await page.keyboard.press('Tab');
      await expect(select).toBeFocused();
      expect(await friendCard.evaluate((el) => getComputedStyle(el).boxShadow)).not.toBe('none');
      await page.keyboard.press('Enter');
      await expect(page).toHaveURL(new RegExp(`[?&]user=${friend.id}\\b`));
      await expect(select).toHaveAttribute('aria-pressed', 'true');
      // The next Tab moves on to the label button, a sibling, not a child.
      await page.keyboard.press('Tab');
      await expect(page.getByRole('button', { name: `Edit label for ${FRIEND_LABEL}` })).toBeFocused();
      // Pointer: a click on the card's summary text (no control there) selects.
      await clickCardText(page, page.getByTestId('share-card').first());
      await expect(page).not.toHaveURL(new RegExp(`[?&]user=${friend.id}\\b`));
      await expect(page.getByRole('button', { name: 'View your day' })).toHaveAttribute('aria-pressed', 'true');
      await ctx.close();
    });

    test('the first Tab reaches a skip link that moves focus to the main content', async ({ browser }) => {
      const { context: ctx, page } = await loginUser(browser, me.email, me.password, { viewport });
      for (const path of ['/dashboard', '/settings']) {
        // Signed in and loaded: until the session resolves, the guest shell
        // (with its own <main>) is up, and swapping shells drops focus.
        await openPage(page, path, page.getByRole('heading', { level: 1 }));
        await page.keyboard.press('Tab');
        const skip = page.getByRole('link', { name: 'Skip to main content' });
        await expect(skip).toBeFocused();
        await expect(skip).toBeInViewport();
        await page.keyboard.press('Enter');
        await expect(page.getByRole('main')).toBeFocused();
        // The next Tab lands inside main, past the navigation.
        await page.keyboard.press('Tab');
        expect(await page.evaluate(() => !!document.activeElement?.closest('main'))).toBe(true);
        expect(new URL(page.url()).hash).toBe('');
      }
      await ctx.close();
    });
  });
}
