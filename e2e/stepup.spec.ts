import { test, expect } from '@playwright/test';
import { bcryptHash, createIsolatedUser, expireStepUpGrace, psql } from './fixtures/helpers';
import { completeStepUp, cancelStepUp } from './fixtures/stepup';

// Each test uses a fresh login context so the storageState session age can't
// influence whether the step-up grace is fresh. Tests share one DB user and
// mutate the password, so they must run serially to avoid clobbering each
// other's logins.
test.describe.configure({ mode: 'serial' });

test.describe('Step-up auth', () => {
  let user: { email: string; password: string; id: string };

  test.beforeAll(() => {
    user = createIsolatedUser('stepup');
  });

  // Reset the user's password before every test. The "wrong password" test
  // mutates it (and we don't restore it inside the test because the cleanup
  // would race the 10s test-env step-up grace). Without this, every test
  // after "wrong password" fails to log in.
  test.beforeEach(() => {
    const hash = bcryptHash(user.password);
    psql(`UPDATE users SET password_hash = '${hash}' WHERE id = ${user.id}`);
  });

  async function login(page: import('@playwright/test').Page) {
    await page.goto('/login');
    await page.waitForLoadState('domcontentloaded');
    await page.getByLabel('Email').fill(user.email);
    await page.getByLabel('Password').fill(user.password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.waitForURL('/dashboard', { timeout: 15000 });
  }

  test('fresh login grants the grace window — first sensitive action skips modal', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await login(page);

    // Immediately after login, step-up is fresh. Password change should go
    // through without prompting.
    await page.goto('/account');
    await page.waitForURL('/account');
    await page.getByRole('button', { name: 'Change password' }).click();
    await expect(page.getByRole('dialog', { name: 'Change password' })).toBeVisible({ timeout: 5000 });

    const newPw = 'fresh-grace-pw-1';
    await page.getByLabel('New password').fill(newPw);
    await page.getByLabel('Confirm password').fill(newPw);
    await page.getByRole('button', { name: 'Update password' }).click();

    await expect(page.getByText(/password updated/i).first()).toBeVisible({ timeout: 5000 });
    await expect(page.getByRole('dialog', { name: /confirm it's you/i })).not.toBeVisible();

    // Restore original password (still in grace).
    await page.getByLabel('New password').fill(user.password);
    await page.getByLabel('Confirm password').fill(user.password);
    await page.getByRole('button', { name: 'Update password' }).click();
    await expect(page.getByText(/password updated/i).first()).toBeVisible({ timeout: 5000 });

    await ctx.close();
  });

  test('expired grace re-prompts; completing the modal retries the original request', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await login(page);

    await page.goto('/account');
    await page.waitForURL('/account');

    // Expire the step-up grace server-side (deterministic) instead of sleeping
    // past STEP_UP_TTL, so the next sensitive action re-prompts immediately.
    expireStepUpGrace(user.id);

    await page.getByRole('button', { name: 'Change password' }).click();
    await expect(page.getByRole('dialog', { name: 'Change password' })).toBeVisible({ timeout: 5000 });
    const newPw = 'after-expiry-pw-1';
    await page.getByLabel('New password').fill(newPw);
    await page.getByLabel('Confirm password').fill(newPw);
    await page.getByRole('button', { name: 'Update password' }).click();

    // Step-up modal must appear, and on completion the original request runs.
    await completeStepUp(page, user.password);
    await expect(page.getByText(/password updated/i).first()).toBeVisible({ timeout: 5000 });

    // Restore password — within fresh grace from the step-up just completed.
    await page.getByLabel('New password').fill(user.password);
    await page.getByLabel('Confirm password').fill(user.password);
    await page.getByRole('button', { name: 'Update password' }).click();
    await expect(page.getByText(/password updated/i).first()).toBeVisible({ timeout: 5000 });

    await ctx.close();
  });

  test('cancelling the modal rejects the original request', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await login(page);

    await page.goto('/account');
    await page.waitForURL('/account');

    // Expire grace server-side so the modal triggers.
    expireStepUpGrace(user.id);

    await page.getByRole('button', { name: 'Change password' }).click();
    await expect(page.getByRole('dialog', { name: 'Change password' })).toBeVisible({ timeout: 5000 });
    await page.getByLabel('New password').fill('cancel-test-pw-1');
    await page.getByLabel('Confirm password').fill('cancel-test-pw-1');
    await page.getByRole('button', { name: 'Update password' }).click();

    await cancelStepUp(page);

    // Original request rejected — no success message, password unchanged.
    await expect(page.getByText(/password updated/i)).not.toBeVisible({ timeout: 1000 });
    // The password dialog is still open underneath, with our entered values.
    await expect(page.getByRole('dialog', { name: 'Change password' })).toBeVisible();
    await expect(page.getByLabel('New password')).toHaveValue('cancel-test-pw-1');

    await ctx.close();
  });

  test('wrong password in step-up shows error, modal stays open', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await login(page);

    await page.goto('/account');
    await page.waitForURL('/account');
    expireStepUpGrace(user.id);

    await page.getByRole('button', { name: 'Change password' }).click();
    await expect(page.getByRole('dialog', { name: 'Change password' })).toBeVisible({ timeout: 5000 });
    await page.getByLabel('New password').fill('wrong-pw-test');
    await page.getByLabel('Confirm password').fill('wrong-pw-test');
    await page.getByRole('button', { name: 'Update password' }).click();

    const dialog = page.getByRole('dialog', { name: /confirm it's you/i });
    await expect(dialog).toBeVisible({ timeout: 5000 });
    await dialog.getByLabel('Password', { exact: true }).fill('definitely-wrong-password');
    await dialog.getByRole('button', { name: 'Continue' }).click();

    // Modal stays open with an error.
    await expect(dialog).toBeVisible();
    await expect(dialog.getByText(/invalid credentials/i)).toBeVisible({ timeout: 5000 });

    // Recover with the correct password.
    await dialog.getByLabel('Password', { exact: true }).fill(user.password);
    await dialog.getByRole('button', { name: 'Continue' }).click();
    await expect(dialog).not.toBeVisible({ timeout: 10000 });
    await expect(page.getByText(/password updated/i).first()).toBeVisible({ timeout: 5000 });

    // The user's password is now 'wrong-pw-test'. We don't restore it here:
    // a second password change might fall outside the step-up grace window
    // and re-prompt, complicating the assertion. The next test run resets
    // the user via createIsolatedUser, so the leftover state is harmless.

    await ctx.close();
  });

  test('Escape key cancels the modal (Radix dialog behavior)', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await login(page);
    await page.goto('/account');
    expireStepUpGrace(user.id);

    await page.getByRole('button', { name: 'Change password' }).click();
    await expect(page.getByRole('dialog', { name: 'Change password' })).toBeVisible({ timeout: 5000 });
    await page.getByLabel('New password').fill('escape-test-pw');
    await page.getByLabel('Confirm password').fill('escape-test-pw');
    await page.getByRole('button', { name: 'Update password' }).click();

    const dialog = page.getByRole('dialog', { name: /confirm it's you/i });
    await expect(dialog).toBeVisible({ timeout: 5000 });

    await page.keyboard.press('Escape');
    await expect(dialog).not.toBeVisible({ timeout: 5000 });
    // Escape closes only the topmost dialog: the password form stays.
    await expect(page.getByRole('dialog', { name: 'Change password' })).toBeVisible();

    // No password change should have happened.
    await expect(page.getByText(/password updated/i)).not.toBeVisible({ timeout: 1000 });

    await ctx.close();
  });

  // Radix hands the Escape listener to a new dialog only a render after it is
  // on screen: until then the dialog underneath still owns Escape. This
  // presses Escape the moment the step-up modal is inserted — inside that
  // window, every time — so it fails deterministically if Escape closes the
  // Change Password form instead of the modal on top of it.
  test('Escape pressed the instant the modal appears closes only the modal', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await login(page);
    await page.goto('/account');
    expireStepUpGrace(user.id);

    await page.getByRole('button', { name: 'Change Password' }).click();
    const form = page.getByRole('dialog', { name: 'Change Password' });
    await expect(form).toBeVisible({ timeout: 5000 });
    await page.getByLabel('New Password').fill('escape-race-pw-1');
    await page.getByLabel('Confirm Password').fill('escape-race-pw-1');

    await page.evaluate(() => {
      const w = window as unknown as { __escapeSent?: boolean };
      const obs = new MutationObserver(() => {
        const modal = Array.from(document.querySelectorAll('[role="dialog"]'))
          .find((el) => /confirm it's you/i.test(el.textContent ?? ''));
        if (!modal) return;
        obs.disconnect();
        (document.activeElement ?? document.body).dispatchEvent(
          new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
        );
        w.__escapeSent = true;
      });
      obs.observe(document.body, { childList: true, subtree: true });
    });
    await page.getByRole('button', { name: 'Update Password' }).click();

    // The modal did open (and got the Escape), so the checks below are not vacuous.
    await expect.poll(() => page.evaluate(() => (window as unknown as { __escapeSent?: boolean }).__escapeSent)).toBe(true);
    await expect(page.getByRole('dialog', { name: /confirm it's you/i })).not.toBeVisible({ timeout: 5000 });
    await expect(form).toBeVisible();
    await expect(page.getByLabel('New Password')).toHaveValue('escape-race-pw-1');
    await expect(page.getByText(/password updated/i)).not.toBeVisible({ timeout: 1000 });

    await ctx.close();
  });

  test('clicking outside the modal cancels (Radix dialog behavior)', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await login(page);
    await page.goto('/account');
    expireStepUpGrace(user.id);

    await page.getByRole('button', { name: 'Change password' }).click();
    await expect(page.getByRole('dialog', { name: 'Change password' })).toBeVisible({ timeout: 5000 });
    await page.getByLabel('New password').fill('outside-click-test-pw');
    await page.getByLabel('Confirm password').fill('outside-click-test-pw');
    await page.getByRole('button', { name: 'Update password' }).click();

    const dialog = page.getByRole('dialog', { name: /confirm it's you/i });
    await expect(dialog).toBeVisible({ timeout: 5000 });

    // Radix ignores outside presses until the modal is the top layer, which
    // happens a render after it appears; it marks that render by giving the
    // modal pointer-events:auto (none until then). A person can't click in that
    // gap: nothing closes, the click is just dropped. The test can, so wait for
    // that state and move the pointer onto the modal first, as a person would. A click in the gap that closes the WRONG dialog is a real bug,
    // and the instant-click test below covers it.
    await expect(dialog).toHaveCSS('pointer-events', 'auto');
    await dialog.hover();

    // Click on the overlay (top-left corner of the screen — outside any
    // dialog content). Radix Dialog dismisses on overlay click.
    await page.mouse.click(5, 5);
    await expect(dialog).not.toBeVisible({ timeout: 5000 });

    await expect(page.getByText(/password updated/i)).not.toBeVisible({ timeout: 1000 });

    await ctx.close();
  });

  // The outside-click twin of the instant-Escape test above: until Radix makes
  // the step-up modal the top layer, the Change Password dialog still treats a
  // press outside itself as "close me". This clicks the modal's overlay the
  // moment the modal is inserted, so it fails deterministically if that click
  // closes the form instead of the modal.
  test('a click outside the instant the modal appears closes only the modal', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await login(page);
    await page.goto('/account');
    expireStepUpGrace(user.id);

    await page.getByRole('button', { name: 'Change Password' }).click();
    const form = page.getByRole('dialog', { name: 'Change Password' });
    await expect(form).toBeVisible({ timeout: 5000 });
    await page.getByLabel('New Password').fill('click-race-pw-1');
    await page.getByLabel('Confirm Password').fill('click-race-pw-1');

    await page.evaluate(() => {
      const w = window as unknown as { __clickSent?: boolean };
      const obs = new MutationObserver(() => {
        const modal = Array.from(document.querySelectorAll('[role="dialog"]'))
          .find((el) => /confirm it's you/i.test(el.textContent ?? ''));
        if (!modal) return;
        obs.disconnect();
        // The modal's own overlay: the last one in the DOM, inserted with it.
        const overlay = Array.from(document.querySelectorAll('[data-slot="dialog-overlay"]')).pop();
        if (!overlay) return;
        const at = { bubbles: true, cancelable: true, button: 0, clientX: 5, clientY: 5 };
        overlay.dispatchEvent(new PointerEvent('pointerdown', { ...at, pointerType: 'mouse', isPrimary: true }));
        overlay.dispatchEvent(new MouseEvent('mousedown', at));
        overlay.dispatchEvent(new PointerEvent('pointerup', { ...at, pointerType: 'mouse', isPrimary: true }));
        overlay.dispatchEvent(new MouseEvent('mouseup', at));
        overlay.dispatchEvent(new MouseEvent('click', at));
        w.__clickSent = true;
      });
      obs.observe(document.body, { childList: true, subtree: true });
    });
    await page.getByRole('button', { name: 'Update Password' }).click();

    // The modal did open (and got the click), so the checks below are not vacuous.
    await expect.poll(() => page.evaluate(() => (window as unknown as { __clickSent?: boolean }).__clickSent)).toBe(true);
    await expect(page.getByRole('dialog', { name: /confirm it's you/i })).not.toBeVisible({ timeout: 5000 });
    await expect(form).toBeVisible();
    await expect(page.getByLabel('New Password')).toHaveValue('click-race-pw-1');
    await expect(page.getByText(/password updated/i)).not.toBeVisible({ timeout: 1000 });

    await ctx.close();
  });
});
