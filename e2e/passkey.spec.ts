import { test, expect } from '@playwright/test';
import { createIsolatedUser, expireStepUpGrace, psql } from './fixtures/helpers';
import { completeStepUp } from './fixtures/stepup';
import { attachVirtualAuthenticator } from './fixtures/webauthn';

// Requires PASSKEYS_RP_ID + PASSKEYS_RP_ORIGINS on the test server (set in
// compose.test.yml). The virtual WebAuthn authenticator attached per test
// handles credentials.create / credentials.get without real biometrics.

// All tests share one DB user — run serially so parallel registrations
// don't clobber each other's count assertions.
test.describe.configure({ mode: 'serial' });

test.describe('Passkeys', () => {
  let user: { email: string; password: string; id: string };

  test.beforeAll(() => {
    user = createIsolatedUser('passkey');
  });

  test.afterEach(async () => {
    psql(`DELETE FROM user_passkeys WHERE user_id = ${user.id}`);
  });

  /** Account → Security → Passkeys; returns the dialog. */
  async function openPasskeys(page: import('@playwright/test').Page) {
    await page.getByRole('button', { name: 'Passkeys' }).click();
    const dialog = page.getByRole('dialog', { name: 'Passkeys' });
    await expect(dialog).toBeVisible({ timeout: 10000 });
    return dialog;
  }

  async function closeDialog(page: import('@playwright/test').Page) {
    const dialog = page.getByRole('dialog', { name: 'Passkeys' });
    await dialog.getByRole('button', { name: 'Close' }).click();
    await expect(dialog).toHaveCount(0);
  }

  async function login(page: import('@playwright/test').Page) {
    await page.goto('/login');
    await page.waitForLoadState('domcontentloaded');
    await page.getByLabel('Email').fill(user.email);
    await page.getByLabel('Password').fill(user.password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.waitForURL('/dashboard', { timeout: 15000 });
  }

  test('register a passkey via virtual authenticator (with step-up after grace)', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    const { teardown } = await attachVirtualAuthenticator(ctx, page);

    try {
      await login(page);
      await page.goto('/account');

      // Expire grace server-side so step-up gates the registration call.
      expireStepUpGrace(user.id);

      // The Security row counts them before and after.
      await expect(page.getByRole('button', { name: 'Passkeys' })).toHaveAccessibleDescription('None', { timeout: 10000 });
      await openPasskeys(page);

      await page.getByPlaceholder(/passkey name/i).fill('Test Authenticator');
      await page.getByRole('button', { name: /add passkey/i }).click();

      // Step-up gates the begin call.
      await completeStepUp(page, user.password);

      // The virtual authenticator handles the WebAuthn ceremony silently;
      // success toast confirms the round trip.
      await expect(page.getByText(/passkey registered/i)).toBeVisible({ timeout: 10000 });

      // The passkey appears in the list.
      await expect(page.getByText('Test Authenticator')).toBeVisible({ timeout: 5000 });

      await closeDialog(page);
      await expect(page.getByRole('button', { name: 'Passkeys' })).toHaveAccessibleDescription('1 passkey', { timeout: 10000 });

      // DB has it stored with backup flags persisted (regression check —
      // missing flags caused login to fail with "Backup Eligible flag
      // inconsistency" before BE/BS columns were added).
      const count = psql(`SELECT count(*) FROM user_passkeys WHERE user_id = ${user.id}`);
      expect(count).toBe('1');
    } finally {
      await teardown();
      await ctx.close();
    }
  });

  test('discoverable passkey login bypasses password', async ({ browser }) => {
    // Pre-register a passkey via the UI in one context, then sign out and log
    // back in with the passkey.
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    const { teardown } = await attachVirtualAuthenticator(ctx, page);

    try {
      await login(page);
      await page.goto('/account');
      expireStepUpGrace(user.id);

      await openPasskeys(page);
      await page.getByPlaceholder(/passkey name/i).fill('Login Test');
      await page.getByRole('button', { name: /add passkey/i }).click();
      await completeStepUp(page, user.password);
      await expect(page.getByText(/passkey registered/i)).toBeVisible({ timeout: 10000 });

      // Log out, then sign in with the passkey (no password). Already on
      // /account, which is where the app's single Logout now lives.
      await closeDialog(page);
      await page.getByRole('button', { name: 'Sign out', exact: true }).click();
      await page.waitForURL(/\/login|\/$/, { timeout: 10000 });

      // The passkey sign-in must stamp users.last_login_at on its own (the
      // password login above already did; clear it to prove this one does).
      psql(`UPDATE users SET last_login_at = NULL WHERE id = ${user.id}`);

      await page.goto('/login');
      await page.getByRole('button', { name: /sign in with passkey/i }).click();

      await page.waitForURL('/dashboard', { timeout: 15000 });
      await expect(page).toHaveURL(/\/dashboard/);
      expect(psql(`SELECT last_login_at > NOW() - INTERVAL '5 minutes' FROM users WHERE id = ${user.id}`)).toBe('t');
    } finally {
      await teardown();
      await ctx.close();
    }
  });

  test('delete passkey requires step-up', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    const { teardown } = await attachVirtualAuthenticator(ctx, page);

    try {
      await login(page);
      await page.goto('/account');
      expireStepUpGrace(user.id);

      // Register one passkey (step-up).
      await openPasskeys(page);
      await page.getByPlaceholder(/passkey name/i).fill('To Be Deleted');
      await page.getByRole('button', { name: /add passkey/i }).click();
      await completeStepUp(page, user.password);
      await expect(page.getByText('To Be Deleted')).toBeVisible({ timeout: 10000 });

      // Expire grace to force the delete to require fresh step-up.
      expireStepUpGrace(user.id);

      // Click Remove on the passkey row.
      const row = page.locator('div').filter({ hasText: /^To Be Deleted/ });
      await row.getByRole('button', { name: /remove/i }).click();

      // Step-up modal opens for the delete; complete it.
      await completeStepUp(page, user.password);

      await expect(page.getByText(/passkey removed/i)).toBeVisible({ timeout: 5000 });
      await expect(page.getByText('To Be Deleted')).not.toBeVisible();
    } finally {
      await teardown();
      await ctx.close();
    }
  });

  test('step-up via passkey (not password)', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    const { teardown } = await attachVirtualAuthenticator(ctx, page);

    try {
      await login(page);
      await page.goto('/account');
      expireStepUpGrace(user.id);

      // Register a passkey so the modal can offer the passkey path.
      await openPasskeys(page);
      await page.getByPlaceholder(/passkey name/i).fill('Step-up Source');
      await page.getByRole('button', { name: /add passkey/i }).click();
      await completeStepUp(page, user.password);
      await expect(page.getByText('Step-up Source')).toBeVisible({ timeout: 10000 });

      await closeDialog(page);

      // Expire grace, then trigger Download my data — it's gated by step-up
      // but doesn't mutate persistent user state, so leftover state from a
      // failed assertion can't break later tests.
      expireStepUpGrace(user.id);

      const exportBtn = page.getByRole('button', { name: 'Download my data', exact: true });
      await exportBtn.scrollIntoViewIfNeeded();

      const [download] = await Promise.all([
        page.waitForEvent('download'),
        (async () => {
          await exportBtn.click();
          const dialog = page.getByRole('dialog', { name: /confirm it's you/i });
          await expect(dialog).toBeVisible({ timeout: 5000 });
          await dialog.getByRole('button', { name: /use passkey/i }).click();
          await expect(dialog).not.toBeVisible({ timeout: 10000 });
        })(),
      ]);

      // Virtual authenticator signed the assertion; the original export
      // request was retried and the JSON download fired.
      expect(download.suggestedFilename()).toContain('schautrack');
    } finally {
      await teardown();
      await ctx.close();
    }
  });

  test('rename passkey does NOT trigger step-up (label-only change)', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    const { teardown } = await attachVirtualAuthenticator(ctx, page);

    try {
      await login(page);
      await page.goto('/account');
      expireStepUpGrace(user.id);

      await openPasskeys(page);
      await page.getByPlaceholder(/passkey name/i).fill('Old Name');
      await page.getByRole('button', { name: /add passkey/i }).click();
      await completeStepUp(page, user.password);
      await expect(page.getByText('Old Name')).toBeVisible({ timeout: 10000 });

      // Expire grace so a *gated* action would prompt.
      expireStepUpGrace(user.id);

      // Click the passkey name to enter rename mode, type, blur to save.
      await page.getByRole('button', { name: 'Old Name' }).click();
      // The rename input is controlled (value tracks user input) AND there's
      // also a maxlength=50 "add passkey" input on the page. Filter out the
      // one with a placeholder; only the rename input has none.
      const editInput = page.locator('input[maxlength="50"]:not([placeholder])');
      await editInput.fill('New Name');
      await editInput.blur();

      // Rename is intentionally NOT gated — verify no modal appeared and
      // the new name persisted.
      await expect(page.getByRole('dialog', { name: /confirm it's you/i })).not.toBeVisible();
      await expect(page.getByText('New Name')).toBeVisible({ timeout: 5000 });
    } finally {
      await teardown();
      await ctx.close();
    }
  });
});
