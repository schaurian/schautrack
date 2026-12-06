import { test, expect } from '@playwright/test';
import { psql, bcryptHash, expireStepUpGrace } from './fixtures/helpers';
import { completeStepUp } from './fixtures/stepup';

const DELETE_EMAIL = 'delete-e2e@test.com';
const DELETE_PASSWORD = 'deletetest1234';

let deleteUserId: string;

function ensureDeleteUser(): string {
  const hash = bcryptHash(DELETE_PASSWORD);
  const exists = psql(`SELECT id FROM users WHERE email = '${DELETE_EMAIL}'`);
  if (exists) {
    psql(`UPDATE users SET password_hash = '${hash}', email_verified = true, totp_enabled = false, totp_secret = NULL WHERE email = '${DELETE_EMAIL}'`);
    psql(`DELETE FROM totp_backup_codes WHERE user_id = ${exists}`);
    return exists;
  }
  return psql(`INSERT INTO users (email, password_hash, email_verified) VALUES ('${DELETE_EMAIL}', '${hash}', true) RETURNING id`);
}

test.describe('Delete Account', () => {
  test.beforeAll(() => {
    deleteUserId = ensureDeleteUser();
  });

  test('user can delete their own account', async ({ browser }) => {
    // Log in as the disposable user in a fresh context
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    await page.goto('/login');
    await page.waitForLoadState('domcontentloaded');
    await page.getByLabel('Email').fill(DELETE_EMAIL);
    await page.getByLabel('Password').fill(DELETE_PASSWORD);
    await page.getByRole('button', { name: 'Log In' }).click();
    await page.waitForURL('/dashboard', { timeout: 15000 });

    // Navigate to the delete account page
    await page.goto('/delete');
    await page.waitForLoadState('domcontentloaded');

    // The delete page now shows just a confirm checkbox + button — credential
    // re-prompt is handled by the step-up modal.
    await expect(page.getByRole('heading', { name: 'Delete Account' })).toBeVisible();

    // Expire the step-up grace server-side (deterministic) so the modal triggers.
    expireStepUpGrace(deleteUserId);

    await page.getByRole('checkbox').check();
    await page.getByRole('button', { name: 'Delete My Account' }).click();
    await completeStepUp(page, DELETE_PASSWORD);

    // Navigates to /, which sends the now logged-out visitor to login
    await page.waitForURL(/\/login$/, { timeout: 10000 });

    await context.close();

    // Verify the account is truly gone by trying to log in again in a new context
    const verifyContext = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const verifyPage = await verifyContext.newPage();

    await verifyPage.goto('/login');
    await verifyPage.waitForLoadState('domcontentloaded');
    await verifyPage.getByLabel('Email').fill(DELETE_EMAIL);
    await verifyPage.getByLabel('Password').fill(DELETE_PASSWORD);
    await verifyPage.getByRole('button', { name: 'Log In' }).click();

    // Should get an error — the account no longer exists
    await expect(verifyPage.getByText(/Invalid credentials/i)).toBeVisible({ timeout: 5000 });

    await verifyContext.close();
  });
});
