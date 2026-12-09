import { test, expect } from '@playwright/test';
import { psql, bcryptHash, expireStepUpGrace, createIsolatedUser, loginUser } from './fixtures/helpers';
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

test.describe('Delete account', () => {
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
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.waitForURL('/dashboard', { timeout: 15000 });

    // Navigate to the delete account page
    await page.goto('/delete');
    await page.waitForLoadState('domcontentloaded');

    // The delete page now shows just a confirm checkbox + button — credential
    // re-prompt is handled by the step-up modal.
    await expect(page.getByRole('heading', { name: 'Delete account' })).toBeVisible();

    // Expire the step-up grace server-side (deterministic) so the modal triggers.
    expireStepUpGrace(deleteUserId);

    // Disabled, with a hint saying why, until the box is ticked.
    const deleteBtn = page.getByRole('button', { name: 'Delete my account' });
    await expect(deleteBtn).toBeDisabled();
    await expect(page.getByText('Tick the box to confirm.')).toBeVisible();

    await page.getByRole('checkbox').check();
    await expect(deleteBtn).toBeEnabled();
    await expect(page.getByText('Tick the box to confirm.')).toHaveCount(0);
    await deleteBtn.click();
    await completeStepUp(page, DELETE_PASSWORD);

    // The session is gone: the app tears down like a logout and lands on the
    // login page, with a toast saying the account was deleted.
    await page.waitForURL(/\/login$/, { timeout: 10000 });
    await expect(page.getByText(/Account deleted/)).toBeVisible({ timeout: 5000 });

    await context.close();

    // Verify the account is truly gone by trying to log in again in a new context
    const verifyContext = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const verifyPage = await verifyContext.newPage();

    await verifyPage.goto('/login');
    await verifyPage.waitForLoadState('domcontentloaded');
    await verifyPage.getByLabel('Email').fill(DELETE_EMAIL);
    await verifyPage.getByLabel('Password').fill(DELETE_PASSWORD);
    await verifyPage.getByRole('button', { name: 'Sign in', exact: true }).click();

    // Should get an error — the account no longer exists
    await expect(verifyPage.getByText(/Invalid credentials/i)).toBeVisible({ timeout: 5000 });

    await verifyContext.close();
  });

  test('button disabled until confirmed', async ({ browser }) => {
    const u = createIsolatedUser('delete-disabled');
    const { context, page } = await loginUser(browser, u.email, u.password);
    await page.goto('/delete');
    const deleteBtn = page.getByRole('button', { name: 'Delete my account' });
    await expect(deleteBtn).toBeVisible({ timeout: 15000 });
    await expect(page.getByRole('checkbox')).not.toBeChecked();
    await expect(deleteBtn).toBeDisabled();
    // A forced click on the disabled button must not reach the server.
    let posted = false;
    page.on('request', (r) => { if (r.method() === 'POST' && new URL(r.url()).pathname === '/delete') posted = true; });
    await deleteBtn.click({ force: true });
    await page.waitForTimeout(500);
    expect(posted).toBe(false);
    expect(psql(`SELECT COUNT(*) FROM users WHERE id = ${u.id}`)).toBe('1');
    await context.close();
  });

  test('Cancel returns to /account and the account still logs in', async ({ browser }) => {
    const u = createIsolatedUser('delete-cancel');
    const { context, page } = await loginUser(browser, u.email, u.password);
    await page.goto('/account');
    // The Danger zone row is a router Link to /delete.
    await page.getByRole('link', { name: 'Delete account' }).click();
    await expect(page).toHaveURL(/\/delete$/, { timeout: 10000 });
    await page.getByRole('checkbox').check();
    await page.getByRole('link', { name: 'Cancel' }).click();
    await expect(page).toHaveURL(/\/account$/, { timeout: 10000 });
    await expect(page.getByTestId('account-page')).toBeVisible();
    await context.close();

    const again = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const p2 = await again.newPage();
    await p2.goto('/login');
    await p2.getByLabel('Email').fill(u.email);
    await p2.getByLabel('Password').fill(u.password);
    await p2.getByRole('button', { name: 'Sign in', exact: true }).click();
    await p2.waitForURL('/dashboard', { timeout: 15000 });
    await again.close();
  });
});
