import { test, expect, type Page } from '@playwright/test';
import { expireStepUpGrace, psql, refreshStepUpGrace } from './fixtures/helpers';
import {
  OIDC_LABEL, PASSWORD, createPasswordUser, deleteUsers, freshPage, lastStepUpAt, linkedUserId, me,
  newIdentity, openSSODialog, passwordLogin, signInAtIdP, startSSOFromLogin,
  type IdPIdentity,
} from './fixtures/oidc';

// SSO against the mock IdP in compose.test.yml (see fixtures/oidc.ts): linking
// to a password account, unlinking, SSO step-up, and the account-takeover
// rules for an IdP email the IdP has not verified (#879).
//
// Nothing here auto-creates an account, so nothing reads enable_registration;
// the sign-up flows are in oidc-signup.spec.ts, in the settings-readers lane.
// Every test makes its own identities and users (fixtures/oidc.ts newIdentity),
// so the tests run in parallel and a retry starts from a clean slate.
//
// SSO step-up must prove a fresh sign-in at the IdP (#882): the server sends
// max_age=0 and refuses an ID token whose `auth_time` predates the step-up, or
// has none. The mock copies any claim from its form into the ID token and adds
// no auth_time of its own, so each test chooses fresh, stale or missing.

const made: IdPIdentity[] = [];
test.afterAll(() => deleteUsers(...made));

function identity(tag: string, emailVerified = true) {
  const idp = newIdentity(tag, emailVerified);
  made.push(idp);
  return idp;
}

/** Open the change-password dialog and submit a new password. */
async function submitPasswordChange(page: Page, newPassword: string) {
  await page.goto('/account');
  await page.getByRole('button', { name: 'Change password' }).click();
  await expect(page.getByRole('dialog', { name: 'Change password' })).toBeVisible();
  await page.getByLabel('New password').fill(newPassword);
  await page.getByLabel('Confirm password').fill(newPassword);
  await page.getByRole('button', { name: 'Update password' }).click();
}

const stepUpDialog = (page: Page) => page.getByRole('dialog', { name: /confirm it's you/i });

/** Unix seconds, as the auth_time claim carries them. */
const nowSeconds = () => Math.floor(Date.now() / 1000);

test.describe('SSO and an existing account (#879)', () => {
  test('an unverified IdP email does not take over the password account with that email', async ({ browser }) => {
    const owner = identity('takeover-owner');
    const ownerId = createPasswordUser(owner);
    // A different subject that claims the owner's address, unverified.
    const attacker = { ...identity('takeover-attacker', false), email: owner.email };

    const { context, page } = await freshPage(browser);
    await startSSOFromLogin(page);
    await signInAtIdP(page, attacker);
    await page.waitForURL(/\/login/, { timeout: 15000 });
    await expect(page.getByText('An account with this email already exists.')).toBeVisible();
    expect(await me(page)).toBeNull();
    expect(linkedUserId(attacker.sub)).toBe('');
    expect(psql(`SELECT count(*) FROM user_oidc_accounts WHERE user_id = ${ownerId}`)).toBe('0');
    await context.close();
  });

  test('a verified IdP email signs into the proven account with that email and links it', async ({ browser }) => {
    // The control for the test above: same set-up, email_verified true.
    const owner = identity('autolink');
    const ownerId = createPasswordUser(owner);

    const { context, page } = await freshPage(browser);
    await startSSOFromLogin(page);
    await signInAtIdP(page, owner);
    await page.waitForURL('/dashboard', { timeout: 15000 });
    expect((await me(page))?.id).toBe(Number(ownerId));
    expect(linkedUserId(owner.sub)).toBe(ownerId);
    await context.close();
  });
});

test.describe('Linking SSO to a password account', () => {
  test('link needs step-up, then the IdP identity signs into the account', async ({ browser }) => {
    const idp = identity('link');
    const userId = createPasswordUser(idp);

    const { context, page } = await freshPage(browser);
    await passwordLogin(page, idp.email, PASSWORD);
    expireStepUpGrace(userId);

    const dialog = await openSSODialog(page);
    await dialog.getByRole('button', { name: 'Link' }).click();

    // POST /auth/oidc/link is step-up gated: the modal opens instead of the IdP.
    const modal = stepUpDialog(page);
    await expect(modal).toBeVisible();
    await modal.getByLabel('Password', { exact: true }).fill(PASSWORD);
    await modal.getByRole('button', { name: 'Continue' }).click();
    await page.waitForURL(/mock-oidc:8089/, { timeout: 15000 });
    // The callback checks the step-up again. STEP_UP_TTL is 10 s in this
    // stack, so pin "just elevated" rather than race the clock on a slow run.
    refreshStepUpGrace(userId);
    await signInAtIdP(page, idp);
    await page.waitForURL(/\/account/, { timeout: 15000 });
    await expect(page.getByText('Sign-in provider linked to your account.')).toBeVisible();
    expect(linkedUserId(idp.sub)).toBe(userId);
    await context.close();

    // The linked identity now signs in to the same account.
    const sso = await freshPage(browser);
    await startSSOFromLogin(sso.page);
    await signInAtIdP(sso.page, idp);
    await sso.page.waitForURL('/dashboard', { timeout: 15000 });
    expect((await me(sso.page))?.id).toBe(Number(userId));
    await sso.context.close();
  });

  test('the callback refuses a link whose step-up lapsed during the IdP round trip', async ({ browser }) => {
    const idp = identity('link-lapsed');
    const userId = createPasswordUser(idp);

    const { context, page } = await freshPage(browser);
    await passwordLogin(page, idp.email, PASSWORD);
    refreshStepUpGrace(userId);
    const dialog = await openSSODialog(page);
    await dialog.getByRole('button', { name: 'Link' }).click();
    await page.waitForURL(/mock-oidc:8089/, { timeout: 15000 });
    expireStepUpGrace(userId);
    await signInAtIdP(page, idp);
    await page.waitForURL(/\/account/, { timeout: 15000 });
    await expect(page.getByText('Could not link your sign-in provider.')).toBeVisible();
    expect(linkedUserId(idp.sub)).toBe('');
    await context.close();
  });

  test('an IdP identity with an unverified email is not linked', async ({ browser }) => {
    const owner = identity('link-unverified-owner');
    const userId = createPasswordUser(owner);
    const idp = identity('link-unverified', false);

    const { context, page } = await freshPage(browser);
    await passwordLogin(page, owner.email, PASSWORD);
    refreshStepUpGrace(userId);
    const dialog = await openSSODialog(page);
    await dialog.getByRole('button', { name: 'Link' }).click();
    refreshStepUpGrace(userId);
    await signInAtIdP(page, idp);
    await page.waitForURL(/\/account/, { timeout: 15000 });
    await expect(page.getByText('Your sign-in provider did not confirm your email.')).toBeVisible();
    expect(linkedUserId(idp.sub)).toBe('');
    await context.close();
  });
});

test.describe('Unlinking SSO', () => {
  test('unlink removes the identity', async ({ browser }) => {
    const idp = identity('unlink');
    const userId = createPasswordUser(idp, { linked: true });

    const { context, page } = await freshPage(browser);
    await passwordLogin(page, idp.email, PASSWORD);
    refreshStepUpGrace(userId);
    const dialog = await openSSODialog(page);
    await dialog.getByRole('button', { name: 'Unlink' }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Unlink' }).click();
    await expect(page.getByText(`${OIDC_LABEL} unlinked`)).toBeVisible();
    expect(linkedUserId(idp.sub)).toBe('');
    await context.close();
  });

  test('the last way to sign in cannot be unlinked', async ({ browser }) => {
    const idp = identity('unlink-last');
    const userId = createPasswordUser(idp, { linked: true });

    const { context, page } = await freshPage(browser);
    await passwordLogin(page, idp.email, PASSWORD);
    // Unlink is only reachable from a password session (RequireLocalAuth), so
    // the SSO identity becomes the account's only method once the password
    // is gone.
    psql(`UPDATE users SET password_hash = NULL WHERE id = ${userId}`);
    refreshStepUpGrace(userId);
    const dialog = await openSSODialog(page);
    await dialog.getByRole('button', { name: 'Unlink' }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Unlink' }).click();
    await expect(page.getByText('You need at least one way to sign in.')).toBeVisible();
    expect(linkedUserId(idp.sub)).toBe(userId);
    await context.close();
  });
});

test.describe('SSO step-up', () => {
  test('re-authenticating at the IdP with the linked identity elevates the session', async ({ browser }) => {
    const idp = identity('stepup');
    const userId = createPasswordUser(idp, { linked: true });

    const { context, page } = await freshPage(browser);
    await passwordLogin(page, idp.email, PASSWORD);
    expireStepUpGrace(userId);
    const before = Math.floor(Date.now() / 1000);

    await submitPasswordChange(page, 'stepup-new-password-1');
    const modal = stepUpDialog(page);
    await expect(modal).toBeVisible();
    await modal.getByRole('button', { name: `Continue with ${OIDC_LABEL}` }).click();
    await signInAtIdP(page, idp, { auth_time: nowSeconds() });
    await page.waitForURL(/\/account/, { timeout: 15000 });
    await expect(page.getByText('Re-authenticated. You can try your action again now.')).toBeVisible();
    // Read the elevation from the session row rather than retrying the
    // password change: STEP_UP_TTL is 10 s here, short enough for a slow run
    // to lapse between the redirect and a second form submit.
    expect(lastStepUpAt(userId)).toBeGreaterThanOrEqual(before);
    await context.close();
  });

  test('re-authenticating as a different IdP identity does not elevate the session', async ({ browser }) => {
    const idp = identity('stepup-mismatch');
    const userId = createPasswordUser(idp, { linked: true });
    const stranger = identity('stepup-stranger');

    const { context, page } = await freshPage(browser);
    await passwordLogin(page, idp.email, PASSWORD);
    expireStepUpGrace(userId);

    await submitPasswordChange(page, 'stepup-new-password-2');
    await stepUpDialog(page).getByRole('button', { name: `Continue with ${OIDC_LABEL}` }).click();
    await signInAtIdP(page, stranger, { auth_time: nowSeconds() });
    await page.waitForURL(/\/account/, { timeout: 15000 });
    await expect(page.getByText('That sign-in account is not linked to your user.')).toBeVisible();
    expect(lastStepUpAt(userId)).toBe(0);
    await context.close();
  });
  // The IdP answered from a sign-in that happened before the step-up began
  // (a live IdP session replayed): no credential was entered, so no elevation.
  test('an IdP sign-in older than the step-up does not elevate the session', async ({ browser }) => {
    const idp = identity('stepup-stale');
    const userId = createPasswordUser(idp, { linked: true });

    const { context, page } = await freshPage(browser);
    await passwordLogin(page, idp.email, PASSWORD);
    expireStepUpGrace(userId);

    await submitPasswordChange(page, 'stepup-new-password-3');
    await stepUpDialog(page).getByRole('button', { name: `Continue with ${OIDC_LABEL}` }).click();
    await signInAtIdP(page, idp, { auth_time: nowSeconds() - 3600 });
    await page.waitForURL(/\/account/, { timeout: 15000 });
    await expect(page.getByText('Your sign-in provider did not confirm a fresh sign-in.')).toBeVisible();
    expect(lastStepUpAt(userId)).toBe(0);
    await context.close();
  });

  // max_age=0 makes auth_time mandatory (OIDC Core 3.1.2.1), so an ID token
  // without it proves nothing about when the user signed in: refused.
  test('an ID token without auth_time does not elevate the session', async ({ browser }) => {
    const idp = identity('stepup-no-auth-time');
    const userId = createPasswordUser(idp, { linked: true });

    const { context, page } = await freshPage(browser);
    await passwordLogin(page, idp.email, PASSWORD);
    expireStepUpGrace(userId);

    await submitPasswordChange(page, 'stepup-new-password-4');
    await stepUpDialog(page).getByRole('button', { name: `Continue with ${OIDC_LABEL}` }).click();
    await signInAtIdP(page, idp);
    await page.waitForURL(/\/account/, { timeout: 15000 });
    await expect(page.getByText('Your sign-in provider did not confirm a fresh sign-in.')).toBeVisible();
    expect(lastStepUpAt(userId)).toBe(0);
    await context.close();
  });
});
