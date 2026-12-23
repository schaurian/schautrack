import { expect, type Browser, type Page } from '@playwright/test';
import * as crypto from 'crypto';

import { bcryptHash, psql } from './helpers';

/**
 * Helpers for the SSO specs, which sign in at the mock OpenID Connect provider
 * that compose.test.yml runs as `mock-oidc` (ghcr.io/navikt/mock-oauth2-server).
 *
 * How the browser reaches it: the issuer is `http://mock-oidc:8089/default` for
 * the app (compose DNS) AND for Chromium, which playwright.config.ts launches
 * with `--host-resolver-rules=MAP mock-oidc 127.0.0.1` so the name lands on the
 * port compose publishes. One host:port on both channels is what keeps the
 * issuer in the discovery document and the ID token equal to OIDC_ISSUER.
 *
 * The mock runs with `interactiveLogin`: every authorize request shows a form
 * with a subject field and a claims-JSON textarea, and the ID token carries
 * exactly what was typed. So a test picks its own identity per sign-in —
 * including `email_verified: false`, which no real IdP lets a test choose.
 */

/** OIDC_LABEL in compose.test.yml — the "Sign in with …" button text. */
export const OIDC_LABEL = 'Mock IdP';

/** The `provider` column the app stores: the issuer's host:port, since it is
 *  no known brand (config.deriveSlugAndLogo). */
export const OIDC_PROVIDER = 'mock-oidc:8089';

export interface IdPIdentity {
  sub: string;
  email: string;
  emailVerified: boolean;
}

/**
 * A fresh identity. Subjects and emails are unique per call, so tests never
 * share an IdP subject or a users.email row, whichever worker they land on and
 * however often a retry repeats them.
 */
export function newIdentity(tag: string, emailVerified = true): IdPIdentity {
  const id = `${tag}-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
  return { sub: `e2e-sub-${id}`, email: `e2e-oidc-${id}@test.local`, emailVerified };
}

/**
 * Complete the mock IdP's sign-in form. Call once the app has redirected the
 * page to the IdP; resolves once the browser has left the IdP again.
 */
export async function signInAtIdP(page: Page, identity: IdPIdentity, extraClaims: Record<string, unknown> = {}) {
  await page.waitForURL(/^http:\/\/mock-oidc:8089\/default\/authorize/, { timeout: 15000 });
  await page.locator('input[name="username"]').fill(identity.sub);
  await page.locator('textarea[name="claims"]').fill(JSON.stringify({
    email: identity.email,
    email_verified: identity.emailVerified,
    ...extraClaims,
  }));
  await page.locator('input[type="submit"]').click();
  await page.waitForURL(/^http:\/\/localhost:3001\//, { timeout: 15000 });
}

/** A browser context with no session (the SSO flows start signed out). */
export async function freshPage(browser: Browser) {
  const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  const page = await context.newPage();
  return { context, page };
}

/** Start SSO from the login page's "Sign in with Mock IdP" button. */
export async function startSSOFromLogin(page: Page) {
  await page.goto('/login');
  await page.getByRole('button', { name: `Sign in with ${OIDC_LABEL}` }).click();
}

/** Sign in with email and password through the login form. */
export async function passwordLogin(page: Page, email: string, password: string) {
  await page.goto('/login');
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.waitForURL('/dashboard', { timeout: 15000 });
}

export const PASSWORD = 'oidc-e2e-password-1';

/**
 * A password account with a proven email (as after a completed email
 * verification), optionally with an SSO identity already linked. Each call
 * makes a new row; delete it with deleteUsers().
 */
export function createPasswordUser(identity: IdPIdentity, opts: { linked?: boolean } = {}): string {
  const id = psql(
    `INSERT INTO users (email, password_hash, email_verified, email_proven)
     VALUES (:'email', :'hash', true, true) RETURNING id`,
    { email: identity.email, hash: bcryptHash(PASSWORD) },
  );
  if (opts.linked) {
    psql(
      `INSERT INTO user_oidc_accounts (user_id, provider, subject, email) VALUES (:'uid', :'provider', :'sub', :'email')`,
      { uid: id, provider: OIDC_PROVIDER, sub: identity.sub, email: identity.email },
    );
  }
  return id;
}

/** The user id an IdP subject is linked to, or '' when none. */
export function linkedUserId(sub: string): string {
  return psql(`SELECT user_id FROM user_oidc_accounts WHERE subject = :'sub'`, { sub });
}

/** The users.id for an email, or '' when there is no such account. */
export function userIdByEmail(email: string): string {
  return psql(`SELECT id FROM users WHERE email = :'email'`, { email });
}

/** Remove the accounts these identities created or were linked to. */
export function deleteUsers(...identities: IdPIdentity[]) {
  for (const { sub, email } of identities) {
    psql(
      `DELETE FROM users WHERE email = :'email' OR id IN (SELECT user_id FROM user_oidc_accounts WHERE subject = :'sub')`,
      { email, sub },
    );
  }
}

/** The Account page's single-sign-on dialog. */
export async function openSSODialog(page: Page) {
  await page.goto('/account');
  await page.getByRole('button', { name: 'Single sign-on' }).click();
  const dialog = page.getByRole('dialog', { name: 'Single sign-on' });
  await expect(dialog).toBeVisible();
  return dialog;
}

/** The signed-in user as /api/me reports it, or null when signed out. */
export async function me(page: Page): Promise<{ id: number; email: string; authMethod: string } | null> {
  const res = await page.request.get('/api/me');
  if (!res.ok()) return null;
  const body = await res.json() as { user?: { id: number; email: string; authMethod: string } };
  return body.user ?? null;
}

/** The newest step-up timestamp (unix seconds) in any session of this user; 0 when none. */
export function lastStepUpAt(userId: string): number {
  return Number(psql(
    `SELECT COALESCE(MAX((sess->>'step_up_at')::bigint), 0) FROM "session" WHERE sess->>'userId' = :'uid'`,
    { uid: userId },
  ));
}
