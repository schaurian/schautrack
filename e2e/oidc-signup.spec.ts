import { test, expect } from '@playwright/test';
import { psql } from './fixtures/helpers';
import {
  deleteUsers, freshPage, linkedUserId, me, newIdentity, signInAtIdP, startSSOFromLogin, userIdByEmail,
  type IdPIdentity,
} from './fixtures/oidc';

// SSO sign-up: an unknown IdP identity auto-creates an account. Whether it may
// is decided by enable_registration, so this file READS that flag and runs in
// the `settings-readers` lane (playwright.config.ts). The invite-only half —
// which has to FLIP the flag — lives in invite-code.spec.ts, a writer.
//
// The IdP is the mock in compose.test.yml; see fixtures/oidc.ts for how the
// browser and the app both reach it.

test.describe('SSO sign-up', () => {
  const made: IdPIdentity[] = [];
  test.afterAll(() => deleteUsers(...made));

  test('a new verified identity creates an account, and signs back into the same one', async ({ browser }) => {
    const idp = newIdentity('signup');
    made.push(idp);

    const first = await freshPage(browser);
    await startSSOFromLogin(first.page);
    await signInAtIdP(first.page, idp);
    await first.page.waitForURL('/dashboard', { timeout: 15000 });
    const created = await me(first.page);
    expect(created?.email).toBe(idp.email);
    expect(created?.authMethod).toBe('oidc');
    // The IdP vouched for the address, so it counts as proven: a later
    // auto-link may rely on it.
    expect(psql(`SELECT email_proven FROM users WHERE id = ${created!.id}`)).toBe('t');
    expect(linkedUserId(idp.sub)).toBe(String(created!.id));
    await first.context.close();

    // Second sign-in, new browser: found by subject, not created again.
    const second = await freshPage(browser);
    await startSSOFromLogin(second.page);
    await signInAtIdP(second.page, idp);
    await second.page.waitForURL('/dashboard', { timeout: 15000 });
    expect((await me(second.page))?.id).toBe(created!.id);
    expect(psql(`SELECT count(*) FROM users WHERE email = :'email'`, { email: idp.email })).toBe('1');
    await second.context.close();
  });

  test('a new identity with an unverified email is refused, and no account is created', async ({ browser }) => {
    const idp = newIdentity('signup-unverified', false);
    made.push(idp);

    const { context, page } = await freshPage(browser);
    await startSSOFromLogin(page);
    await signInAtIdP(page, idp);
    await page.waitForURL(/\/login/, { timeout: 15000 });
    await expect(page.getByText('Your sign-in provider has not verified your email address.')).toBeVisible();
    expect(await me(page)).toBeNull();
    expect(userIdByEmail(idp.email)).toBe('');
    expect(linkedUserId(idp.sub)).toBe('');
    await context.close();
  });
});
