import { test, expect } from '@playwright/test';
import { VARIANTS, checkAxe, checkHeadings } from './fixtures/axe';

/**
 * axe over /register in both themes, at desktop size and on a 390px phone.
 *
 * A separate file from a11y-matrix.spec.ts on purpose: /register reads the
 * global enable_registration flag, so it belongs in the settings-readers lane
 * of playwright.config.ts, after every spec that flips that flag. The file
 * name ends in `register.spec.ts`, which is what puts it there (and keeps it
 * out of `chromium`).
 */
for (const v of VARIANTS) {
  test(`axe: register, ${v.name}`, async ({ browser }) => {
    const ctx = await browser.newContext({ ...v.options, storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    await page.goto('/register');
    await expect(page.getByRole('heading', { level: 1, name: 'Create account' })).toBeVisible({ timeout: 15000 });
    await page.waitForLoadState('networkidle');
    await checkAxe(page, 'register', v);
    await checkHeadings(page, 'register');
    await ctx.close();
  });
}
