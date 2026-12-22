import { test, expect } from '@playwright/test';
import { psql, fetchMailpitMessages, clearMailpit, detectAdminEmail } from './fixtures/helpers';
import { chooseOption, selectedValue, expectSelectValue } from './fixtures/select';
import { completeStepUp } from './fixtures/stepup';

// storageState: 'e2e/.auth/admin.json' is set by the 'admin' project in playwright.config.ts

const ADMIN_EMAIL = detectAdminEmail();
// Seeded by e2e/setup-test-user.ts for both admin addresses.
const ADMIN_PASSWORD = 'admin1234test';

test.describe('Admin Panel', () => {
  test.describe.configure({ mode: 'serial' });
  test('admin panel loads', async ({ page }) => {
    await page.goto('/admin');
    await page.waitForURL(/\/admin/, { timeout: 10000 });

    // Users is the default tab; the other two are a tap away and addressable by hash.
    await expect(page.getByRole('tab', { name: 'Users' })).toHaveAttribute('aria-selected', 'true', { timeout: 10000 });
    await expect(page.getByText('Users (')).toBeVisible({ timeout: 5000 });

    await page.getByRole('tab', { name: 'Settings' }).click();
    await expect(page).toHaveURL(/\/admin#settings$/);
    await expect(page.getByText('Application settings')).toBeVisible({ timeout: 5000 });

    await page.getByRole('tab', { name: 'Invites' }).click();
    await expect(page).toHaveURL(/\/admin#invites$/);
    await expect(page.getByText('Invite codes')).toBeVisible({ timeout: 5000 });

    // A reload keeps the tab.
    await page.reload();
    await expect(page.getByRole('tab', { name: 'Invites' })).toHaveAttribute('aria-selected', 'true', { timeout: 10000 });
  });

  test('non-admin is redirected away from admin panel', async ({ browser }) => {
    // Use main test user session (non-admin)
    const context = await browser.newContext({ storageState: 'e2e/.auth/user.json' });
    const page = await context.newPage();

    await page.goto('/admin');
    // useRequireAdmin redirects non-admins to /dashboard, and the page says why.
    await expect(page).toHaveURL(/\/dashboard/, { timeout: 10000 });
    await expect(page.locator('[data-sonner-toast]').filter({ hasText: 'Access denied' })).toBeVisible({ timeout: 5000 });

    await context.close();
  });

  test('unauthenticated user is redirected to login from admin panel', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    await page.goto('/admin');
    await expect(page).toHaveURL(/\/login/, { timeout: 10000 });

    await context.close();
  });

  test('toggle registration mode and verify it persists', async ({ page }) => {
    await page.goto('/admin#settings');
    await page.waitForURL(/\/admin/, { timeout: 10000 });
    await expect(page.getByText('Application settings')).toBeVisible({ timeout: 10000 });

    const regSelect = page.getByTestId('admin-setting-enable_registration');
    await regSelect.scrollIntoViewIfNeeded();
    await expect(regSelect).toBeVisible({ timeout: 5000 });

    // Skip if env-controlled (disabled)
    if (await regSelect.isDisabled()) {
      test.skip();
      return;
    }

    const current = await selectedValue(regSelect);
    // Options are (default)/open/invite/false — 'true' no longer exists.
    const flipped = current === 'invite' ? 'open' : 'invite';

    await chooseOption(page, regSelect, flipped);

    // Save
    // Application settings autosave (23ec7697 removed the Save button);
    // wait for the shared saved indicator instead of clicking one.
    await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 8000 });

    // Reload and verify the value persisted
    await page.reload();
    await page.waitForURL(/\/admin/, { timeout: 10000 });
    await expect(page.getByText('Application settings')).toBeVisible({ timeout: 10000 });

    const reloadedSelect = page.getByTestId('admin-setting-enable_registration');
    await reloadedSelect.scrollIntoViewIfNeeded();
    await expectSelectValue(reloadedSelect, flipped);

    // Restore
    await chooseOption(page, reloadedSelect, current);
    // Application settings autosave (23ec7697 removed the Save button);
    // wait for the shared saved indicator instead of clicking one.
    await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 8000 });
  });

  test('create invite code', async ({ page }) => {
    await page.goto('/admin#invites');
    await page.waitForURL(/\/admin/, { timeout: 10000 });
    await expect(page.getByText('Invite codes')).toBeVisible({ timeout: 10000 });

    // Click Create Invite (without filling email — email is optional)
    await page.getByRole('button', { name: 'Create invite' }).click();

    // An invite code (monospace code text) should appear in the list
    await expect(page.locator('code').first()).toBeVisible({ timeout: 5000 });
  });

  test('delete unused invite code', async ({ page }) => {
    await page.goto('/admin#invites');
    await page.waitForURL(/\/admin/, { timeout: 10000 });
    await expect(page.getByText('Invite codes')).toBeVisible({ timeout: 10000 });

    // Create a fresh invite to ensure we have one to delete
    await page.getByRole('button', { name: 'Create invite' }).click();
    await page.waitForTimeout(1000);

    // Count invites by their <code> elements in the invite list section
    const inviteSection = page.getByTestId('invite-manager');
    const codesBefore = await inviteSection.locator('code').count();
    expect(codesBefore).toBeGreaterThan(0);

    // Find and click the first Delete button in the invite section
    const inviteDeleteBtn = inviteSection.locator('button').filter({ hasText: /^Delete$/ }).first();
    await inviteDeleteBtn.scrollIntoViewIfNeeded();
    await inviteDeleteBtn.click();

    // Code count should decrease by 1
    await expect(inviteSection.locator('code')).toHaveCount(codesBefore - 1, { timeout: 5000 });
  });

  test('view user list with test users', async ({ page }) => {
    await page.goto('/admin');
    await page.waitForURL(/\/admin/, { timeout: 10000 });
    await expect(page.getByText('Users (')).toBeVisible({ timeout: 10000 });

    // List uses infinite scroll (25 visible initially). Use the search to
    // find the test user instead of relying on it being in the first batch.
    await page.getByPlaceholder('Search by email...').fill('test@test.com');
    await expect(page.getByText('test@test.com').first()).toBeVisible({ timeout: 5000 });
  });

  test('admin cannot delete their own account via API', async ({ page }) => {
    await page.goto('/admin');
    await page.waitForURL(/\/admin/, { timeout: 10000 });

    // Get admin's own user ID
    const meRes = await page.request.get('/api/me');
    const { user } = await meRes.json();

    // Get CSRF token
    const csrfRes = await page.request.get('/api/csrf');
    const { token } = await csrfRes.json();

    // Deleting a user is step-up gated (the harness's grace is 10s), so
    // re-authenticate first; the self-delete guard is what this test is about.
    const stepUpRes = await page.request.post('/api/auth/step-up', {
      headers: { 'X-CSRF-Token': token },
      data: { password: ADMIN_PASSWORD },
    });
    expect(stepUpRes.status()).toBe(200);

    // Try to delete self via API — should return 400
    const deleteRes = await page.request.post(`/admin/users/${user.id}/delete`, {
      headers: { 'X-CSRF-Token': token },
    });
    expect(deleteRes.status()).toBe(400);
    const body = await deleteRes.json();
    expect(body.error).toContain('Cannot delete yourself');
  });

  test('toggle barcode feature and verify it persists', async ({ page }) => {
    await page.goto('/admin#settings');
    await page.waitForURL(/\/admin/, { timeout: 10000 });
    await expect(page.getByText('Application settings')).toBeVisible({ timeout: 10000 });

    const barcodeSelect = page.getByTestId('admin-setting-enable_barcode');
    await barcodeSelect.scrollIntoViewIfNeeded();
    await expect(barcodeSelect).toBeVisible({ timeout: 5000 });

    const current = await selectedValue(barcodeSelect);
    const flipped = current === 'true' ? 'false' : 'true';

    await chooseOption(page, barcodeSelect, flipped);
    // Application settings autosave (23ec7697 removed the Save button);
    // wait for the shared saved indicator instead of clicking one.
    await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 8000 });

    // Reload and verify persisted
    await page.reload();
    await page.waitForURL(/\/admin/, { timeout: 10000 });
    await expect(page.getByText('Application settings')).toBeVisible({ timeout: 10000 });

    const barcodeSelect2 = page.getByTestId('admin-setting-enable_barcode');
    await barcodeSelect2.scrollIntoViewIfNeeded();
    await expectSelectValue(barcodeSelect2, flipped);

    // Restore
    await chooseOption(page, barcodeSelect2, current);
    // Application settings autosave (23ec7697 removed the Save button);
    // wait for the shared saved indicator instead of clicking one.
    await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 8000 });
  });

  test('configure a DB-only setting and verify it persists', async ({ page }) => {
    await page.goto('/admin#settings');
    await page.waitForURL(/\/admin/, { timeout: 10000 });
    await expect(page.getByText('Application settings')).toBeVisible({ timeout: 10000 });

    // Use a DB-only (non-env-controlled) setting like AI_ENDPOINT to test save/persist.
    // SUPPORT_EMAIL may be env-controlled (disabled).
    const endpointInput = page.getByLabel('AI_ENDPOINT');
    await endpointInput.scrollIntoViewIfNeeded();

    // Skip if env-controlled
    if (await endpointInput.isDisabled()) {
      test.skip();
      return;
    }

    const original = await endpointInput.inputValue();
    const testValue = 'https://test-endpoint.example.com/v1';

    await endpointInput.click({ clickCount: 3 });
    await endpointInput.fill(testValue);

    // Application settings autosave (23ec7697 removed the Save button);
    // wait for the shared saved indicator instead of clicking one.
    await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 8000 });

    // Reload and verify
    await page.reload();
    await page.waitForURL(/\/admin/, { timeout: 10000 });
    await expect(page.getByText('Application settings')).toBeVisible({ timeout: 10000 });

    const endpointInput2 = page.getByLabel('AI_ENDPOINT');
    await endpointInput2.scrollIntoViewIfNeeded();
    await expect(endpointInput2).toHaveValue(testValue, { timeout: 5000 });

    // Restore original value
    await endpointInput2.click({ clickCount: 3 });
    await endpointInput2.fill(original);
    // Application settings autosave (23ec7697 removed the Save button);
    // wait for the shared saved indicator instead of clicking one.
    await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 8000 });
  });

  test('delete a user with cascade and verify removal', async ({ page }) => {
    const deleteEmail = 'admin-delete-test@test.com';

    // Create a dummy user with some entries via psql
    const hash = psql(`SELECT password_hash FROM users WHERE email = 'test@test.com' LIMIT 1`);
    psql(`DELETE FROM users WHERE email = '${deleteEmail}'`);
    psql(`INSERT INTO users (email, password_hash, email_verified) VALUES ('${deleteEmail}', '${hash}', true)`);
    const userId = psql(`SELECT id FROM users WHERE email = '${deleteEmail}'`);
    psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name) VALUES (${userId}, CURRENT_DATE, 500, 'Test entry')`);

    await page.goto('/admin');
    await page.waitForURL(/\/admin/, { timeout: 10000 });
    await expect(page.getByText('Users (')).toBeVisible({ timeout: 10000 });

    // Search for the user
    const searchInput = page.locator('input[placeholder="Search by email..."]');
    await searchInput.fill(deleteEmail);
    await page.waitForTimeout(500); // debounce
    await expect(page.getByText(deleteEmail).first()).toBeVisible({ timeout: 5000 });

    const row = page.getByTestId('admin-user-row').filter({ hasText: deleteEmail });
    const openDelete = async () => {
      await row.getByRole('button', { name: 'More actions' }).click();
      await page.getByRole('menuitem', { name: 'Delete' }).click();
      const dialog = page.getByRole('alertdialog');
      await expect(dialog).toContainText(`Delete ${deleteEmail}?`);
      return dialog;
    };

    // Cancel deletes nothing.
    let dialog = await openDelete();
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await expect(dialog).toBeHidden();
    expect(psql(`SELECT id FROM users WHERE email = '${deleteEmail}'`)).toBe(userId);

    // Confirm deletes.
    dialog = await openDelete();
    await dialog.getByRole('button', { name: 'Delete user' }).click();
    // Deleting a user needs a fresh step-up; the harness's grace is 10s.
    await completeStepUp(page, ADMIN_PASSWORD);
    await expect(dialog).toBeHidden({ timeout: 5000 });

    // Wait for removal — clear search to see full list
    await searchInput.clear();
    await page.waitForTimeout(500);
    await expect(page.getByText(deleteEmail)).not.toBeVisible({ timeout: 5000 });

    // Verify via psql the user is gone
    const gone = psql(`SELECT id FROM users WHERE email = '${deleteEmail}'`);
    expect(gone).toBe('');
  });

  test('invite email sent via MailPit', async ({ page }) => {
    const inviteEmail = 'invite-check@test.com';
    await clearMailpit();

    await page.goto('/admin#invites');
    await page.waitForURL(/\/admin/, { timeout: 10000 });
    await expect(page.getByText('Invite codes')).toBeVisible({ timeout: 10000 });

    // Fill in the email and create invite
    const emailInput = page.locator('input[placeholder="Email (optional)"]');
    await emailInput.fill(inviteEmail);
    await page.getByRole('button', { name: 'Create invite' }).click();

    // Wait for invite to appear
    await expect(page.locator('code').first()).toBeVisible({ timeout: 5000 });

    // Verify email was sent to MailPit
    let messages: Awaited<ReturnType<typeof fetchMailpitMessages>> = [];
    for (let i = 0; i < 10; i++) {
      messages = await fetchMailpitMessages(inviteEmail);
      if (messages.length > 0) break;
      await page.waitForTimeout(500);
    }
    expect(messages.length).toBeGreaterThan(0);
    expect(messages[0].To.some((t) => t.Address === inviteEmail)).toBe(true);
  });

  test('cannot delete already-used invite code', async ({ page }) => {
    // Create an invite via psql that is already used
    const adminId = psql(`SELECT id FROM users WHERE email = '${ADMIN_EMAIL}'`);
    psql(`DELETE FROM invite_codes WHERE email = 'used-invite@test.com'`);
    // Insert a used invite: used_by points to an existing user
    const testUserId = psql(`SELECT id FROM users WHERE email = 'test@test.com'`);
    psql(
      `INSERT INTO invite_codes (code, email, created_by, used_by, used_at) ` +
      `VALUES ('USED-INVITE-CODE-E2E', 'used-invite@test.com', ${adminId}, ${testUserId}, NOW())`
    );

    await page.goto('/admin#invites');
    await page.waitForURL(/\/admin/, { timeout: 10000 });
    await expect(page.getByText('Invite codes')).toBeVisible({ timeout: 10000 });

    // Find the invite row by code text, then go up to the row container
    const codeEl = page.locator('code').filter({ hasText: 'USED-INVITE-CODE-E2E' });
    await expect(codeEl).toBeVisible({ timeout: 5000 });
    const inviteRow = page.getByTestId('invite-row').filter({ hasText: 'USED-INVITE-CODE-E2E' });

    // There should be no Delete button for a used invite
    const deleteBtn = inviteRow.locator('button').filter({ hasText: 'Delete' });
    await expect(deleteBtn).not.toBeVisible({ timeout: 2000 });

    // Cleanup
    psql(`DELETE FROM invite_codes WHERE code = 'USED-INVITE-CODE-E2E'`);
  });

  test('env-var controlled settings are locked and cannot be saved', async ({ page }) => {
    await page.goto('/admin#settings');
    await page.waitForURL(/\/admin/, { timeout: 10000 });
    await expect(page.getByText('Application settings')).toBeVisible({ timeout: 10000 });

    // SUPPORT_EMAIL is set via an env var, so its input should be disabled.
    const supportInput = page.getByLabel('SUPPORT_EMAIL');
    await supportInput.scrollIntoViewIfNeeded({ timeout: 5000 });
    await expect(supportInput).toBeDisabled({ timeout: 5000 });

    // Also verify via API: try to POST a change to an env-controlled setting
    const csrfRes = await page.request.get('/api/csrf');
    const { token: csrfToken } = await csrfRes.json();

    const saveRes = await page.request.post('/admin/settings', {
      data: { settings: { support_email: 'test@example.com' } },
      headers: { 'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json' },
    });
    // Backend rejects changes to env-controlled settings (400 or 403)
    expect([400, 403]).toContain(saveRes.status());
  });

  test('invite list shows statuses for unused, used, and expired invites', async ({ page }) => {
    const adminId = psql(`SELECT id FROM users WHERE email = '${ADMIN_EMAIL}'`);
    const testUserId = psql(`SELECT id FROM users WHERE email = 'test@test.com'`);

    // Remove any leftover test invites
    psql(`DELETE FROM invite_codes WHERE code IN ('E2E-UNUSED-CODE', 'E2E-USED-CODE', 'E2E-EXPIRED-CODE')`);

    // Unused invite (no expiry)
    psql(`INSERT INTO invite_codes (code, email, created_by) VALUES ('E2E-UNUSED-CODE', 'unused@test.com', ${adminId})`);

    // Used invite
    psql(
      `INSERT INTO invite_codes (code, email, created_by, used_by, used_at) ` +
      `VALUES ('E2E-USED-CODE', 'used2@test.com', ${adminId}, ${testUserId}, NOW())`
    );

    // Expired invite (expires_at in the past, not used)
    psql(
      `INSERT INTO invite_codes (code, email, created_by, expires_at) ` +
      `VALUES ('E2E-EXPIRED-CODE', 'expired@test.com', ${adminId}, NOW() - INTERVAL '1 day')`
    );

    await page.goto('/admin#invites');
    await page.waitForURL(/\/admin/, { timeout: 10000 });
    await expect(page.getByText('Invite codes')).toBeVisible({ timeout: 10000 });

    // Helper to find an invite row by its code
    function inviteRow(code: string) {
      return page.getByTestId('invite-row').filter({ hasText: code });
    }

    // Unused invite: should show a Delete button
    const unusedRow = inviteRow('E2E-UNUSED-CODE');
    await expect(unusedRow).toBeVisible({ timeout: 5000 });
    await expect(unusedRow.locator('button').filter({ hasText: 'Delete' })).toBeVisible({ timeout: 3000 });

    // Used invite: should NOT have Delete button
    const usedRow = inviteRow('E2E-USED-CODE');
    await expect(usedRow).toBeVisible({ timeout: 5000 });
    await expect(usedRow.locator('button').filter({ hasText: 'Delete' })).not.toBeVisible({ timeout: 2000 });

    // Expired invite: should be visible
    const expiredRow = inviteRow('E2E-EXPIRED-CODE');
    await expiredRow.scrollIntoViewIfNeeded({ timeout: 5000 });
    await expect(expiredRow).toBeVisible({ timeout: 5000 });
    await expect(expiredRow.getByText(/expires/i)).toBeVisible({ timeout: 3000 });

    // Cleanup
    psql(`DELETE FROM invite_codes WHERE code IN ('E2E-UNUSED-CODE', 'E2E-USED-CODE', 'E2E-EXPIRED-CODE')`);
  });

  test('settings sections render with the right keys', async ({ page }) => {
    await page.goto('/admin#settings');
    await page.waitForURL(/\/admin/, { timeout: 10000 });
    await expect(page.getByText('Application settings')).toBeVisible({ timeout: 10000 });

    // Spot-check each section title — confirms canonical sections render.
    // exact:true so 'Features' doesn't also match 'AI Features'.
    for (const title of ['General', 'AI features', 'OIDC / SSO', 'Passkeys', 'Features', 'SMTP', 'Security', 'SEO / deployment']) {
      await expect(page.getByRole('heading', { name: title, level: 3, exact: true })).toBeVisible({ timeout: 3000 });
    }
    // The imprint/legal settings were removed with the legal pages.
    await expect(page.getByRole('heading', { name: 'Legal Pages', level: 3, exact: true })).toHaveCount(0);
    for (const key of ['ENABLE_LEGAL', 'IMPRINT_URL', 'IMPRINT_ADDRESS', 'IMPRINT_EMAIL']) {
      await expect(page.getByLabel(key, { exact: true })).toHaveCount(0);
    }

    // Spot-check that the new keys exist as labelled fields.
    for (const key of ['STEP_UP_TTL', 'OIDC_ISSUER', 'PASSKEYS_RP_NAME', 'SMTP_HOST', 'BASE_URL']) {
      await expect(page.getByLabel(key)).toBeVisible({ timeout: 3000 });
    }
  });

  test('validators reject bad values via API', async ({ request }) => {
    const csrfRes = await request.get('/api/csrf');
    const setCookie = csrfRes.headers()['set-cookie'] || '';
    const { token: csrfToken } = await csrfRes.json();

    // Server-validated cases — each should be rejected with 400.
    const cases = [
      { settings: { step_up_ttl: 'not-a-duration' } },
      { settings: { smtp_port: '99999' } },
      { settings: { rate_limit_auth: '-5' } },
      { settings: { passkeys_rp_id: 'https://schautrack.com' } }, // scheme not allowed
      { settings: { oidc_issuer: 'not a url' } },
    ];
    for (const body of cases) {
      const res = await request.post('/admin/settings', {
        data: body,
        headers: { 'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json', Cookie: setCookie },
      });
      expect(res.status(), `expected 400 for ${JSON.stringify(body)}`).toBe(400);
    }
  });

  test('secret values are not returned by the API', async ({ request }) => {
    // Seed a known-shape secret so we can prove it isn't echoed back.
    psql(`INSERT INTO admin_settings (key, value) VALUES ('ai_key', 'sk-test-secret-MUST-NOT-LEAK') ON CONFLICT (key) DO UPDATE SET value = 'sk-test-secret-MUST-NOT-LEAK'`);
    try {
      const res = await request.get('/api/admin');
      const body = await res.json();
      const ai = body.settings.ai_key;
      expect(ai).toBeTruthy();
      expect(ai.secret).toBe(true);
      // value field is masked, isSet flag tells the UI something is stored.
      expect(ai.value).toBe('');
      expect(ai.isSet).toBe(true);
    } finally {
      psql(`DELETE FROM admin_settings WHERE key = 'ai_key'`);
    }
  });

  test('admin save writes an audit_log row', async ({ request }) => {
    const adminId = psql(`SELECT id FROM users WHERE email = '${ADMIN_EMAIL}'`);
    psql(`DELETE FROM audit_log WHERE action = 'admin_setting_changed' AND user_id = ${adminId} AND metadata->>'key' = 'ai_endpoint'`);

    const csrfRes = await request.get('/api/csrf');
    const setCookie = csrfRes.headers()['set-cookie'] || '';
    const { token: csrfToken } = await csrfRes.json();

    const newEndpoint = `https://audit-test-${Date.now()}.example.com/v1`;
    const res = await request.post('/admin/settings', {
      data: { settings: { ai_endpoint: newEndpoint } },
      headers: { 'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json', Cookie: setCookie },
    });
    expect(res.status()).toBe(200);

    // Audit row must exist with the action + key in metadata.
    const found = psql(
      `SELECT count(*) FROM audit_log WHERE action = 'admin_setting_changed' AND user_id = ${adminId} AND metadata->>'key' = 'ai_endpoint' AND metadata->>'value' = '${newEndpoint}'`,
    );
    expect(found).toBe('1');

    // Cleanup
    psql(`DELETE FROM admin_settings WHERE key = 'ai_endpoint'`);
  });
});
