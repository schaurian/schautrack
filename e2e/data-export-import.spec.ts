import * as path from 'path';
import * as os from 'os';
import * as fs from 'fs';
import { test, expect } from '@playwright/test';
import { psql, createIsolatedUser, expireStepUpGrace } from './fixtures/helpers';
import { completeStepUp } from './fixtures/stepup';

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
let user: { email: string; password: string; id: string };

test.describe('Data Export / Import', () => {
  test.describe.configure({ mode: 'serial' });

  test.beforeAll(() => {
    user = createIsolatedUser('data-export');
  });

  async function loginAndGo(page: import('@playwright/test').Page, path = '/dashboard') {
    await page.goto(`${baseURL}/login`);
    await page.waitForLoadState('domcontentloaded');
    await page.getByLabel('Email').fill(user.email);
    await page.getByLabel('Password').fill(user.password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.waitForURL(/\/dashboard/, { timeout: 15000 });
    if (path !== '/dashboard') {
      await page.goto(`${baseURL}${path}`);
      await page.waitForURL(new RegExp(path), { timeout: 10000 });
    }
  }

  /** Account → Your data → Import; returns the dialog. */
  async function openImport(page: import('@playwright/test').Page) {
    await page.getByRole('button', { name: 'Import', exact: true }).click();
    const dialog = page.getByRole('dialog', { name: 'Import' });
    await expect(dialog).toBeVisible({ timeout: 10000 });
    // Focus moves into the dialog (WEB-11: its first tabbable is a display:none
    // file input, and focus used to stay on the page behind the modal).
    await expect.poll(() => dialog.evaluate((d) => d.contains(document.activeElement))).toBe(true);
    return dialog;
  }

  test('export data as JSON', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();

    // Seed test data via psql
    psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name) VALUES (${user.id}, '2026-01-15', 350, 'E2E Export Meal') ON CONFLICT DO NOTHING`);
    psql(`INSERT INTO weight_entries (user_id, entry_date, weight, body_fat) VALUES (${user.id}, '2026-01-15', 72.5, 21.4) ON CONFLICT (user_id, entry_date) DO UPDATE SET weight = 72.5, body_fat = 21.4`);
    psql(`INSERT INTO weight_entries (user_id, entry_date, weight) VALUES (${user.id}, '2026-01-16', 72.1) ON CONFLICT (user_id, entry_date) DO UPDATE SET weight = 72.1, body_fat = NULL`);

    await loginAndGo(page, '/account');

    // Expire the step-up grace server-side (deterministic) so the modal triggers.
    expireStepUpGrace(user.id);

    // Click Export — step-up modal gates the request.
    const exportBtn = page.getByRole('button', { name: 'Download my data', exact: true });
    await exportBtn.scrollIntoViewIfNeeded({ timeout: 10000 });

    const [download] = await Promise.all([
      page.waitForEvent('download'),
      (async () => {
        await exportBtn.click();
        await completeStepUp(page, user.password);
      })(),
    ]);

    // Verify download fires and filename contains "schautrack"
    expect(download.suggestedFilename()).toContain('schautrack');

    // Read and parse the downloaded JSON
    const downloadPath = await download.path();
    expect(downloadPath).not.toBeNull();

    const content = fs.readFileSync(downloadPath!, 'utf-8');
    const data = JSON.parse(content);

    // Verify top-level structure
    expect(Array.isArray(data.entries)).toBe(true);
    expect(Array.isArray(data.weights)).toBe(true);
    expect(data.user).toBeDefined();

    // Verify our seeded entry is present
    const exportedEntry = data.entries.find(
      (e: { date: string; name?: string; amount: number }) =>
        e.date === '2026-01-15' && e.name === 'E2E Export Meal'
    );
    expect(exportedEntry).toBeDefined();
    expect(exportedEntry.amount).toBe(350);

    // Verify our seeded weight is present
    const exportedWeight = data.weights.find(
      (w: { date: string; weight: number; body_fat?: number }) => w.date === '2026-01-15'
    );
    expect(exportedWeight).toBeDefined();
    expect(exportedWeight.weight).toBeCloseTo(72.5);
    expect(exportedWeight.body_fat).toBeCloseTo(21.4);

    // A weight-only day omits the key entirely rather than exporting null, so
    // a file from a user who never measures body fat looks like one from
    // before the field existed.
    const weightOnly = data.weights.find(
      (w: { date: string; body_fat?: number }) => w.date === '2026-01-16'
    );
    expect(weightOnly).toBeDefined();
    expect('body_fat' in weightOnly).toBe(false);

    await ctx.close();
  });

  test('import data from JSON', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();

    // Build a JSON fixture matching the export format
    const importFixture = {
      exported_at: new Date().toISOString(),
      user: {
        email: user.email,
        daily_goal: 2000,
        macros_enabled: {},
        macro_goals: {},
        weight_unit: 'kg',
        timezone: 'UTC',
      },
      entries: [
        {
          date: '2026-03-10',
          amount: 450,
          name: 'E2E Import Breakfast',
          created_at: '2026-03-10T08:00:00Z',
        },
        {
          date: '2026-03-10',
          amount: 600,
          name: 'E2E Import Lunch',
          created_at: '2026-03-10T12:00:00Z',
        },
      ],
      weights: [
        {
          date: '2026-03-10',
          weight: 68.0,
          body_fat: 19.8,
        },
        {
          date: '2026-03-11',
          weight: 67.8,
        },
      ],
    };

    // Write fixture to a temp file
    const tmpDir = os.tmpdir();
    const tmpFile = path.join(tmpDir, `schautrack-import-test-${Date.now()}.json`);
    fs.writeFileSync(tmpFile, JSON.stringify(importFixture));

    await loginAndGo(page, '/account');

    // Account → Your data → Import opens the import dialog.
    const dialog = await openImport(page);
    await expect(dialog.locator('button', { hasText: 'Choose a file' })).toBeVisible();

    // Use setInputFiles on the hidden file input (the visible button proxies it)
    const fileInput = dialog.locator('input[type="file"][accept=".json,application/json"]');
    await fileInput.setInputFiles(tmpFile);
    await expect(dialog.getByText(path.basename(tmpFile))).toBeVisible();

    // Import button should now be enabled
    const importBtn = dialog.getByRole('button', { name: 'Import', exact: true });
    await expect(importBtn).toBeEnabled({ timeout: 5000 });

    // Expire the step-up grace server-side, then import — the modal gates the request.
    expireStepUpGrace(user.id);
    await importBtn.click();
    // An AlertDialog gates the destructive import; confirm it first.
    const confirm = page.getByRole('alertdialog', { name: 'Replace all entries?' });
    await expect(confirm).toBeVisible();
    await confirm.getByRole('button', { name: 'Replace all entries', exact: true }).click();
    await completeStepUp(page, user.password);
    await expect(dialog.getByText(/Imported/i)).toBeVisible({ timeout: 15000 });

    // Clean up temp file
    fs.unlinkSync(tmpFile);

    // Verify imported entries are in the DB
    const importedCount = psql(
      `SELECT COUNT(*) FROM calorie_entries WHERE user_id = ${user.id} AND entry_date = '2026-03-10' AND entry_name LIKE 'E2E Import%'`
    );
    expect(Number(importedCount)).toBe(2);

    const importedWeight = psql(
      `SELECT weight FROM weight_entries WHERE user_id = ${user.id} AND entry_date = '2026-03-10'`
    );
    expect(parseFloat(importedWeight)).toBeCloseTo(68.0);

    const importedBodyFat = psql(
      `SELECT body_fat FROM weight_entries WHERE user_id = ${user.id} AND entry_date = '2026-03-10'`
    );
    expect(parseFloat(importedBodyFat)).toBeCloseTo(19.8);

    // A row without the key imports as NULL, not as a copy of a neighbour.
    const noBodyFat = psql(
      `SELECT COALESCE(body_fat::text, 'null') FROM weight_entries WHERE user_id = ${user.id} AND entry_date = '2026-03-11'`
    );
    expect(noBodyFat).toBe('null');

    // Importing a file that carries body fat turns the opt-in on, so the
    // restored readings are visible without hunting for a setting.
    const enabled = psql(`SELECT body_fat_enabled FROM users WHERE id = ${user.id}`);
    expect(enabled).toBe('t');

    await ctx.close();
  });

  test('Import button is disabled until file is selected', async ({ browser }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();

    await loginAndGo(page, '/account');

    const dialog = await openImport(page);
    const importBtn = dialog.getByRole('button', { name: 'Import', exact: true });

    // Button should be disabled before any file is chosen
    await expect(importBtn).toBeDisabled({ timeout: 5000 });

    // Write a minimal valid JSON to a temp file
    const tmpDir = os.tmpdir();
    const tmpFile = path.join(tmpDir, `schautrack-import-enable-test-${Date.now()}.json`);
    fs.writeFileSync(
      tmpFile,
      JSON.stringify({
        exported_at: new Date().toISOString(),
        user: { email: user.email, daily_goal: 2000 },
        entries: [{ date: '2026-02-01', amount: 100, name: 'E2E Import Enable Test' }],
        weights: [],
      })
    );

    // Select the file
    const fileInput = dialog.locator('input[type="file"][accept=".json,application/json"]');
    await fileInput.setInputFiles(tmpFile);

    // Button should now be enabled
    await expect(importBtn).toBeEnabled({ timeout: 5000 });

    // Cancel in the confirmation imports nothing and keeps the file chosen.
    const before = psql(`SELECT COUNT(*) FROM calorie_entries WHERE user_id = ${user.id}`);
    await importBtn.click();
    const confirm = page.getByRole('alertdialog', { name: 'Replace all entries?' });
    await confirm.getByRole('button', { name: 'Cancel' }).click();
    await expect(confirm).toHaveCount(0);
    await expect(dialog).toBeVisible();
    await expect(importBtn).toBeEnabled();
    expect(psql(`SELECT COUNT(*) FROM calorie_entries WHERE user_id = ${user.id}`)).toBe(before);

    fs.unlinkSync(tmpFile);

    await ctx.close();
  });
});
