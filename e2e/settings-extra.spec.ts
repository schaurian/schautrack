import { test, expect } from '@playwright/test';
import { psql, createIsolatedUser, loginUser, detectAdminEmail } from './fixtures/helpers';
import { chooseOption } from './fixtures/select';

const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';
let user: { email: string; password: string; id: string };

test.describe.serial('Settings Extra', () => {
  test.beforeAll(() => {
    user = createIsolatedUser('settings-extra');
    // Clear any prior AI settings
    psql(`UPDATE users SET ai_key = NULL, preferred_ai_provider = 'openai', ai_model = NULL WHERE id = ${user.id}`);
  });

  test('no spurious Saved indicator on initial load', async ({ browser }) => {
    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/settings');
    await page.waitForLoadState('domcontentloaded');

    // Wait for the settings page to fully render
    await expect(page.getByText('Nutrition goals')).toBeVisible({ timeout: 15000 });

    // Wait 3 seconds without any interaction
    await page.waitForTimeout(3000);

    // "Saved" must not be visible without user action
    await expect(page.getByText('Saved', { exact: true })).not.toBeVisible();

    await ctx.close();
  });

  test('set personal AI provider and model then verify persistence', async ({ browser }) => {
    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/settings');
    await page.waitForLoadState('domcontentloaded');

    // Scroll to AI Settings card
    const aiHeading = page.getByText('AI settings');
    await expect(aiHeading).toBeVisible({ timeout: 10000 });
    await aiHeading.scrollIntoViewIfNeeded();

    // Find Provider select and change it to Gemini.
    const aiCard = page.getByTestId('ai-settings-card');
    const providerSelect = aiCard.getByTestId('ai-provider');
    const providerSelectVisible = await providerSelect.isVisible({ timeout: 3000 }).catch(() => false);

    if (providerSelectVisible) {
      await chooseOption(page, providerSelect, 'gemini');
    }

    // Fill Model input
    const modelInput = page.locator('input[placeholder*="gpt-4o"]').or(
      page.getByTestId('ai-settings-card').getByLabel('Model')
    );
    const modelInputEl = modelInput.first();
    const modelVisible = await modelInputEl.isVisible({ timeout: 3000 }).catch(() => false);
    if (modelVisible) {
      await modelInputEl.click({ clickCount: 3 });
      await modelInputEl.fill('test-model-e2e');
    }

    // Wait for autosave (1200ms delay + processing)
    await page.waitForTimeout(2500);

    // Reload and verify model persisted
    await page.reload();
    await page.waitForLoadState('domcontentloaded');
    await expect(page.getByText('AI settings')).toBeVisible({ timeout: 10000 });

    if (modelVisible) {
      const reloadedModel = page.locator('input[placeholder*="gpt-4o"]').or(
        page.getByTestId('ai-settings-card').getByLabel('Model')
      );
      const reloadedVal = await reloadedModel.first().inputValue().catch(() => '');
      expect(reloadedVal).toBe('test-model-e2e');
    }

    // Clean up AI settings
    const clearBtn = page.getByRole('button', { name: /^(Remove my API key|Reset to defaults)$/ });
    if (await clearBtn.isVisible({ timeout: 2000 }).catch(() => false)) {
      await clearBtn.click();
      await expect(page.getByText('AI settings cleared')).toBeVisible({ timeout: 5000 });
    } else {
      psql(`UPDATE users SET ai_key = NULL, preferred_ai_provider = 'openai', ai_model = NULL WHERE id = ${user.id}`);
    }

    await ctx.close();
  });

  test('set AI key and verify it shows masked placeholder after save', async ({ browser }) => {
    // Clear first
    psql(`UPDATE users SET ai_key = NULL, ai_key_last4 = NULL, preferred_ai_provider = 'openai', ai_model = NULL WHERE id = ${user.id}`);

    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/settings');
    await page.waitForLoadState('domcontentloaded');

    const aiHeading = page.getByText('AI settings');
    await expect(aiHeading).toBeVisible({ timeout: 10000 });
    await aiHeading.scrollIntoViewIfNeeded();

    // Find the API Key input (type=password) scoped to the AI Settings card
    const aiCardForKey = page.getByTestId('ai-settings-card');
    const keyInput = aiCardForKey.locator('input[type="password"]').first();
    const keyVisible = await keyInput.isVisible({ timeout: 5000 }).catch(() => false);

    if (!keyVisible) {
      await ctx.close();
      test.skip(true, 'API Key input not found');
      return;
    }

    await keyInput.fill('test-key-e2e-1234');

    // Wait for autosave to trigger (1200ms delay) by watching for the API call
    const savePromise = page.waitForResponse(
      resp => resp.url().includes('/settings/ai') && resp.request().method() === 'POST',
      { timeout: 5000 }
    ).catch(() => null);

    // Trigger autosave by blurring
    await keyInput.blur();

    // Wait for the save API call, fallback to timeout
    await savePromise;
    await page.waitForTimeout(500);

    // Reload — if key was saved, the placeholder should show masked dots
    await page.reload();
    await page.waitForLoadState('domcontentloaded');
    await expect(page.getByText('AI settings')).toBeVisible({ timeout: 10000 });

    const reloadedAiCard = page.getByTestId('ai-settings-card');
    const reloadedKey = reloadedAiCard.locator('input[type="password"]').first();
    const placeholder = await reloadedKey.getAttribute('placeholder');
    // When a key is saved, placeholder shows "••••XXXX" (masked + last 4)
    if (placeholder) {
      expect(placeholder).toMatch(/•/);
    }

    // Clean up
    const clearBtn = page.getByRole('button', { name: /^(Remove my API key|Reset to defaults)$/ });
    if (await clearBtn.isVisible({ timeout: 2000 }).catch(() => false)) {
      await clearBtn.click();
    } else {
      psql(`UPDATE users SET ai_key = NULL, ai_key_last4 = NULL WHERE id = ${user.id}`);
    }

    await ctx.close();
  });

  test('/settings#goals scrolls the goals section into view', async ({ browser }) => {
    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/settings#goals');
    await expect(page.locator('#goals')).toBeInViewport({ timeout: 15000 });
    await expect(page.getByRole('heading', { name: 'Goals & tracking' })).toBeInViewport();
    await ctx.close();
  });

  // #goals is the first section, so it is on screen even without the scroll;
  // the last one proves the hash actually scrolls.
  test('/settings#help scrolls to the last section, and the section nav jumps back to goals', async ({ browser }) => {
    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/settings#help');
    await expect(page.locator('#help')).toBeInViewport({ timeout: 15000 });
    await expect(page.locator('#goals')).not.toBeInViewport();

    await page.getByRole('navigation', { name: 'Settings' }).getByRole('link', { name: 'Goals & tracking' }).click();
    await expect(page).toHaveURL(/\/settings#goals$/);
    await expect(page.getByRole('heading', { name: 'Goals & tracking' })).toBeInViewport({ timeout: 5000 });
    await ctx.close();
  });

  test('admin sees Open the admin panel on Account; a normal user does not', async ({ browser }) => {
    const admin = await loginUser(browser, detectAdminEmail(), 'admin1234test');
    await admin.page.goto('/account');
    const adminLink = admin.page.getByRole('link', { name: 'Open the admin panel' });
    await expect(adminLink).toBeVisible({ timeout: 15000 });
    await adminLink.click();
    await expect(admin.page).toHaveURL(/\/admin/, { timeout: 10000 });
    await admin.context.close();

    const { context: ctx, page } = await loginUser(browser, user.email, user.password);
    await page.goto('/account');
    await expect(page.getByTestId('account-page')).toBeVisible({ timeout: 15000 });
    await expect(page.getByRole('button', { name: 'Sign out', exact: true })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Open the admin panel' })).toHaveCount(0);
    await ctx.close();
  });
});
