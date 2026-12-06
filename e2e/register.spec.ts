import { test, expect } from '@playwright/test';
import { acceptConsentIfShown } from './fixtures/consent';

test.describe('Registration', () => {
  test('registration page loads with form', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    await page.goto('/register');

    // Email and password fields should be visible
    await expect(page.getByLabel('Email')).toBeVisible({ timeout: 5000 });
    await expect(page.getByLabel('Password', { exact: true })).toBeVisible();

    await context.close();
  });

  test('navigate between login and register', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    await page.goto('/login');
    await page.getByText('Create account').click();
    await expect(page).toHaveURL(/\/register/);

    await page.getByText('Already have an account?').click();
    await expect(page).toHaveURL(/\/login/);

    await context.close();
  });

  test('confirm password mismatch marks the field invalid in destructive red', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    await page.goto('/register');
    await page.getByLabel('Password', { exact: true }).fill('test1234test');
    await page.getByLabel('Confirm Password').fill('different');
    // Blur the confirm field to trigger validation
    await page.getByLabel('Confirm Password').blur();

    // The field is flagged invalid (the FormMessage is wired to it) and its
    // border is the destructive token, the only hue the UI keeps.
    const confirmInput = page.locator('#confirm-password');
    await expect(confirmInput).toHaveAttribute('aria-invalid', 'true');
    await expect(confirmInput).toHaveCSS('border-top-color', 'rgb(220, 38, 38)');
    await expect(confirmInput).not.toHaveAttribute('data-status', 'success');

    // Error message should also appear
    await expect(page.getByText('Passwords do not match.')).toBeVisible();

    await context.close();
  });

  test('confirm password match shows a check, not an error', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    await page.goto('/register');
    await page.getByLabel('Password', { exact: true }).fill('test1234test');
    await page.getByLabel('Confirm Password').fill('test1234test');
    // Blur to trigger touched state
    await page.getByLabel('Confirm Password').blur();

    // A match is shown without hue: data-status="success" plus a check icon.
    const confirmInput = page.locator('#confirm-password');
    await expect(confirmInput).toHaveAttribute('data-status', 'success');
    await expect(confirmInput).toHaveAttribute('aria-invalid', 'false');
    await expect(page.getByTestId('confirm-password-match')).toBeVisible();
    await expect(page.getByText('Passwords do not match.')).toHaveCount(0);

    await context.close();
  });

  test('submit button disabled until all fields valid', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();

    await page.goto('/register');

    // Button should be disabled with empty fields
    const submitButton = page.getByRole('button', { name: 'Continue' });
    const hint = page.getByText('Fill in every field and accept both terms to continue.');
    await expect(submitButton).toBeDisabled();
    // A disabled Continue says what is missing.
    await expect(hint).toBeVisible();

    // Fill email only — still disabled
    await page.getByLabel('Email').fill('newuser@example.com');
    await expect(submitButton).toBeDisabled();

    // Fill password only — still disabled (no confirm)
    await page.getByLabel('Password', { exact: true }).fill('test1234test');
    await expect(submitButton).toBeDisabled();

    // Fill confirm with mismatched value — still disabled
    await page.getByLabel('Confirm Password').fill('different');
    await expect(submitButton).toBeDisabled();

    // Fix confirm password to match — and accept consent when the instance
    // shows the legal checkboxes — now enabled
    await page.getByLabel('Confirm Password').fill('test1234test');
    await acceptConsentIfShown(page);
    await expect(submitButton).toBeEnabled();
    await expect(hint).toHaveCount(0);

    await context.close();
  });
});
