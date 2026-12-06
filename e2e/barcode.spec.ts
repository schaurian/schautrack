import { test, expect } from './fixtures/auth';
import { login } from './fixtures/auth';
import { openAddFood } from './fixtures/helpers';

test.describe('Barcode Lookup', () => {
  test('manual barcode lookup populates entry form', async ({ page }) => {
    await login(page);
    const dialog = await openAddFood(page);

    // The scanner is a view inside Add food, marked as the scanner layer.
    await dialog.getByRole('button', { name: 'Scan barcode' }).click();
    const modal = dialog.locator('[data-modal-layer="scanner"]');
    await expect(modal).toBeVisible();

    // Switch to Manual mode
    await modal.getByRole('radio', { name: 'Manual' }).click();

    // Enter barcode and look up
    await modal.locator('input[inputmode="numeric"]').fill('4000417025005');
    await modal.getByRole('button', { name: 'Look up' }).click();

    // Wait for result (external API call)
    await expect(modal.getByTestId('barcode-kcal')).toBeVisible({ timeout: 15000 });

    // Add entry
    await modal.getByRole('button', { name: 'Add Entry' }).click();

    // Back on the form, populated
    await expect(modal).not.toBeVisible();
    await expect(dialog).toBeVisible();
    await expect(page.locator('input[placeholder="Breakfast, snack..."]')).not.toHaveValue('');
  });
});
