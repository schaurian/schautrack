import { test, expect } from './fixtures/auth';
import { login } from './fixtures/auth';
import { openAddFood } from './fixtures/helpers';

test.describe('Barcode Lookup', () => {
  test('manual barcode lookup populates entry form', async ({ page }) => {
    // Answered here, not by OpenFoodFacts: the live lookup made this test fail
    // whenever world.openfoodfacts.org was slow or down (main, 2026-12-21, both
    // attempts). The server's side of the lookup, OpenFoodFacts' JSON included,
    // is handler/barcode_test.go's; this test is about the form.
    await page.route('**/api/barcode/4000417025005', (route) => route.fulfill({
      json: { ok: true, name: 'Stub chocolate bar', caloriesPer100g: 566, macrosPer100g: { protein: 8.7, carbs: 53.5, fat: 35 }, servingSize: '21 g', servingQuantity: 21 },
    }));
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

    await expect(modal.getByTestId('barcode-kcal')).toBeVisible();

    // Add entry
    await modal.getByRole('button', { name: 'Add entry' }).click();

    // Back on the form, populated
    await expect(modal).not.toBeVisible();
    await expect(dialog).toBeVisible();
    await expect(page.locator('input[placeholder="Breakfast, snack..."]')).toHaveValue('Stub chocolate bar');
  });

  // WEB-3: a 0 kcal product (Coca-Cola Zero) scanned after Nutella kept
  // Nutella's 539 kcal under the new name, and tracking logged them. The
  // lookups are answered locally: what matters is the form, not OpenFoodFacts.
  test('a 0 kcal scan replaces the previous scan\'s calories', async ({ page }) => {
    const products: Record<string, object> = {
      '3017620422003': { ok: true, name: 'Nutella', caloriesPer100g: 539, macrosPer100g: { protein: 6, carbs: 57, fat: 31 }, servingSize: null, servingQuantity: null },
      '5449000131805': { ok: true, name: 'Coca-Cola Zero', caloriesPer100g: 0, macrosPer100g: { protein: 0, carbs: 0, fat: 0 }, servingSize: null, servingQuantity: null },
    };
    await page.route('**/api/barcode/*', (route) => {
      const code = new URL(route.request().url()).pathname.split('/').pop() ?? '';
      return route.fulfill({ json: products[code] ?? { ok: false, error: 'not found' } });
    });
    await login(page);
    const dialog = await openAddFood(page);
    const kcal = dialog.getByTestId('entry-calories');

    for (const code of ['3017620422003', '5449000131805']) {
      await dialog.getByRole('button', { name: 'Scan barcode' }).click();
      const modal = dialog.locator('[data-modal-layer="scanner"]');
      await expect(modal).toBeVisible();
      await modal.getByRole('radio', { name: 'Manual' }).click();
      await modal.locator('input[inputmode="numeric"]').fill(code);
      await modal.getByRole('button', { name: 'Look up' }).click();
      await modal.getByRole('button', { name: 'Add entry' }).click();
      await expect(modal).not.toBeVisible();
    }

    await expect(page.locator('input[placeholder="Breakfast, snack..."]')).toHaveValue('Coca-Cola Zero');
    await expect(kcal).toHaveValue('0');
  });
});
