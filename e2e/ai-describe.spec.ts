import { test, expect, type Page } from '@playwright/test';
import { psql, createIsolatedUser, loginUser, openAddFood } from './fixtures/helpers';
import { VARIANTS, checkAxe } from './fixtures/axe';

/**
 * Describe a meal in words (typed or dictated with the phone keyboard), check
 * the AI's items and grams, and carry the totals into the Add food form. The
 * provider is mocked at the browser, as in ai-estimation.spec.ts; the server
 * side of a text-only estimate is covered by the Go handler tests.
 */

const MEAL = 'two eggs, a slice of rye bread with butter, black coffee';
const ANSWER = {
  ok: true,
  calories: 330,
  food: 'Eggs, rye bread with butter, coffee',
  confidence: 'medium',
  macros: {},
  items: [
    { name: 'Two eggs', grams: 100, calories: 155, macros: {} },
    { name: 'Rye bread with butter', grams: 50, calories: 170, macros: {} },
    { name: 'Black coffee', grams: 250, calories: 5, macros: {} },
  ],
};

let user: { email: string; password: string; id: string };

test.beforeAll(() => {
  user = createIsolatedUser('ai-describe');
  // Consent for the stack's provider (compose.test.yml: openai); the step itself is in the vitest.
  psql(`UPDATE users SET ai_photo_consent_provider = 'openai', ai_photo_consent_at = NOW(), onboarding_completed_at = NOW() WHERE id = :id`, { id: user.id });
});

async function mockEstimate(page: Page) {
  const bodies: Record<string, unknown>[] = [];
  await page.route('**/api/ai/estimate', async (route) => {
    bodies.push(route.request().postDataJSON() as Record<string, unknown>);
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(ANSWER) });
  });
  return bodies;
}

async function openDescribe(page: Page) {
  const dialog = await openAddFood(page);
  await dialog.getByRole('button', { name: 'Describe' }).click();
  const field = dialog.getByRole('textbox', { name: 'What did you eat?' });
  await expect(field).toBeVisible();
  return { dialog, field };
}

test('a described meal is estimated from text alone, reviewed by grams, and fills the form', async ({ browser }) => {
  const { context, page } = await loginUser(browser, user.email, user.password);
  const bodies = await mockEstimate(page);
  await page.goto('/dashboard');

  const { dialog, field } = await openDescribe(page);
  // Dictation inserts text without key presses; fill() does the same.
  await field.fill(MEAL);
  await dialog.getByRole('button', { name: 'Estimate' }).click();

  const review = dialog.getByTestId('ai-describe-review');
  await expect(review).toBeVisible();
  expect(bodies).toEqual([{ context: MEAL }]);
  await expect(review.getByTestId('ai-describe-item')).toHaveCount(3);
  await expect(review.getByTestId('ai-describe-total')).toHaveText(/Total: 330 kcal/);

  const eggs = review.getByRole('textbox', { name: 'Grams of Two eggs' });
  await eggs.fill('150');
  await expect(review.getByTestId('ai-describe-total')).toHaveText(/Total: 408 kcal/);
  await review.getByRole('button', { name: 'Use these values' }).click();

  // Back on the form: the same review-and-Track step as a photo estimate.
  await expect(review).toBeHidden();
  await expect(dialog.getByTestId('entry-calories')).toHaveValue('408');
  await expect(dialog.locator('input[placeholder="Breakfast, snack..."]')).toHaveValue('Eggs, rye bread with butter, coffee');
  await context.close();
});

for (const variant of VARIANTS) {
  test(`axe: the Describe view and its review (${variant.name})`, async ({ browser }) => {
    const { context, page } = await loginUser(browser, user.email, user.password, variant.options);
    await mockEstimate(page);
    await page.goto('/dashboard');
    const { dialog, field } = await openDescribe(page);
    await checkAxe(page, `describe input (${variant.name})`, variant);

    // A phone tap target: the text field and Estimate are at least 44 px tall.
    const estimate = dialog.getByRole('button', { name: 'Estimate' });
    for (const box of [await field.boundingBox(), await estimate.boundingBox()]) {
      if (variant.mobile) expect.soft(box!.height).toBeGreaterThanOrEqual(44);
    }

    await field.fill(MEAL);
    await estimate.click();
    await expect(dialog.getByTestId('ai-describe-review')).toBeVisible();
    await checkAxe(page, `describe review (${variant.name})`, variant);
    if (variant.mobile) {
      const remove = dialog.getByRole('button', { name: 'Remove Two eggs' });
      expect.soft((await remove.boundingBox())!.height).toBeGreaterThanOrEqual(44);
    }
    await context.close();
  });
}
