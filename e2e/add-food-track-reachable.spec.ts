import { test, expect } from '@playwright/test';
import { createIsolatedUser, loginUser, psql } from './fixtures/helpers';

// Add food on a phone with a full Saved foods row and a full Recent row: the
// Track button must be on screen without scrolling. The row sat sticky inside
// the <form>, and a sticky box cannot leave its containing block, so once the
// chip rows above pushed the form below the fold, Track went with it (found in
// the v2.12.0 screenshot refresh).
const baseURL = process.env.E2E_BASE_URL || 'http://localhost:3001';

test.describe('Add food Track button on a phone', () => {
  let user: { email: string; password: string; id: string };

  test.beforeAll(() => {
    user = createIsolatedUser('add-food-track');
    psql(`UPDATE users SET timezone = 'UTC' WHERE id = ${user.id}`);
    // The demo's six saved foods and eight recent foods, as in the screenshots.
    psql(`INSERT INTO saved_foods (user_id, name, emoji, amount, protein_g, carbs_g, fat_g) VALUES
      (${user.id}, 'Porridge', '🥣', 380, 12, 62, 8),
      (${user.id}, 'Protein shake', '🥤', 180, 27, 9, 3),
      (${user.id}, 'Greek yoghurt', '🍶', 240, 20, 22, 7),
      (${user.id}, 'Chicken salad', '🥗', 520, 42, 38, 19),
      (${user.id}, 'Espresso', '☕', 5, 0, 1, 0),
      (${user.id}, 'Banana', '🍌', 105, 1, 27, 0)`);
    const recent = [
      ['Protein shake', 180], ['Chicken salad bowl', 520], ['Pasta bolognese', 720], ['Flat white', 120],
      ['Overnight oats', 410], ['Salmon with rice', 640], ['Apple', 95], ['Dark chocolate', 160],
    ] as const;
    psql(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name, created_at) VALUES ${recent
      .map(([name, kcal], i) => `(${user.id}, (now() AT TIME ZONE 'UTC')::date - ${i + 1}, ${kcal}, '${name}', now() - interval '${i + 1} days')`)
      .join(', ')}`);
  });

  test('Track is fully in view at 390x844 with the Recent row populated', async ({ browser }) => {
    const { page } = await loginUser(browser, user.email, user.password, {
      viewport: { width: 390, height: 844 },
      hasTouch: true,
      timezoneId: 'UTC',
    });
    await page.goto(`${baseURL}/dashboard`);
    await page.getByTestId('add-food-mobile').click();
    const sheet = page.getByRole('dialog', { name: 'Add food' });
    await expect(sheet.getByTestId('recent-food-chip')).toHaveCount(8, { timeout: 15000 });

    // Nothing scrolled: the sheet as it opens.
    const track = sheet.getByRole('button', { name: 'Track', exact: true });
    await expect(track).toBeInViewport({ ratio: 1 });
    // And its row is on top there, not a chip drawn over it. (The row, not the
    // button: a disabled Button has pointer-events: none, so elementFromPoint
    // skips it and lands on the row behind.)
    const box = (await track.boundingBox())!;
    const onTop = await track.evaluate(
      (el, [x, y]) => !!el.parentElement?.contains(document.elementFromPoint(x, y)),
      [box.x + box.width / 2, box.y + box.height / 2],
    );
    expect(onTop).toBe(true);
  });
});
