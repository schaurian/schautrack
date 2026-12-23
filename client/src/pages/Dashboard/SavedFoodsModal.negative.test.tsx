import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { useAuthStore } from '@/stores/authStore';
import type { SavedFood, User } from '@/types';
import SavedFoodsModal from './SavedFoodsModal';

vi.mock('@/api/savedFoods', () => ({
  listSavedFoods: vi.fn(),
  createSavedFood: vi.fn(),
  updateSavedFood: vi.fn(() => Promise.resolve({ ok: true })),
  deleteSavedFood: vi.fn(),
}));

import { listSavedFoods, updateSavedFood } from '@/api/savedFoods';

const food = {
  id: 3, name: 'Oats', emoji: null, amount: 150,
  macros: { protein: 5, carbs: 27, fat: 3, fiber: null, sugar: null },
  use_count: 0, last_used_at: null,
} as SavedFood;

// WEB-23: a saved food holds no negative values; "-50" kcal showed no inline
// error, then the save toasted a misleading "Enter a number" message.
describe('SavedFoodsModal negative values', () => {
  beforeEach(() => {
    vi.mocked(listSavedFoods).mockResolvedValue({ ok: true, savedFoods: [food] });
    vi.mocked(updateSavedFood).mockClear();
    useAuthStore.setState({ user: { id: 1, macrosEnabled: { calories: true, protein: true, carbs: true, fat: true } } as unknown as User });
  });

  it('marks -50 kcal inline and saves nothing', async () => {
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <SavedFoodsModal isOpen onClose={() => {}} />
      </QueryClientProvider>,
    );
    const row = await screen.findByTestId('saved-food-row');
    await user.click(within(row).getByRole('button', { name: /^Edit values of Oats,/ }));
    await user.click(within(row).getByRole('button', { name: /^Calories/ }));
    const input = document.activeElement as HTMLInputElement;
    await user.clear(input);
    await user.type(input, '-50{Enter}');
    expect(updateSavedFood).not.toHaveBeenCalled();
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(input).toHaveAccessibleDescription('Enter a value from 0 to 9999');
  });
});
