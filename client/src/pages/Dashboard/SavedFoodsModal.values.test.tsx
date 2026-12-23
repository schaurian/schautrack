import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from '@/i18n';
import { useAuthStore } from '@/stores/authStore';
import type { SavedFood, User } from '@/types';
import SavedFoodsModal from './SavedFoodsModal';

// Editing a saved food's value did `Number(raw)`: "abc" or German "12,5" is
// NaN, JSON.stringify turns NaN into null, and the server cleared the column
// with a success response.

vi.mock('@/api/savedFoods', () => ({
  listSavedFoods: vi.fn(),
  createSavedFood: vi.fn(),
  updateSavedFood: vi.fn(),
  deleteSavedFood: vi.fn(),
}));

import { createSavedFood, listSavedFoods, updateSavedFood } from '@/api/savedFoods';

const food: SavedFood = {
  id: 3, name: 'Oats', emoji: null, amount: 150,
  macros: { protein: 5, carbs: 27, fat: 3, fiber: null, sugar: null },
  use_count: 0, last_used_at: null,
} as SavedFood;

function renderModal() {
  return render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <SavedFoodsModal isOpen onClose={() => {}} />
    </QueryClientProvider>,
  );
}

describe('SavedFoodsModal value editing', () => {
  it('shows a saved food as one compact row: emoji slot, name and a summary, no pills until expanded', async () => {
    const user = userEvent.setup();
    renderModal();
    const row = await screen.findByTestId('saved-food-row');
    // No emoji, but the slot is there, so names line up with the rows that have one.
    expect(within(row).getByTestId('saved-food-emoji-slot')).toBeInTheDocument();
    expect(within(row).getByTestId('saved-food-summary')).toHaveTextContent('150 kcal · Protein 5 g · Carbs 27 g · Fat 3 g');
    expect(within(row).queryByRole('button', { name: /^Calories/ })).toBeNull();
    await user.click(within(row).getByRole('button', { name: /^Edit values of Oats,/ }));
    expect(within(row).getByRole('button', { name: /^Calories/ })).toBeInTheDocument();
  });

  beforeEach(() => {
    vi.mocked(listSavedFoods).mockResolvedValue({ ok: true, savedFoods: [food] });
    vi.mocked(updateSavedFood).mockReset();
    vi.mocked(updateSavedFood).mockResolvedValue({ ok: true, savedFood: food });
    vi.mocked(createSavedFood).mockReset();
    vi.mocked(createSavedFood).mockResolvedValue({ ok: true, savedFood: food });
    useAuthStore.setState({ user: { macrosEnabled: { calories: true, protein: true, carbs: true, fat: true } } as unknown as User });
  });
  afterEach(async () => {
    await i18n.changeLanguage('en');
  });

  /** A saved row is compact until expanded (review r1 #12); its value pills show then. */
  const expand = async (user: ReturnType<typeof userEvent.setup>) => {
    const summary = screen.queryByTestId('saved-food-summary') ?? await screen.findByTestId('saved-food-summary').catch(() => null);
    if (summary) await user.click(summary);
  };

  const editPill = async (user: ReturnType<typeof userEvent.setup>, label: RegExp, value: string) => {
    await expand(user);
    await user.click(await screen.findByRole('button', { name: label }));
    const input = document.activeElement as HTMLInputElement;
    await user.clear(input);
    await user.type(input, `${value}{Enter}`);
    return input;
  };

  it('never sends null for invalid input: marks it inline instead', async () => {
    const user = userEvent.setup();
    renderModal();
    const input = await editPill(user, /Calories/, 'abc');
    expect(updateSavedFood).not.toHaveBeenCalled();
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(input).toHaveAccessibleDescription('Enter a number or a calculation like 2*150');
  });

  it('saves German "12,5" g as the evaluated integer', async () => {
    await i18n.changeLanguage('de');
    const user = userEvent.setup();
    renderModal();
    await editPill(user, /Fat|Fett/, '12,5');
    expect(updateSavedFood).toHaveBeenCalledWith(3, { fat_g: 13 });
  });

  it('still clears a value on blank', async () => {
    const user = userEvent.setup();
    renderModal();
    await expand(user);
    await user.click(await screen.findByRole('button', { name: /Protein/ }));
    const input = document.activeElement as HTMLInputElement;
    await user.clear(input);
    await user.type(input, '{Enter}');
    expect(updateSavedFood).toHaveBeenCalledWith(3, { protein_g: null });
  });

  it('validates a new food\'s values before they reach the draft', async () => {
    await i18n.changeLanguage('de');
    const user = userEvent.setup();
    renderModal();
    await user.click(await screen.findByRole('button', { name: 'Neu' }));
    await user.keyboard('Brot{Enter}');
    // The draft row's calorie pill: invalid input is held inline...
    // The draft row renders above the list, so its pill comes first.
    await user.click((await screen.findAllByRole('button', { name: /Kalorien/ }))[0]);
    const input = document.activeElement as HTMLInputElement;
    await user.type(input, '1.200{Enter}');
    expect(input).toHaveAttribute('aria-invalid', 'true');
    // ...and a valid German decimal is handed up evaluated.
    await user.clear(input);
    await user.type(input, '80,5{Enter}');
    await user.click(screen.getByRole('button', { name: 'Hinzufügen' }));
    expect(createSavedFood).toHaveBeenCalledWith(expect.objectContaining({ name: 'Brot', amount: 81 }));
  });

  // The draft field is saved on blur, which clicking "Hinzufügen" triggers.
  // That save refused the value and returned before handing it up, so the
  // food was created without it and the row (and its error) vanished.
  it('refuses to add a new food while a draft field holds an invalid value (click, no Enter)', async () => {
    await i18n.changeLanguage('de');
    const user = userEvent.setup();
    renderModal();
    await user.click(await screen.findByRole('button', { name: 'Neu' }));
    await user.keyboard('Brot{Enter}');
    await user.click((await screen.findAllByRole('button', { name: /Kalorien/ }))[0]);
    const input = document.activeElement as HTMLInputElement;
    await user.type(input, 'abc');
    await user.click(screen.getByRole('button', { name: 'Hinzufügen' }));
    expect(createSavedFood).not.toHaveBeenCalled();
    expect(input).toBeInTheDocument();
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(input).toHaveAccessibleDescription('Gib eine Zahl oder eine Rechnung wie 2*150 ein');
    expect(input).toHaveFocus();

    // Fixing the value lets the food through, with it.
    await user.clear(input);
    await user.type(input, '80,5');
    await user.click(screen.getByRole('button', { name: 'Hinzufügen' }));
    expect(createSavedFood).toHaveBeenCalledWith(expect.objectContaining({ name: 'Brot', amount: 81 }));
  });

  it('drops the error when the edit is cancelled with Escape', async () => {
    const user = userEvent.setup();
    renderModal();
    const input = await editPill(user, /Calories/, 'abc');
    expect(input).toHaveAttribute('aria-invalid', 'true');
    await user.keyboard('{Escape}');
    expect(screen.queryByText('Enter a number or a calculation like 2*150')).toBeNull();
    // Re-opening the pill starts clean.
    await user.click(await screen.findByRole('button', { name: /Calories/ }));
    expect(document.activeElement).not.toHaveAttribute('aria-invalid');
  });

  it('a save that returns late leaves the field opened since it started open', async () => {
    let resolveFirst: (v: unknown) => void = () => {};
    vi.mocked(updateSavedFood).mockImplementationOnce(() => new Promise((r) => { resolveFirst = r; }) as never);
    const user = userEvent.setup();
    renderModal();
    await editPill(user, /Calories/, '200');
    // Straight on to protein while the calories save is still in flight.
    await user.click(screen.getByRole('button', { name: /Protein/ }));
    const protein = document.activeElement as HTMLInputElement;
    await user.clear(protein);
    await user.type(protein, '9');
    await act(async () => { resolveFirst({ ok: true, savedFood: food }); });
    expect(protein).toBeInTheDocument();
    expect(protein).toHaveValue('9');
  });
});
