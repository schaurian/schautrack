import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createRef } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import EntryForm, { type EntryFormHandle } from './EntryForm';

vi.mock('@/api/entries', () => ({ createEntry: vi.fn(() => Promise.resolve({ ok: true })) }));
vi.mock('@/api/savedFoods', () => ({ createSavedFood: vi.fn(() => Promise.resolve({ ok: true })) }));

import { createEntry } from '@/api/entries';
import { createSavedFood } from '@/api/savedFoods';

function renderForm() {
  const ref = createRef<EntryFormHandle>();
  render(
    <QueryClientProvider client={new QueryClient()}>
      <EntryForm ref={ref} selectedDate="2026-11-03" caloriesEnabled autoCalcCalories={false} enabledMacros={['protein', 'carbs', 'fat']} onSubmit={() => {}} />
    </QueryClientProvider>,
  );
  return ref;
}

const kcal = () => screen.getByTestId('entry-calories') as HTMLInputElement;
const nameField = () => screen.getByRole('textbox', { name: /food name/i }) as HTMLInputElement;

describe('EntryForm (sweep)', () => {
  beforeEach(() => {
    vi.mocked(createEntry).mockClear();
    vi.mocked(createSavedFood).mockClear();
  });

  it('WEB-3: a 0 kcal scan replaces the previous food\'s calories', () => {
    const ref = renderForm();
    act(() => ref.current?.applyResult({ name: 'Nutella', calories: 539, macros: { protein: 6, carbs: 57, fat: 31 } }));
    expect(kcal().value).toBe('539');
    act(() => ref.current?.applyResult({ name: 'Coca-Cola Zero', calories: 0, macros: { protein: 0, carbs: 0, fat: 0 } }));
    expect(nameField().value).toBe('Coca-Cola Zero');
    expect(kcal().value).toBe('0');
    expect((screen.getByTestId('entry-macro-protein') as HTMLInputElement).value).toBe('0');
  });

  it('WEB-3: a scan without calories clears the old ones', () => {
    const ref = renderForm();
    act(() => ref.current?.applyResult({ name: 'Nutella', calories: 539 }));
    act(() => ref.current?.applyResult({ name: 'Mystery' }));
    expect(kcal().value).toBe('');
  });

  it('WEB-21: whitespace is not input, and 0 kcal with no macro is refused inline', async () => {
    const user = userEvent.setup();
    renderForm();
    await user.type(kcal(), '  ');
    expect(screen.getByRole('button', { name: 'Track' })).toBeDisabled();
    await user.clear(kcal());
    await user.type(kcal(), '0');
    await user.click(screen.getByRole('button', { name: 'Track' }));
    expect(createEntry).not.toHaveBeenCalled();
    expect(kcal()).toHaveAttribute('aria-invalid', 'true');
    expect(kcal()).toHaveAccessibleDescription('Enter calories or at least one macro.');
  });

  it('WEB-22: Save as food refuses an invalid value instead of dropping it', async () => {
    const user = userEvent.setup();
    renderForm();
    await user.type(nameField(), 'Toast');
    await user.type(kcal(), 'abc');
    await user.click(screen.getByRole('button', { name: 'Add to saved foods' }));
    expect(createSavedFood).not.toHaveBeenCalled();
    expect(kcal()).toHaveAttribute('aria-invalid', 'true');
  });

  it('WEB-22: Save as food sends the evaluated per-serving values', async () => {
    const user = userEvent.setup();
    renderForm();
    await user.type(nameField(), 'Toast');
    await user.type(kcal(), '2*60');
    await user.type(screen.getByTestId('entry-macro-protein'), '4');
    await user.click(screen.getByRole('button', { name: 'Add to saved foods' }));
    expect(createSavedFood).toHaveBeenCalledWith({ name: 'Toast', amount: 120, protein_g: 4 });
  });
});
