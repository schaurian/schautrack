import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import EntryList from './EntryList';

vi.mock('@/api/entries', () => ({ updateEntry: vi.fn(), deleteEntry: vi.fn(), createEntry: vi.fn() }));
vi.mock('@/api/savedFoods', () => ({ saveEntryAsFood: vi.fn() }));

// Walkthrough follow-up: with auto-calculate off, an entry logged with only
// macros stored 0 kcal and the day's ring counted 0, but the row said "– kcal",
// which reads as unsaved or still loading. The row says what the ring counts.
describe('EntryList macros-only entry', () => {
  it('shows 0 kcal, as the ring counts it, and stays editable', async () => {
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={new QueryClient()}>
        <EntryList
          entries={[{ id: 3, date: '2026-11-03', time: '08:00', amount: 0, name: 'Shake', macros: { protein: 30, carbs: 10, fat: 5 } }]}
          canEdit
          enabledMacros={['protein', 'carbs', 'fat']}
          caloriesEnabled
          autoCalcCalories={false}
        />
      </QueryClientProvider>,
    );
    const kcal = screen.getByTestId('entry-kcal');
    expect(kcal).toHaveAccessibleName('Calories 0 kcal');
    expect(kcal.querySelector('[data-value]')).toHaveTextContent(/^0$/);
    expect(kcal).not.toHaveTextContent('–');

    await user.click(kcal);
    expect(screen.getByRole('textbox', { name: /Calories/ })).toHaveValue('0');
  });
});
