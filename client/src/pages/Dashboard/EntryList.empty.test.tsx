import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Entry } from '@/types';
import EntryList from './EntryList';

vi.mock('@/api/entries', () => ({ updateEntry: vi.fn(() => Promise.resolve({ ok: true })), deleteEntry: vi.fn(), createEntry: vi.fn() }));
vi.mock('@/api/savedFoods', () => ({ saveEntryAsFood: vi.fn() }));

import { updateEntry } from '@/api/entries';

function renderList(entry: Entry) {
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <EntryList entries={[entry]} canEdit enabledMacros={['protein']} caloriesEnabled autoCalcCalories={false} />
    </QueryClientProvider>,
  );
}

// WEB-21: Add food refuses an entry with no calories and no macro, but an
// inline edit cleared the last value and stored a contentless "– kcal" row.
describe('EntryList inline edit keeps something to log', () => {
  beforeEach(() => vi.mocked(updateEntry).mockClear());

  it.each(['', '0'])('refuses to clear the only value with %j', async (typed) => {
    const user = userEvent.setup();
    renderList({ id: 7, date: '2026-11-03', time: '12:00', amount: 200, name: 'Lunch', macros: { protein: null } });
    await user.click(screen.getByRole('button', { name: /Calories/ }));
    const input = screen.getByRole('textbox');
    await user.clear(input);
    if (typed) await user.type(input, typed);
    await user.keyboard('{Enter}');
    expect(updateEntry).not.toHaveBeenCalled();
    expect(input).toHaveAccessibleDescription('Enter calories or at least one macro.');
  });

  it('still clears calories when a macro remains', async () => {
    const user = userEvent.setup();
    renderList({ id: 8, date: '2026-11-03', time: '12:00', amount: 200, name: 'Shake', macros: { protein: 30 } });
    await user.click(screen.getByRole('button', { name: /Calories/ }));
    const input = screen.getByRole('textbox');
    await user.clear(input);
    await user.keyboard('{Enter}');
    expect(updateEntry).toHaveBeenCalledWith(8, { amount: null });
  });
});
