import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Entry } from '@/types';
import EntryList from './EntryList';

vi.mock('@/api/entries', () => ({ updateEntry: vi.fn(), deleteEntry: vi.fn(), createEntry: vi.fn() }));
vi.mock('@/api/savedFoods', () => ({ saveEntryAsFood: vi.fn() }));
import { updateEntry } from '@/api/entries';

const entry: Entry = { id: 7, date: '2026-11-03', time: '12:00', amount: 200, name: 'Lunch', macros: { protein: 20, carbs: null, fat: null } };

describe('EntryList edit of a second field while the first is saving', () => {
  let resolveFirst: (v: unknown) => void = () => {};
  beforeEach(() => {
    vi.mocked(updateEntry).mockReset()
      .mockImplementationOnce(() => new Promise((r) => { resolveFirst = r; }) as never)
      .mockResolvedValue({ ok: true } as never);
  });

  it('the protein edit the user is typing survives the name save completing', async () => {
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={new QueryClient()}>
        <EntryList entries={[entry]} canEdit enabledMacros={['protein']} caloriesEnabled autoCalcCalories={false} />
      </QueryClientProvider>,
    );
    await user.click(screen.getByRole('button', { name: /Lunch/ }));
    await user.type(screen.getByRole('textbox'), ' bowl');
    // Click straight on to the protein pill: blur starts the name save (slow).
    await user.click(screen.getByRole('button', { name: /Protein/ }));
    const protein = screen.getByRole('textbox', { name: /Protein/ });
    await user.clear(protein);
    await user.type(protein, '35');
    // The name save returns while the user is still in the protein field.
    await act(async () => { resolveFirst({ ok: true }); });
    await waitFor(() => expect(updateEntry).toHaveBeenCalledWith(7, { name: 'Lunch bowl' }));
    expect(screen.queryByRole('textbox', { name: /Protein/ })).toHaveValue('35');
  });
});
