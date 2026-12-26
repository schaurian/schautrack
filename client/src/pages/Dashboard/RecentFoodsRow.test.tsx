import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { Toaster } from '@/components/ui/sonner';
import type { RecentFood } from '@/api/entries';
import RecentFoodsRow, { RECENT_CHIPS } from './RecentFoodsRow';

// Recent foods in Add food: one tap logs the food again, by copying its latest
// entry on the server to the day the form logs to.

vi.mock('@/api/entries', () => ({
  getRecentFoods: vi.fn(),
  copyEntries: vi.fn(),
  deleteEntry: vi.fn(),
}));

import { copyEntries, getRecentFoods } from '@/api/entries';

const food = (id: number, name: string, count = 1): RecentFood => ({
  entry_id: id,
  name,
  calories: 100 + id,
  macros: { protein_g: 10, carbs_g: null, fat_g: null, fiber_g: null, sugar_g: null },
  count,
  last_date: '2026-12-24',
});

function renderRow(onTracked = vi.fn()) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <RecentFoodsRow selectedDate="2026-12-23" onTracked={onTracked} />
      <Toaster />
    </QueryClientProvider>,
  );
  return onTracked;
}

beforeEach(() => {
  vi.mocked(copyEntries).mockReset();
  vi.mocked(getRecentFoods).mockReset();
});

describe('RecentFoodsRow', () => {
  it('logs a recent food again on the form\'s day with one tap', async () => {
    const user = userEvent.setup();
    vi.mocked(getRecentFoods).mockResolvedValue({ ok: true, recent: [food(7, 'Oats', 4), food(9, 'Apple')] });
    vi.mocked(copyEntries).mockResolvedValue({ ok: true, date: '2026-12-23', ids: [50] });
    const onTracked = renderRow();

    const chip = await screen.findByRole('button', { name: /Oats/ });
    expect(chip).toHaveTextContent('107 kcal');
    expect(chip).toHaveAttribute('title', expect.stringContaining('logged 4 times'));
    await user.click(chip);

    expect(copyEntries).toHaveBeenCalledWith({ entry_ids: [7], target_date: '2026-12-23' });
    await waitFor(() => expect(onTracked).toHaveBeenCalled());
    expect(await screen.findByText('Logged Oats again')).toBeInTheDocument();
  });

  it('shows at most RECENT_CHIPS foods, and nothing without any', async () => {
    vi.mocked(getRecentFoods).mockResolvedValue({
      ok: true,
      recent: Array.from({ length: RECENT_CHIPS + 3 }, (_, i) => food(i + 1, `Food ${i + 1}`)),
    });
    renderRow();
    await waitFor(() => expect(screen.getAllByTestId('recent-food-chip')).toHaveLength(RECENT_CHIPS));
  });

  it('renders nothing when there are no recent foods', async () => {
    vi.mocked(getRecentFoods).mockResolvedValue({ ok: true, recent: [] });
    renderRow();
    await waitFor(() => expect(getRecentFoods).toHaveBeenCalled());
    expect(screen.queryByTestId('recent-foods-row')).toBeNull();
  });

  it('a failed copy does not close the sheet', async () => {
    const user = userEvent.setup();
    vi.mocked(getRecentFoods).mockResolvedValue({ ok: true, recent: [food(7, 'Oats')] });
    vi.mocked(copyEntries).mockRejectedValue(new Error('Entry not found'));
    const onTracked = renderRow();
    await user.click(await screen.findByRole('button', { name: /Oats/ }));
    expect(await screen.findByText('Entry not found')).toBeInTheDocument();
    expect(onTracked).not.toHaveBeenCalled();
  });
});
