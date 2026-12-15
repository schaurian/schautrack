import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from '@/i18n';
import type { DailyStat, SharedView } from '@/types';
import Timeline from './Timeline';

const view = (over: Partial<SharedView>): SharedView => ({
  userId: 1,
  email: 'me@example.com',
  label: 'You',
  isSelf: true,
  dailyGoal: 2000,
  goalThreshold: 10,
  dailyStats: [],
  todayStr: '2026-12-11',
  shares: { nutrition: true, weight: true, todos: true, notes: true, savedfoods: true },
  ...over,
});

const s = (date: string, total: number, status: DailyStat['status']): DailyStat => ({
  date, total, status, overThreshold: status === 'over_threshold',
});

// 2026-12-11 is a Friday; with Monday first, this week is Dec 7 – 13.
const MINE = [
  s('2026-12-07', 1980, 'under'),
  s('2026-12-08', 2105, 'over'),
  s('2026-12-09', 0, 'zero'),
  s('2026-12-10', 2250, 'over_threshold'),
  s('2026-12-11', 1240, 'pending'),
];
const ANNA = [s('2026-12-08', 1750, 'under'), s('2026-12-09', 1820, 'under')];
const VIEWS = [
  view({ dailyStats: MINE }),
  view({ userId: 2, email: 'anna@example.com', label: 'Anna', isSelf: false, linkId: 9, dailyGoal: 1800, dailyStats: ANNA }),
];

function renderTimeline(props: Partial<React.ComponentProps<typeof Timeline>> = {}) {
  const onPick = vi.fn();
  const onSelectUser = vi.fn();
  const onWeekChange = vi.fn();
  const result = render(
    <QueryClientProvider client={new QueryClient()}>
      <Timeline
        sharedViews={VIEWS}
        firstDay={1}
        weekOffset={0}
        onWeekChange={onWeekChange}
        todayStr="2026-12-11"
        selectedDate="2026-12-11"
        viewedUserId={1}
        onPick={onPick}
        onSelectUser={onSelectUser}
        {...props}
      />
    </QueryClientProvider>,
  );
  return { ...result, onPick, onSelectUser, onWeekChange };
}

const cards = () => screen.getAllByTestId('share-card');
const rings = (card: HTMLElement) => Array.from(within(card).getByTestId('week-grid').querySelectorAll('button'));

describe('Timeline self label', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('de');
  });
  afterEach(async () => {
    await i18n.changeLanguage('en');
  });

  // The server labels the self view with the literal English "You" (API
  // contract). The timeline names it from the catalog.
  it('names the self view in the active language, not the server literal', () => {
    renderTimeline();
    expect(screen.getByText('Du')).toBeInTheDocument();
    expect(screen.queryByText('You')).not.toBeInTheDocument();
    expect(screen.getByText('Anna')).toBeInTheDocument();
  });

  it('switches back to self when the self card is selected', async () => {
    const { onSelectUser } = renderTimeline({ viewedUserId: 2 });
    await userEvent.click(cards()[0]);
    expect(onSelectUser).toHaveBeenCalledWith(1);
  });
});

describe('Timeline week strip', () => {
  it('is always open: no collapse toggle, no range presets', () => {
    renderTimeline();
    expect(cards()).toHaveLength(2);
    expect(screen.queryByRole('button', { name: /history/i })).toBeNull();
    expect(screen.queryByRole('radio')).toBeNull();
  });

  it('titles the week and says how long ago it was', () => {
    const { rerender } = renderTimeline();
    expect(screen.getByTestId('week-title')).toHaveTextContent(/^Dec 7\s–\s13This week$/);
    rerender(
      <QueryClientProvider client={new QueryClient()}>
        <Timeline sharedViews={VIEWS} firstDay={1} weekOffset={-3} onWeekChange={vi.fn()} todayStr="2026-12-11" selectedDate="2026-12-11" viewedUserId={1} onPick={vi.fn()} onSelectUser={vi.fn()} />
      </QueryClientProvider>,
    );
    expect(screen.getByTestId('week-title')).toHaveTextContent(/^Nov 16\s–\s22\s*3 weeks ago$/);
  });

  it('steps back and forward a week; next is off on this week, previous after a year', async () => {
    const { onWeekChange, rerender } = renderTimeline();
    expect(screen.getByRole('button', { name: 'Next week' })).toBeDisabled();
    await userEvent.click(screen.getByRole('button', { name: 'Previous week' }));
    expect(onWeekChange).toHaveBeenLastCalledWith(-1);

    const at = (weekOffset: number) => (
      <QueryClientProvider client={new QueryClient()}>
        <Timeline sharedViews={VIEWS} firstDay={1} weekOffset={weekOffset} onWeekChange={onWeekChange} todayStr="2026-12-11" selectedDate="2026-12-11" viewedUserId={1} onPick={vi.fn()} onSelectUser={vi.fn()} />
      </QueryClientProvider>
    );
    rerender(at(-1));
    expect(screen.getByTestId('week-title')).toHaveTextContent('Last week');
    await userEvent.click(screen.getByRole('button', { name: 'Next week' }));
    expect(onWeekChange).toHaveBeenLastCalledWith(0);
    rerender(at(-52));
    expect(screen.getByRole('button', { name: 'Previous week' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Next week' })).toBeEnabled();
  });

  it('lines seven days up under the weekday header, today outlined and the rest of the week not pickable', () => {
    renderTimeline();
    expect(screen.getByTestId('week-header')).toHaveTextContent(/^MTWTFSS$/);
    const mine = rings(cards()[0]);
    expect(mine.map((b) => b.textContent)).toEqual(['7', '8', '9', '10', '11', '12', '13']);
    expect(mine.map((b) => b.getAttribute('data-status'))).toEqual(['success', 'warning', 'none', 'danger', 'none', 'none', 'none']);
    expect(mine[4]).toHaveAttribute('data-today', 'true');
    expect(mine[4]).toHaveAttribute('aria-pressed', 'true');
    expect(mine[5]).toBeDisabled();
    expect(mine[6]).toBeDisabled();
    expect(mine[3]).toBeEnabled();
  });

  it('sums up each person over their settled logged days', () => {
    renderTimeline();
    const [mine, anna] = cards().map((c) => within(c).getByTestId('week-summary'));
    // You: 7th, 8th and 10th (the 9th is empty, the 11th is today): (1980 + 2105 + 2250) / 3.
    expect(mine).toHaveTextContent('avg 2,112 · 1 of 3 on goal');
    expect(anna).toHaveTextContent('avg 1,785 · 2 of 2 on goal');
  });

  it('counts logged days instead of goal hits for someone without a calorie goal', () => {
    renderTimeline({
      sharedViews: [view({ dailyGoal: null, dailyStats: [s('2026-12-07', 1800, 'none'), s('2026-12-08', 0, 'none')] })],
    });
    expect(screen.getByTestId('week-summary')).toHaveTextContent('avg 1,800 · 1 day logged');
    const mine = rings(cards()[0]);
    expect(mine[0]).toHaveAttribute('data-fraction', '1.00');
    expect(mine[1]).toHaveAttribute('data-fraction', '0.00');
  });

  it("picks a linked user's day without also switching person on the card", async () => {
    const { onPick, onSelectUser } = renderTimeline();
    await userEvent.click(rings(cards()[1])[2]);
    expect(onPick).toHaveBeenCalledWith(2, '2026-12-09');
    expect(onSelectUser).not.toHaveBeenCalled();
  });

  it('draws no rings for someone who does not share nutrition (empty ones would claim nothing was logged)', () => {
    const shares = { nutrition: false, weight: true, todos: true, notes: true, savedfoods: true };
    renderTimeline({ sharedViews: [VIEWS[0], { ...VIEWS[1], shares, dailyGoal: null, dailyStats: [] }] });
    expect(within(cards()[1]).queryByTestId('week-grid')).toBeNull();
    expect(within(cards()[1]).queryByTestId('week-summary')).toBeNull();
    expect(within(cards()[0]).getByTestId('week-grid')).toBeInTheDocument();
  });

  it("treats a linked user's not-yet-started day as future when they are behind in their timezone", () => {
    renderTimeline({ sharedViews: [VIEWS[0], { ...VIEWS[1], todayStr: '2026-12-10' }] });
    const anna = rings(cards()[1]);
    expect(anna[3]).toHaveAttribute('data-today', 'true');
    expect(anna[4]).toBeDisabled();
    expect(anna[4]).not.toHaveAttribute('data-today');
    expect(rings(cards()[0])[4]).toBeEnabled();
  });

  it('draws no stale numbers while the week loads', () => {
    renderTimeline({ loading: true });
    expect(screen.queryByTestId('week-summary')).toBeNull();
    const grid = within(cards()[0]).getByTestId('week-grid');
    expect(grid).toHaveAttribute('aria-busy', 'true');
    expect(rings(cards()[0]).every((b) => b.getAttribute('data-fraction') === '0.00')).toBe(true);
  });

  it('keeps a legend of what the rings mean', () => {
    renderTimeline();
    const legend = screen.getByTestId('timeline-legend');
    for (const text of ['Today, still open', 'On goal', 'Slightly over or short', 'Well over a limit', 'Nothing logged']) {
      expect(legend).toHaveTextContent(text);
    }
  });
});
