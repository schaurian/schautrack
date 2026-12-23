import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from '@/i18n';
import type { DailyStat, DayGoal, SharedView } from '@/types';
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
/** The card's "switch person" control: a button laid over the card, not the card itself. */
const selectButton = (card: HTMLElement) => card.querySelector<HTMLButtonElement>(':scope > [data-card-select]');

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
    await userEvent.click(selectButton(cards()[0])!);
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

  it('puts the weekday letters right over the first row\'s rings, not over its name', () => {
    renderTimeline();
    const header = screen.getByTestId('week-header');
    const first = cards()[0];
    expect(first).toContainElement(header);
    expect(header.nextElementSibling).toBe(within(first).getByTestId('week-grid'));
    expect(within(cards()[1]).queryByTestId('week-header')).toBeNull();
  });

  it('starts the week on the given weekday: Saturday', () => {
    renderTimeline({ firstDay: 6, todayStr: '2026-12-20', selectedDate: '2026-12-20', sharedViews: [view({ todayStr: '2026-12-20' })] });
    expect(screen.getByTestId('week-header')).toHaveTextContent(/^SSMTWTF$/);
    expect(rings(cards()[0]).map((b) => b.textContent)).toEqual(['19', '20', '21', '22', '23', '24', '25']);
    expect(screen.getByTestId('week-title')).toHaveTextContent(/^Dec 19\s–\s25This week$/);
  });

  it('shows a lone row as a plain row, not a selected tab', () => {
    renderTimeline({ sharedViews: [view({ dailyStats: MINE })] });
    const card = cards()[0];
    expect(card).not.toHaveAttribute('role');
    expect(card).not.toHaveAttribute('tabindex');
    expect(selectButton(card)).toBeNull();
    expect(card.querySelector('.border-b-2')).toBeNull();
    // With a second person the rows are tabs again: a pressed toggle per card.
    cleanup();
    renderTimeline();
    expect(selectButton(cards()[0])).toHaveAttribute('aria-pressed', 'true');
    expect(selectButton(cards()[1])).toHaveAttribute('aria-pressed', 'false');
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
    // No goal at all: one neutral ring, full on a logged day, bare on an empty one.
    expect(mine[0].querySelectorAll('[data-arc]')).toHaveLength(1);
    expect(mine[0].querySelector('[data-arc]')).toHaveAttribute('data-fraction', '1.00');
    expect(mine[1].querySelector('[data-arc]')).toBeNull();
  });

  it('nests no control inside another (axe nested-interactive): the card is no button, its select button is empty', () => {
    renderTimeline();
    for (const card of cards()) {
      expect(card).not.toHaveAttribute('role');
      expect(card).not.toHaveAttribute('tabindex');
      const select = selectButton(card)!;
      expect(select).not.toBeNull();
      expect(select.children).toHaveLength(0);
      // Every other control of the card is outside the select button.
      const others = [...card.querySelectorAll('button, input, [role="button"], [tabindex]')].filter((el) => el !== select);
      expect(others.length).toBeGreaterThan(0);
      for (const el of others) {
        expect(select.contains(el)).toBe(false);
        expect(el.parentElement?.closest('button, [role="button"]')).toBeNull();
      }
    }
  });

  it("names a friend's card select button after the friend, with no visible text to mismatch", () => {
    renderTimeline();
    const anna = screen.getByRole('button', { name: "View Anna's day" });
    expect(anna).toHaveAttribute('data-card-select');
    expect(anna.textContent).toBe('');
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
    expect(rings(cards()[0]).every((b) => b.querySelector('[data-arc]') === null)).toBe(true);
    expect(screen.queryByTestId('timeline-detail')).toBeNull();
  });

  it('keeps a legend of the goals the rings stand for and the over colour', () => {
    renderTimeline({ sharedViews: GOAL_VIEWS });
    const legend = screen.getByTestId('timeline-legend');
    expect(Array.from(legend.querySelectorAll('li')).map((li) => li.getAttribute('data-legend'))).toEqual(['calories', 'protein', 'fat', 'zero', 'over']);
    expect(legend).toHaveTextContent('CaloriesProteinFatNothing loggedOver a limit');
    // The empty day's swatch is the bare track in the outline colour, no arc.
    const zero = legend.querySelector('[data-legend="zero"] svg') as SVGElement;
    expect(Array.from(zero.querySelectorAll('circle')).map((c) => c.getAttribute('stroke'))).toEqual(['var(--control-border)']);
  });
});

// The owner's case: protein to reach, fat and kcal to stay under. 2026-12-11
// is today; the 10th is settled with fat over its limit.
const g = (metric: string, total: number, goal: number, mode: string, status: DayGoal['status']): DayGoal => ({ metric, total, goal, mode, status });
const day = (date: string, total: number, status: DailyStat['status'], goals: DayGoal[]): DailyStat => ({
  ...s(date, total, status), goals,
});
const GOALS_EMPTY = [g('calories', 0, 2200, 'limit', 'zero'), g('protein', 0, 150, 'target', 'zero'), g('fat', 0, 70, 'limit', 'zero')];
const GOAL_STATS = [
  day('2026-12-09', 0, 'zero', GOALS_EMPTY),
  day('2026-12-10', 1930, 'over', [g('calories', 1930, 2200, 'limit', 'under'), g('protein', 142, 150, 'target', 'over'), g('fat', 75, 70, 'limit', 'over')]),
  day('2026-12-11', 1100, 'pending', [g('calories', 1100, 2200, 'limit', 'pending'), g('protein', 150, 150, 'target', 'under'), g('fat', 30, 70, 'limit', 'pending')]),
];
const GOAL_VIEWS = [view({ dailyGoal: 2200, dailyStats: GOAL_STATS })];
const arcs = (b: HTMLElement) => Array.from(b.querySelectorAll('[data-arc]'));

describe('Timeline goal rings', () => {
  it('draws one concentric ring per goal, calories outermost, each filling toward its own goal in its colour', () => {
    renderTimeline({ sharedViews: GOAL_VIEWS });
    const [, , empty, settled, today, future] = rings(cards()[0]);
    expect(Array.from(today.querySelectorAll('[data-ring]')).map((r) => r.getAttribute('data-ring'))).toEqual(['calories', 'protein', 'fat']);
    expect(arcs(today).map((a) => [a.getAttribute('data-metric'), a.getAttribute('data-fraction'), a.getAttribute('stroke')])).toEqual([
      ['calories', '0.50', 'var(--macro-kcal)'],
      ['protein', '1.00', 'var(--macro-protein)'],
      ['fat', '0.43', 'var(--macro-fat)'],
    ]);
    // Outer rings are larger than inner ones.
    const radii = Array.from(today.querySelectorAll('[data-arc]')).map((a) => Number(a.getAttribute('r')));
    expect(radii[0]).toBeGreaterThan(radii[1]);
    expect(radii[1]).toBeGreaterThan(radii[2]);
    // A missed target stays its own colour, short of full; a limit passed turns amber, full and dashed.
    expect(arcs(settled).map((a) => [a.getAttribute('data-metric'), a.getAttribute('data-fraction'), a.getAttribute('stroke'), a.getAttribute('data-state')])).toEqual([
      ['calories', '0.88', 'var(--macro-kcal)', 'ok'],
      ['protein', '0.95', 'var(--macro-protein)', 'ok'],
      ['fat', '1.00', 'var(--warning)', 'over'],
    ]);
    expect(arcs(settled)[2]).toHaveAttribute('stroke-dasharray', '6 4');
    // Nothing logged: three bare tracks in the 3:1 outline colour. A future
    // day: no ring at all (a dotted one read as the amber dashed "over").
    expect(empty.querySelectorAll('[data-ring]')).toHaveLength(3);
    expect(arcs(empty)).toHaveLength(0);
    expect(Array.from(empty.querySelectorAll('[data-track]')).map((c) => c.getAttribute('stroke'))).toEqual(Array(3).fill('var(--control-border)'));
    expect(Array.from(today.querySelectorAll('[data-track]')).map((c) => c.getAttribute('stroke'))).toEqual(Array(3).fill('var(--border)'));
    expect(future.querySelectorAll('circle')).toHaveLength(0);
  });

  it('says every goal in the day label, with the numbers', () => {
    renderTimeline({ sharedViews: GOAL_VIEWS });
    expect(rings(cards()[0])[3]).toHaveAttribute(
      'aria-label',
      '2026-12-10: over goal, 1,930 kcal of 2,200, Protein 142 of 150 g, Fat 75 of 70 g, Thu, Dec 10',
    );
  });

  it("spells out the picked day's goals under the rows, macros first, the passed limit flagged", () => {
    renderTimeline({ sharedViews: GOAL_VIEWS, selectedDate: '2026-12-10' });
    const detail = screen.getByTestId('timeline-detail');
    expect(detail).toHaveTextContent('You · Thu, Dec 10');
    expect(screen.getByTestId('timeline-detail-goals')).toHaveTextContent('Protein 142 / 150 g · Fat 75 / 70 g · 1,930 / 2,200 kcal');
    expect(detail.querySelector('[data-metric="fat"]')).toHaveAttribute('data-over', 'warning');
    expect(detail.querySelector('[data-metric="protein"]')).not.toHaveAttribute('data-over');
  });

  it('says "Nothing logged" for an empty day and offers "Open day"', async () => {
    const onOpenDay = vi.fn();
    renderTimeline({ sharedViews: GOAL_VIEWS, selectedDate: '2026-12-09', onOpenDay });
    expect(screen.getByTestId('timeline-detail-goals')).toHaveTextContent(/^Nothing logged$/);
    await userEvent.click(within(screen.getByTestId('timeline-detail')).getByRole('button', { name: 'Open day' }));
    expect(onOpenDay).toHaveBeenCalledTimes(1);
  });

  it('shows no detail when the picked day is in another week', () => {
    renderTimeline({ sharedViews: GOAL_VIEWS, selectedDate: '2026-11-20' });
    expect(screen.queryByTestId('timeline-detail')).toBeNull();
  });

  it('sums up macro goals without a calorie goal by days on goal, not an average of kcal', () => {
    const stats = [
      day('2026-12-07', 1800, 'under', [g('protein', 150, 150, 'target', 'under')]),
      day('2026-12-08', 1900, 'over', [g('protein', 120, 150, 'target', 'over')]),
    ];
    renderTimeline({ sharedViews: [view({ dailyGoal: null, dailyStats: stats })] });
    expect(screen.getByTestId('week-summary')).toHaveTextContent(/^1 of 2 on goal$/);
  });
});
