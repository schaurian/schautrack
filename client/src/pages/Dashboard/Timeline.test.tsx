import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from '@/i18n';
import type { SharedView } from '@/types';
import Timeline from './Timeline';

// The server labels the self view with the literal English "You" (API
// contract, unchanged). The timeline must name it from the catalog, or German
// shows "You" here while the entries header says "Du".

const view = (over: Partial<SharedView>): SharedView => ({
  userId: 1,
  email: 'me@example.com',
  label: 'You',
  isSelf: true,
  dailyGoal: 2000,
  goalThreshold: 10,
  dailyStats: [],
  todayStr: '2026-11-03',
  shares: { nutrition: true, weight: true, todos: true, notes: true, savedfoods: true },
  ...over,
});

const VIEWS = [view({}), view({ userId: 2, email: 'anna@example.com', label: 'Anna', isSelf: false, linkId: 9 })];

function renderTimeline(viewedUserId = 2) {
  const onPick = vi.fn();
  const onSelectUser = vi.fn();
  // jsdom matches no media query, i.e. a phone: the history starts collapsed.
  const view = render(
    <QueryClientProvider client={new QueryClient()}>
      <Timeline
        sharedViews={VIEWS}
        range={{ start: '2026-10-28', end: '2026-11-03', days: 7, preset: 7 }}
        todayStr="2026-11-03"
        selectedDate="2026-11-03"
        viewedUserId={viewedUserId}
        onPick={onPick}
        onSelectUser={onSelectUser}
      />
    </QueryClientProvider>,
  );
  return { ...view, onPick, onSelectUser };
}

async function expand() {
  await userEvent.click(screen.getByRole('button', { name: i18n.t('dayCards.showHistory', { ns: 'dashboard' }) }));
}

describe('Timeline self label', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('de');
  });
  afterEach(async () => {
    await i18n.changeLanguage('en');
  });

  it('names the self view in the active language, not the server literal', async () => {
    renderTimeline();
    await expand();
    expect(screen.getByText('Du')).toBeInTheDocument();
    expect(screen.queryByText('You')).not.toBeInTheDocument();
    // A friend keeps the label the server sends.
    expect(screen.getByText('Anna')).toBeInTheDocument();
  });

  it('switches back to self when the self card is selected', async () => {
    const { onSelectUser } = renderTimeline();
    await expand();
    await userEvent.click(screen.getAllByTestId('share-card')[0]);
    expect(onSelectUser).toHaveBeenCalledWith(1);
  });
});

describe('Timeline history strip', () => {
  it('starts collapsed on a phone and opens on demand', async () => {
    renderTimeline(1);
    expect(screen.queryByTestId('share-card')).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'Show history' }));
    expect(screen.getAllByTestId('share-card')).toHaveLength(2);
    expect(screen.getByRole('button', { name: 'Hide history' })).toBeInTheDocument();
  });
});

// Design review r1 #8: a 7-column week from the locale's first weekday, with a
// weekday header and a legend; dates on hover (title) and tap (the dot picks the day).
describe('Timeline week grid', () => {
  const stats = ['2026-11-03', '2026-11-02', '2026-11-01', '2026-10-31', '2026-10-30', '2026-10-29', '2026-10-28']
    .map((date, i) => ({ date, total: 1000, status: i === 0 ? 'pending' : 'under' }));

  it('puts every day under its weekday, oldest week first, and explains the colours', async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <Timeline
          sharedViews={[view({ dailyStats: stats as SharedView['dailyStats'] })]}
          firstDay={1}
          range={{ start: '2026-10-28', end: '2026-11-03', days: 7, preset: 7 }}
          todayStr="2026-11-03"
          selectedDate="2026-11-03"
          viewedUserId={1}
          onPick={vi.fn()}
          onSelectUser={vi.fn()}
        />
      </QueryClientProvider>,
    );
    await expand();
    expect(screen.getByTestId('week-header')).toHaveTextContent(/^MTWTFSS$/);
    const cells = Array.from(screen.getByTestId('week-grid').children);
    expect(screen.getByTestId('week-grid')).toHaveClass('grid-cols-7');
    expect(cells).toHaveLength(14);
    // 2026-10-28 is a Wednesday: two blank cells before it; 2026-11-03 (Tuesday) opens week two.
    expect(cells[0]).not.toHaveAttribute('aria-label');
    expect(cells[1]).not.toHaveAttribute('aria-label');
    expect(cells[2].getAttribute('aria-label')).toMatch(/^2026-10-28:/);
    expect(cells[8].getAttribute('aria-label')).toMatch(/^2026-11-03:/);
    expect(cells[8]).toHaveAttribute('title', 'Tue, Nov 3 — in progress');
    const legend = screen.getByTestId('timeline-legend');
    for (const text of ['Today, still open', 'On goal', 'Slightly over or short', 'Well over a limit', 'Nothing logged']) {
      expect(legend).toHaveTextContent(text);
    }
    expect(legend.querySelector('[data-legend="over_threshold"]')).toHaveClass('bg-destructive');
  });
});
