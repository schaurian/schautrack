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
