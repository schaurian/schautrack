import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import { MemoryRouter } from 'react-router';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { DashboardData, SharedView } from '@/types';
import Dashboard from './Dashboard';

// WEB-13: a friend's todos are judged overdue by THEIR clock, not the viewer's.
//
// Only the zone Dashboard hands TodoList is under test, so every other card is
// a stub. These two tests used to render the whole dashboard (rings, timeline,
// entry list, plan) in Dashboard.stale.test.tsx; under a loaded CI runner that
// render took 0.5-1 s, and findByTestId's 1 s budget ran out first ("uses the
// friend's zone", timed out under load).

vi.mock('@/hooks/useAuth', () => ({
  useRequireAuth: () => ({ user: { id: 1, email: 'me@example.com', weightUnit: 'kg' }, isLoading: false }),
}));
vi.mock('@/api/entries', () => ({ getDashboard: vi.fn(), getDayEntries: vi.fn(), createEntry: vi.fn(), deleteEntry: vi.fn(), updateEntry: vi.fn() }));
vi.mock('@/api/weight', () => ({ getWeightDay: vi.fn(), upsertWeight: vi.fn(), deleteWeight: vi.fn(), toggleBodyFatEnabled: vi.fn() }));
vi.mock('@/api/settings', () => ({ getSettings: vi.fn() }));
vi.mock('./TodoList', () => ({ default: (p: { timezone: string }) => <div data-testid="todo-list" data-tz={p.timezone} /> }));
vi.mock('./DayHeader', () => ({ default: (p: { children?: ReactNode }) => <div>{p.children}</div> }));
vi.mock('./ViewSwitcher', () => ({ default: () => null }));
vi.mock('./TodayPanel', () => ({ default: () => null }));
vi.mock('./GoalPromptCard', () => ({ default: () => null }));
vi.mock('./EntryList', () => ({ default: () => null }));
vi.mock('./Timeline', () => ({ default: () => null }));
vi.mock('./PlanCard', () => ({ default: () => null }));
vi.mock('./NoteEditor', () => ({ default: () => null }));
vi.mock('./AddFoodDrawer', () => ({ default: () => null }));

import { getDashboard, getDayEntries } from '@/api/entries';
import { getWeightDay } from '@/api/weight';
import { getSettings } from '@/api/settings';

const self: SharedView = {
  userId: 1, email: 'me@example.com', label: 'You', isSelf: true, dailyGoal: 2000, goalThreshold: 10,
  dailyStats: [], todayStr: '2026-11-03', shares: { nutrition: true, weight: true, todos: true, notes: true, savedfoods: true },
};
const anna: SharedView = { ...self, userId: 2, email: 'anna@example.com', label: 'Anna', isSelf: false, linkId: 9 };

const DASHBOARD = {
  user: { id: 1, email: 'me@example.com' }, dailyGoal: 2000, todayTotal: 0, selectedDate: '2026-11-03',
  sharedViews: [self, anna], weightUnit: 'kg', timeZone: 'Europe/Berlin', todayStr: '2026-11-03',
  range: { start: '2026-10-28', end: '2026-11-03', days: 7, preset: 7 }, weightEntry: null, lastWeightEntry: null,
  hasAiEnabled: false, aiUsage: null, aiProviderName: null, aiPhotoConsent: false, barcodeEnabled: false,
  caloriesEnabled: true, autoCalcCalories: false, enabledMacros: [], macroGoals: {}, todayMacroTotals: {},
  macroLabels: {}, macroModes: {}, macroStatuses: {}, calorieStatus: { statusClass: '', statusText: '' },
} as unknown as DashboardData;

function renderAt(url: string) {
  return render(
    <MemoryRouter initialEntries={[url]}>
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <Dashboard />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

describe('Dashboard todo timezone', () => {
  beforeEach(() => {
    vi.mocked(getDashboard).mockResolvedValue(DASHBOARD);
    vi.mocked(getDayEntries).mockReset().mockResolvedValue({ entries: [] } as never);
    vi.mocked(getWeightDay).mockReset().mockResolvedValue({ entry: null } as never);
    vi.mocked(getSettings).mockResolvedValue({ acceptedLinks: [{ userId: 2, timezone: 'America/New_York', macros_enabled: {} }] } as never);
  });

  it('uses your zone on your own day', async () => {
    renderAt('/dashboard');
    expect(await screen.findByTestId('todo-list')).toHaveAttribute('data-tz', 'Europe/Berlin');
  });

  it("uses the friend's zone on their day", async () => {
    renderAt('/dashboard?user=2');
    expect(await screen.findByTestId('todo-list')).toHaveAttribute('data-tz', 'America/New_York');
  });
});
