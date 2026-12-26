import { onlineManager, QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { DashboardData, SharedView } from '@/types';
import Dashboard from './Dashboard';

vi.mock('@/hooks/useAuth', () => ({
  useRequireAuth: () => ({ user: { id: 1, email: 'me@example.com', weightUnit: 'kg' }, isLoading: false }),
}));
vi.mock('@/api/entries', () => ({ getDashboard: vi.fn(), getDayEntries: vi.fn(), createEntry: vi.fn(), deleteEntry: vi.fn(), updateEntry: vi.fn() }));
vi.mock('@/api/weight', () => ({ getWeightDay: vi.fn(), upsertWeight: vi.fn(), deleteWeight: vi.fn(), toggleBodyFatEnabled: vi.fn() }));
vi.mock('@/api/plan', () => ({ getPlan: vi.fn(() => new Promise(() => {})) }));
vi.mock('@/api/notes', () => ({ getNote: vi.fn(() => new Promise(() => {})) }));
vi.mock('@/api/settings', () => ({ getSettings: vi.fn() }));
vi.mock('@/api/savedFoods', () => ({ listSavedFoods: vi.fn(() => new Promise(() => {})), listSavedFoodsWithShared: vi.fn(() => new Promise(() => {})) }));
// The todo list is tested on its own (TodoList.test.tsx, and the zone it gets
// in Dashboard.todoZone.test.tsx).
vi.mock('./TodoList', () => ({ default: () => null }));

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

// Walkthrough follow-up: offline, paging to another day kept the previous
// day's rows and ring total on screen under the new date (the day query
// pauses and keepPreviousData holds the old day forever). A day that cannot
// load shows ErrorState instead, and the old day's numbers go.
describe('Dashboard day switch when the day cannot load', () => {
  beforeEach(() => {
    vi.mocked(getDashboard).mockResolvedValue(DASHBOARD);
    vi.mocked(getSettings).mockReturnValue(new Promise(() => {}));
    vi.mocked(getWeightDay).mockReset().mockResolvedValue({ entry: null, lastWeight: null } as never);
  });
  afterEach(() => onlineManager.setOnline(true));

  async function loadTodayThenGoBack() {
    const user = userEvent.setup();
    renderAt('/dashboard');
    await screen.findByText('m5', {}, { timeout: 5000 });
    // Today's ring holds today's 300 kcal before the switch.
    expect(screen.getAllByText('300').length).toBeGreaterThan(0);
    return user;
  }

  it('shows an error instead of the previous day when offline', async () => {
    vi.mocked(getDayEntries).mockReset().mockImplementation((_u: number, date: string) =>
      Promise.resolve({ date, entries: date === '2026-11-03' ? [{ id: 12, date, time: '12:00', amount: 300, name: 'm5', macros: null }] : [] } as never));
    const user = await loadTodayThenGoBack();
    onlineManager.setOnline(false);
    await user.click(screen.getByRole('button', { name: 'Previous day' }));

    const error = await screen.findByTestId('day-unavailable');
    expect(error.querySelector('[role="alert"]')).not.toBeNull();
    expect(screen.queryByText('m5')).toBeNull();
    expect(screen.queryByText('300')).toBeNull();
    // Paused, never sent: the old day was all there was to show.
    expect(getDayEntries).not.toHaveBeenCalledWith(1, '2026-11-02');
  });

  it('shows an error instead of the previous day when the day fails to load', async () => {
    vi.mocked(getDayEntries).mockReset().mockImplementation((_u: number, date: string) =>
      date === '2026-11-03'
        ? Promise.resolve({ date, entries: [{ id: 12, date, time: '12:00', amount: 300, name: 'm5', macros: null }] } as never)
        : Promise.reject(new Error('boom')));
    const user = await loadTodayThenGoBack();
    await user.click(screen.getByRole('button', { name: 'Previous day' }));

    await screen.findByTestId('day-unavailable');
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(screen.queryByText('m5')).toBeNull();
    expect(screen.queryByText('300')).toBeNull();
  });
});
