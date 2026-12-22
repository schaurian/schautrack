import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { beforeEach, describe, expect, it, vi } from 'vitest';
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
// The todo list itself is tested on its own; here only the zone it is given matters.
vi.mock('./TodoList', () => ({ default: (p: { timezone: string }) => <div data-testid="todo-list" data-tz={p.timezone} /> }));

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

// WEB-4: keepPreviousData left the previous day's rows (and weight) editable
// under the new day's header while it loaded; a delete hit the old day.
describe('Dashboard day switch on a slow network', () => {
  beforeEach(() => {
    vi.mocked(getDashboard).mockResolvedValue(DASHBOARD);
    vi.mocked(getSettings).mockReturnValue(new Promise(() => {}));
    vi.mocked(getDayEntries).mockReset().mockImplementation((_u: number, date: string) =>
      date === '2026-11-03'
        ? Promise.resolve({ date, entries: [{ id: 12, date, time: '12:00', amount: 300, name: 'm5', macros: null }] } as never)
        : new Promise(() => {}));
    vi.mocked(getWeightDay).mockReset().mockImplementation((date: string) =>
      date === '2026-11-03'
        ? Promise.resolve({ entry: { id: 4, entry_date: date, weight: 82.5, body_fat: null }, lastWeight: null } as never)
        : new Promise(() => {}));
  });

  it('keeps the old day visible but inert until the new day has loaded', async () => {
    const user = userEvent.setup();
    renderAt('/dashboard');
    // Both of today's queries settled before the switch (the weight resolves
    // separately; without this wait it is sometimes not on screen yet).
    const row = await screen.findByText('m5', {}, { timeout: 5000 });
    await screen.findByText(/82[.,]5/, {}, { timeout: 5000 });
    expect(row.closest('[data-stale]')).toBeNull();

    await user.click(screen.getByRole('button', { name: 'Previous day' }));
    await waitFor(() => expect(getDayEntries).toHaveBeenCalledWith(1, '2026-11-02'));

    const stale = screen.getByText('m5').closest('[data-stale]');
    expect(stale).not.toBeNull();
    expect(stale).toHaveAttribute('inert');
    expect(stale).toHaveAttribute('aria-busy', 'true');
    const weight = screen.getByText(/82[.,]5/).closest('[data-stale]');
    expect(weight).toHaveAttribute('inert');
  });
});

// WEB-13: a friend's todos are judged overdue by THEIR clock, not the viewer's.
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
