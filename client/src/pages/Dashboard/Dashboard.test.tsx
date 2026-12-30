import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from '@/i18n';
import type { DashboardData, SharedView } from '@/types';
import Dashboard from './Dashboard';
import { useDashboardStore } from '@/stores/dashboardStore';

const auth = vi.hoisted(() => ({ user: { id: 1, email: 'me@example.com', weightUnit: 'kg' } as Record<string, unknown> }));
vi.mock('@/hooks/useAuth', () => ({
  useRequireAuth: () => ({ user: auth.user, isLoading: false }),
}));
vi.mock('@/api/entries', () => ({
  getDashboard: vi.fn(),
  getDayEntries: vi.fn(),
  createEntry: vi.fn(),
  deleteEntry: vi.fn(),
  updateEntry: vi.fn(),
  copyEntries: vi.fn(),
  getRecentFoods: vi.fn(() => Promise.resolve({ ok: true, recent: [] })),
}));
vi.mock('@/api/weight', () => ({
  getWeightDay: vi.fn(),
  upsertWeight: vi.fn(),
  deleteWeight: vi.fn(),
  toggleBodyFatEnabled: vi.fn(),
}));
vi.mock('@/api/plan', () => ({ getPlan: vi.fn(() => new Promise(() => {})) }));
// The weight goal's spark (recharts) is not under test here.
vi.mock('../Plan/PlanChart', () => ({ default: () => null }));
vi.mock('@/api/todos', () => ({ getTodosDay: vi.fn(() => new Promise(() => {})), getTodos: vi.fn(() => new Promise(() => {})) }));
vi.mock('@/api/notes', () => ({ getNote: vi.fn(() => new Promise(() => {})) }));
vi.mock('@/api/settings', () => ({ getSettings: vi.fn(() => new Promise(() => {})) }));
vi.mock('@/api/savedFoods', () => ({
  listSavedFoods: vi.fn(() => new Promise(() => {})),
  listSavedFoodsWithShared: vi.fn(() => new Promise(() => {})),
}));

import { getDashboard, getDayEntries } from '@/api/entries';
import { getWeightDay } from '@/api/weight';
import { getSettings } from '@/api/settings';
import { getPlan } from '@/api/plan';

// The entries header names the viewed user. For the self view that name has
// to come from the catalog at render time, so switching language afterwards
// must not leave the header saying "You" while the timeline says "Du".

const self: SharedView = {
  userId: 1,
  email: 'me@example.com',
  label: 'You',
  isSelf: true,
  dailyGoal: 2000,
  goalThreshold: 10,
  dailyStats: [],
  todayStr: '2026-11-03',
  shares: { nutrition: true, weight: true, todos: true, notes: true, savedfoods: true },
};

const DASHBOARD = {
  user: { id: 1, email: 'me@example.com' },
  dailyGoal: 2000,
  todayTotal: 0,
  selectedDate: '2026-11-03',
  sharedViews: [self],
  weightUnit: 'kg',
  timeZone: 'Europe/Berlin',
  todayStr: '2026-11-03',
  range: { start: '2026-10-28', end: '2026-11-03', days: 7, preset: 7 },
  weightEntry: null,
  lastWeightEntry: null,
  hasAiEnabled: false,
  aiUsage: null,
  aiProviderName: null,
  aiPhotoConsent: false,
  barcodeEnabled: false,
  caloriesEnabled: true,
  autoCalcCalories: false,
  enabledMacros: [],
  macroGoals: {},
  todayMacroTotals: {},
  macroLabels: {},
  macroModes: {},
  macroStatuses: {},
  calorieStatus: { statusClass: '', statusText: '' },
} as unknown as DashboardData;

describe('Dashboard entries header', () => {
  beforeEach(async () => {
    vi.mocked(getDashboard).mockResolvedValue(DASHBOARD);
    vi.mocked(getDayEntries).mockResolvedValue({ entries: [] } as never);
    vi.mocked(getWeightDay).mockResolvedValue({ entry: null } as never);
    await i18n.changeLanguage('en');
  });
  afterEach(async () => {
    await i18n.changeLanguage('en');
  });

  it('follows a language switch made after selecting the self view', async () => {
    render(
      <MemoryRouter>
        <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
          <Dashboard />
        </QueryClientProvider>
      </MemoryRouter>,
    );
    expect(await screen.findByText('Tue, Nov 3 — You')).toBeInTheDocument();
    await act(async () => {
      await i18n.changeLanguage('de');
    });
    expect(await screen.findByText('Di., 3. Nov. — Du')).toBeInTheDocument();
  });
});

const anna: SharedView = { ...self, userId: 2, email: 'anna@example.com', label: 'Anna', isSelf: false, linkId: 9 };

function renderAt(url: string, data: DashboardData = { ...DASHBOARD, sharedViews: [self, anna] }) {
  vi.mocked(getDashboard).mockResolvedValue(data);
  return render(
    <MemoryRouter initialEntries={[url]}>
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <Dashboard />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

describe('Dashboard URL state and view switcher', () => {
  beforeEach(async () => {
    vi.mocked(getDayEntries).mockReset().mockResolvedValue({ entries: [] } as never);
    vi.mocked(getWeightDay).mockResolvedValue({ entry: null } as never);
    await i18n.changeLanguage('en');
  });

  it('offers Add food on your own day', async () => {
    renderAt('/dashboard');
    await screen.findByText('Tue, Nov 3 — You');
    // The header's two (CSS shows one per width; jsdom applies none).
    expect(screen.getAllByRole('button', { name: 'Add food' }).length).toBeGreaterThan(0);
    expect(screen.queryByText('Read-only')).toBeNull();
  });

  it('puts Add food in the page header, never as a floating button over the page', async () => {
    renderAt('/dashboard');
    await screen.findByText('Tue, Nov 3 — You');
    const buttons = screen.getAllByRole('button', { name: 'Add food' });
    // Below lg (the mobile one) and at lg, both in the header.
    expect(screen.getByTestId('add-food-mobile').closest('header')).not.toBeNull();
    expect(screen.getByTestId('add-food-mobile').className).toContain('lg:hidden');
    for (const b of buttons) expect(b.className).not.toMatch(/\bfixed\b/);
    expect(document.querySelector('[data-fab]')).toBeNull();
  });

  it("is read-only on a linked user's day, with a way back", async () => {
    const user = userEvent.setup();
    renderAt('/dashboard?user=2');
    await screen.findByText('Tue, Nov 3 — Anna');
    expect(screen.queryAllByRole('button', { name: 'Add food' })).toHaveLength(0);
    expect(screen.queryByRole('button', { name: 'Add your first food' })).toBeNull();
    expect(screen.getByText('Read-only')).toBeInTheDocument();
    await waitFor(() => expect(getDayEntries).toHaveBeenCalledWith(2, '2026-11-03'));

    await user.click(screen.getByRole('button', { name: 'Back to me' }));
    await screen.findByText('Tue, Nov 3 — You');
    expect(screen.queryByText('Read-only')).toBeNull();
    expect(screen.getAllByRole('button', { name: 'Add food' }).length).toBeGreaterThan(0);
  });

  // A friend who logs 165 lb read as "165 kg" on a kg viewer's dashboard.
  it("shows a linked user's weight in their unit, not yours", async () => {
    vi.mocked(getWeightDay).mockResolvedValue({
      entry: { id: 5, entry_date: '2026-11-03', weight: 165 },
      lastWeight: null,
      weightUnit: 'lb',
    } as never);
    renderAt('/dashboard?user=2');
    await screen.findByText('Tue, Nov 3 — Anna');
    const value = await screen.findByTestId('weight-value');
    expect(value).toHaveTextContent(/^165(\.0)?\s*lb$/);
    expect(value).not.toHaveTextContent('kg');
  });

  it("measures a linked user's day against their goal, not yours", async () => {
    renderAt('/dashboard?user=2', { ...DASHBOARD, sharedViews: [self, { ...anna, dailyGoal: 1800 }] });
    await screen.findByText('Tue, Nov 3 — Anna');
    expect(await screen.findByLabelText('Calories: 0 / 1800 kcal')).toBeInTheDocument();
    expect(screen.queryByLabelText('Calories: 0 / 2000 kcal')).toBeNull();
  });

  // A friend who set calories as a target: 1200 of 1800 on a finished day is a
  // missed target (amber), not "on goal" as a hard-coded 'limit' judged it.
  it("judges a linked user's calories in their own goal mode", async () => {
    vi.mocked(getDayEntries).mockResolvedValue({
      entries: [{ id: 1, date: '2026-11-01', time: '12:00', amount: 1200, name: 'Pasta', macros: null }],
    } as never);
    const friendTarget = {
      ...anna,
      dailyGoal: 1800,
      dailyStats: [{ date: '2026-11-01', total: 1200, status: 'under', overThreshold: false, goals: [{ metric: 'calories', total: 1200, goal: 1800, mode: 'target', status: 'under' }] }],
    } as SharedView;
    renderAt('/dashboard?user=2&date=2026-11-01', { ...DASHBOARD, sharedViews: [self, friendTarget] });
    const ring = await screen.findByLabelText('Calories: 1200 / 1800 kcal');
    expect(ring).toHaveAttribute('data-status', 'warning');
  });

  it('ignores ?user for someone who is not linked', async () => {
    renderAt('/dashboard?user=999');
    await screen.findByText('Tue, Nov 3 — You');
    expect(getDayEntries).not.toHaveBeenCalledWith(999, expect.anything());
    expect(screen.queryByText('Read-only')).toBeNull();
  });

  it('loads the day named in the URL (a reload keeps it)', async () => {
    renderAt('/dashboard?date=2026-11-01');
    await waitFor(() => expect(getDayEntries).toHaveBeenCalledWith(1, '2026-11-01'));
    expect(getDayEntries).not.toHaveBeenCalledWith(1, '2026-11-03');
    expect(await screen.findByRole('button', { name: 'Back to today' })).toBeInTheDocument();
  });

  it('opens your own day no later than today, whatever ?date says', async () => {
    renderAt('/dashboard?date=2026-11-09');
    await waitFor(() => expect(getDayEntries).toHaveBeenCalledWith(1, '2026-11-03'));
    expect(getDayEntries).not.toHaveBeenCalledWith(1, '2026-11-09');
  });

  // Owner, 2026-12-30: the empty Entries card was a hero block (icon, title,
  // body, big button), twice as tall as a card with one entry. It is one line
  // and an inline Add action now.
  it('shows a one-line empty state with its own Add action on an empty own day', async () => {
    renderAt('/dashboard');
    const empty = await screen.findByTestId('entries-empty');
    expect(empty).toHaveTextContent('Nothing logged yet');
    expect(empty).toContainElement(screen.getByRole('button', { name: 'Add your first food' }));
    // No hero block: no body paragraph, no second heading inside the card.
    expect(screen.queryByText('What you eat today shows up here.')).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Nothing logged yet' })).toBeNull();
  });

  it("keeps a friend's empty day to one line, with no Add action", async () => {
    renderAt('/dashboard?user=2');
    const empty = await screen.findByTestId('entries-empty');
    expect(empty).toHaveTextContent("Anna hasn't logged anything for this day.");
    expect(empty.querySelector('button')).toBeNull();
  });

  it('puts Select in the Entries heading row, not on a row of its own', async () => {
    vi.mocked(getDayEntries).mockResolvedValue({
      entries: [{ id: 1, date: '2026-11-03', time: '12:00', amount: 300, name: 'Coffee', macros: null }],
    } as never);
    renderAt('/dashboard');
    const select = await screen.findByTestId('select-entries');
    const heading = screen.getByRole('heading', { name: /Entries/ });
    // The slot is a sibling of the heading, in the same row.
    expect(screen.getByTestId('entries-actions')).toContainElement(select);
    expect(screen.getByTestId('entries-actions').parentElement).toBe(heading.parentElement);
  });
});

// Design review r1 #19: on desktop, Weight sits under Entries in the left
// column; on a phone it keeps the apps' order, in the second group after Todos.
describe('Dashboard desktop layout', () => {
  beforeEach(async () => {
    vi.mocked(getDayEntries).mockResolvedValue({ entries: [] } as never);
    vi.mocked(getWeightDay).mockResolvedValue({ entry: null } as never);
    await i18n.changeLanguage('en');
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  function stubWide(wide: boolean) {
    vi.stubGlobal('matchMedia', (query: string) => ({
      matches: wide && query === '(min-width: 1024px)',
      media: query,
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
    }));
  }

  const ACTIVE_PLAN = {
    goal: { status: 'active', start_weight: 84, target_weight: 76 },
    currentWeight: 80,
    unit: 'kg',
    series: [],
  };
  const sectionIds = (root: Element) => [...root.querySelectorAll('[data-section]')].map((el) => el.getAttribute('data-section'));

  /** The weight row and the weight goal: siblings, nothing between them. */
  async function expectWeightNextToPlan() {
    const plan = (await screen.findByRole('heading', { name: 'Weight goal' })).closest('a');
    const row = screen.getByTestId('weight-row-wrap');
    expect(row.nextElementSibling).toBe(plan);
    expect(row.closest('[data-section]')).toHaveAttribute('data-section', 'weight');
  }

  // Owner, 2026-12-30: entering a weight and the weight goal it moves sat far
  // apart (the Timeline between them on a phone). They are one group now.
  it('on a phone: one column in the default order, the weight goal right under the weight row', async () => {
    stubWide(false);
    vi.mocked(getPlan).mockResolvedValue(ACTIVE_PLAN as never);
    renderAt('/dashboard', DASHBOARD);
    await screen.findByRole('heading', { name: 'Weight' });
    const grid = screen.getByTestId('today-grid');
    expect(grid.children).toHaveLength(1);
    expect(sectionIds(grid)).toEqual(['nutrition', 'entries', 'todos', 'weight', 'notes', 'timeline']);
    await expectWeightNextToPlan();
    // Before the week strip, not at the bottom of the page.
    const plan = screen.getByRole('heading', { name: 'Weight goal' });
    expect(plan.compareDocumentPosition(screen.getByTestId('timeline')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('at lg: the day in the main column with weight and its goal together, todos and the week beside it', async () => {
    stubWide(true);
    vi.mocked(getPlan).mockResolvedValue(ACTIVE_PLAN as never);
    renderAt('/dashboard', DASHBOARD);
    await screen.findByRole('heading', { name: 'Weight' });
    const [main, side] = [...screen.getByTestId('today-grid').children];
    expect(sectionIds(main)).toEqual(['nutrition', 'entries', 'weight', 'notes']);
    expect(sectionIds(side)).toEqual(['todos', 'timeline']);
    await expectWeightNextToPlan();
    expect(main).toContainElement(screen.getByRole('heading', { name: 'Weight goal' }));
  });

  it("shows only the weight row on a friend's day (the goal is your own)", async () => {
    stubWide(false);
    vi.mocked(getPlan).mockClear().mockResolvedValue(ACTIVE_PLAN as never);
    renderAt('/dashboard?user=2');
    await screen.findByTestId('weight-row-wrap');
    expect(screen.queryByRole('heading', { name: 'Weight goal' })).toBeNull();
    expect(getPlan).not.toHaveBeenCalled();
  });
});

// Settings -> Today page: the page follows the user's order and visibility,
// a friend's day keeps the viewer's order, and a side column with nothing left
// in it gives the main column the full width.
describe('Dashboard Today order', () => {
  const before = { ...auth.user };
  beforeEach(async () => {
    vi.mocked(getDayEntries).mockResolvedValue({ entries: [] } as never);
    vi.mocked(getWeightDay).mockResolvedValue({ entry: null } as never);
    vi.mocked(getPlan).mockResolvedValue({ goal: null } as never);
    await i18n.changeLanguage('en');
  });
  afterEach(() => {
    auth.user = { ...before };
    vi.unstubAllGlobals();
  });
  function stubWide(wide: boolean) {
    vi.stubGlobal('matchMedia', (query: string) => ({
      matches: wide && query === '(min-width: 1024px)',
      media: query,
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
    }));
  }
  const sectionIds = (root: Element) => [...root.querySelectorAll('[data-section]')].map((el) => el.getAttribute('data-section'));
  const CUSTOM = [
    { id: 'timeline', visible: true },
    { id: 'weight', visible: false },
    { id: 'entries', visible: true },
    { id: 'nutrition', visible: true },
    { id: 'notes', visible: false },
    { id: 'todos', visible: true },
  ];

  it('on a phone: the user\'s order, hidden sections left out', async () => {
    stubWide(false);
    auth.user = { ...before, todaySections: CUSTOM };
    renderAt('/dashboard', DASHBOARD);
    await screen.findByTestId('timeline');
    expect(sectionIds(screen.getByTestId('today-grid'))).toEqual(['timeline', 'entries', 'nutrition', 'todos']);
    expect(screen.queryByTestId('weight-row-wrap')).toBeNull();
  });

  it('at lg: each column keeps the user\'s relative order', async () => {
    stubWide(true);
    auth.user = { ...before, todaySections: CUSTOM };
    renderAt('/dashboard', DASHBOARD);
    await screen.findByTestId('timeline');
    const [main, side] = [...screen.getByTestId('today-grid').children];
    expect(sectionIds(main)).toEqual(['entries', 'nutrition']);
    expect(sectionIds(side)).toEqual(['timeline', 'todos']);
  });

  it('at lg with todos and the timeline hidden: one full-width column', async () => {
    stubWide(true);
    auth.user = {
      ...before,
      todaySections: [
        { id: 'nutrition', visible: true }, { id: 'entries', visible: true }, { id: 'todos', visible: false },
        { id: 'weight', visible: true }, { id: 'notes', visible: true }, { id: 'timeline', visible: false },
      ],
    };
    renderAt('/dashboard', DASHBOARD);
    await screen.findByTestId('weight-row-wrap');
    const grid = screen.getByTestId('today-grid');
    expect(grid.children).toHaveLength(1);
    expect(grid.children[0]).toHaveAttribute('data-column', 'single');
    expect(grid.children[0].className).toContain('lg:col-span-12');
    expect(sectionIds(grid)).toEqual(['nutrition', 'entries', 'weight', 'notes']);
  });

  it("a friend's day: your order and hidden weight, their todos and note still offered", async () => {
    stubWide(false);
    auth.user = { ...before, todaySections: CUSTOM };
    renderAt('/dashboard?user=2');
    await screen.findByTestId('timeline');
    expect(sectionIds(screen.getByTestId('today-grid'))).toEqual(['timeline', 'entries', 'nutrition', 'notes', 'todos']);
  });

  it('without the setting (an older server): the default order', async () => {
    stubWide(false);
    renderAt('/dashboard', DASHBOARD);
    await screen.findByTestId('timeline');
    expect(sectionIds(screen.getByTestId('today-grid'))).toEqual(['nutrition', 'entries', 'todos', 'weight', 'notes', 'timeline']);
  });
});

// Design review r1 #7: today is not judged until it is over. 870 of a 3157
// limit at noon is neutral, and the same total on a finished day is on goal.
describe('Dashboard day status', () => {
  beforeEach(async () => {
    vi.mocked(getDayEntries).mockReset().mockResolvedValue({
      entries: [{ id: 1, date: '2026-11-03', time: '12:00', amount: 870, name: 'Pasta', macros: null }],
    } as never);
    vi.mocked(getWeightDay).mockResolvedValue({ entry: null } as never);
    await i18n.changeLanguage('en');
  });

  it('leaves today under its limit neutral', async () => {
    renderAt('/dashboard', { ...DASHBOARD, dailyGoal: 3157, sharedViews: [self] } as DashboardData);
    const today = await screen.findByTestId('calorie-delta');
    await waitFor(() => expect(today).toHaveTextContent('2,287 left'));
    expect(today).toHaveAttribute('data-status', 'none');
  });

  it('leaves a finished day with nothing logged neutral, saying so', async () => {
    vi.mocked(getDayEntries).mockResolvedValue({ entries: [] } as never);
    renderAt('/dashboard?date=2026-11-02', { ...DASHBOARD, dailyGoal: 2000, sharedViews: [self] } as DashboardData);
    const delta = await screen.findByTestId('calorie-delta');
    await waitFor(() => expect(delta).toHaveTextContent('Nothing logged'));
    expect(delta).toHaveAttribute('data-status', 'none');
  });

  it('colours a finished day under its limit as on goal', async () => {
    vi.mocked(getDayEntries).mockResolvedValue({
      entries: [{ id: 2, date: '2026-11-02', time: '12:00', amount: 870, name: 'Pasta', macros: null }],
    } as never);
    renderAt('/dashboard?date=2026-11-02', { ...DASHBOARD, dailyGoal: 3157, sharedViews: [self] } as DashboardData);
    const delta = await screen.findByTestId('calorie-delta');
    await waitFor(() => expect(delta).toHaveTextContent('2,287 left'));
    expect(delta).toHaveAttribute('data-status', 'success');
  });
});

// The Timeline shows one week at a time. A past week must come from the
// server (start/end of that week), never from the days this week's response
// happened to carry.
describe('Dashboard timeline weeks', () => {
  type Params = Parameters<typeof getDashboard>[0];
  const weekOf = (params: Params): DashboardData => {
    if (!params.start) return { ...DASHBOARD, sharedViews: [self] } as DashboardData;
    return {
      ...DASHBOARD,
      range: { start: params.start, end: params.end, days: 7, preset: null },
      sharedViews: [{ ...self, dailyStats: [{ date: params.start, total: 1500, status: 'under', overThreshold: false }] }],
    } as DashboardData;
  };

  beforeEach(async () => {
    useDashboardStore.getState().reset();
    vi.mocked(getDayEntries).mockReset().mockResolvedValue({ entries: [] } as never);
    vi.mocked(getWeightDay).mockResolvedValue({ entry: null } as never);
    vi.mocked(getDashboard).mockReset().mockImplementation(async (p) => weekOf(p));
    await i18n.changeLanguage('en');
  });

  function mount(url = '/dashboard') {
    return render(
      <MemoryRouter initialEntries={[url]}>
        <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
          <Dashboard />
        </QueryClientProvider>
      </MemoryRouter>,
    );
  }

  it("asks the server for last week's days and draws them, leaving the selected day alone", async () => {
    mount();
    // jsdom is en-US: weeks start on Sunday. 2026-11-03 is a Tuesday.
    expect(await screen.findByTestId('week-title')).toHaveTextContent(/Nov 1\s–\s7/);
    expect(getDashboard).toHaveBeenLastCalledWith({ start: undefined, end: undefined });

    await userEvent.click(screen.getByRole('button', { name: 'Previous week' }));
    await waitFor(() => expect(getDashboard).toHaveBeenLastCalledWith({ start: '2026-10-25', end: '2026-10-31' }));
    expect(screen.getByTestId('week-title')).toHaveTextContent(/Oct 25\s–\s31\s*Last week/);
    await waitFor(() => expect(screen.getByTestId('week-summary')).toHaveTextContent('avg 1,500 · 1 of 1 on goal'));
    expect(screen.getByTestId('day-picker-trigger')).toHaveAttribute('data-date', '2026-11-03');
  });

  it("keeps the last week's numbers off the new week while it loads", async () => {
    mount();
    await screen.findByTestId('week-title');
    let release: (d: DashboardData) => void = () => {};
    vi.mocked(getDashboard).mockImplementation((p) => (p.start ? new Promise((r) => { release = r; }) : Promise.resolve(weekOf(p))));
    await userEvent.click(screen.getByRole('button', { name: 'Previous week' }));
    await waitFor(() => expect(screen.getByTestId('week-grid')).toHaveAttribute('aria-busy', 'true'));
    await act(async () => release(weekOf({ start: '2026-10-25', end: '2026-10-31' })));
    await waitFor(() => expect(screen.getByTestId('week-grid')).not.toHaveAttribute('aria-busy'));
  });

  it('opens on the week of the day in the URL', async () => {
    mount('/dashboard?date=2026-10-20');
    await waitFor(() => expect(getDashboard).toHaveBeenLastCalledWith({ start: '2026-10-18', end: '2026-10-24' }));
    expect(await screen.findByText('2 weeks ago')).toBeInTheDocument();
  });
});

describe('Dashboard week start', () => {
  afterEach(() => {
    auth.user = { id: 1, email: 'me@example.com', weightUnit: 'kg' };
  });

  // 2026-11-03 is a Tuesday.
  it.each([
    ['monday', 'MTWTFSS', '2', '8'],
    ['saturday', 'SSMTWTF', '31', '6'],
  ])("lays the Timeline's week out from the person's pick (%s)", async (weekStart, header, first, last) => {
    vi.mocked(getDayEntries).mockResolvedValue({ entries: [] } as never);
    vi.mocked(getWeightDay).mockResolvedValue({ entry: null } as never);
    auth.user = { id: 1, email: 'me@example.com', weightUnit: 'kg', weekStart };
    renderAt('/dashboard');
    await screen.findByText('Tue, Nov 3 — You');
    expect(screen.getByTestId('week-header')).toHaveTextContent(new RegExp(`^${header}$`));
    const days = Array.from(screen.getAllByTestId('week-grid')[0].querySelectorAll('button')).map((b) => b.textContent);
    expect([days[0], days[6]]).toEqual([first, last]);
  });
});

// WEB-9: a friend's day is drawn with THEIR macro set (from the link), not
// the viewer's: no "Not shared" for a macro they simply do not track, and
// their macros show even when the viewer does not track them.
describe("Dashboard friend's macros", () => {
  beforeEach(async () => {
    vi.mocked(getWeightDay).mockResolvedValue({ entry: null } as never);
    vi.mocked(getSettings).mockResolvedValue({
      acceptedLinks: [{ linkId: 9, userId: 2, email: 'anna@example.com', label: 'Anna', timezone: 'UTC',
        macros_enabled: { calories: true, carbs: true }, shares: {} }],
    } as never);
    vi.mocked(getDayEntries).mockReset().mockResolvedValue({
      entries: [{ id: 5, date: '2026-11-03', amount: 200, name: 'Toast', time: '08:00', macros: { carbs: 30 } }],
    } as never);
    await i18n.changeLanguage('en');
  });

  it('shows the macros the friend tracks, not the ones you do', async () => {
    renderAt('/dashboard?user=2', { ...DASHBOARD, enabledMacros: ['protein'], sharedViews: [self, anna] });
    await screen.findByText('Tue, Nov 3 — Anna');
    expect(await screen.findByLabelText(/^Carbs: 30/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/^Protein:/)).toBeNull();
    expect(screen.queryByText(/Not shared/)).toBeNull();
  });
});
