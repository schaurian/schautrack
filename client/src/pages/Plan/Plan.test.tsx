import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from '@/i18n';
import type { PlanResponse } from '@/types';
import Plan from './Plan';

vi.mock('@/hooks/useAuth', () => ({
  useRequireAuth: () => ({ user: { id: 1, weightUnit: 'kg', timezone: 'Pacific/Auckland' }, isLoading: false }),
}));
// A stub that exposes the props under test; the real chart has its own tests.
vi.mock('./PlanChart', () => ({
  default: (props: { timeZone?: string }) => <div data-testid="plan-chart" data-timezone={props.timeZone ?? ''} />,
}));
vi.mock('@/api/plan', () => ({
  getPlan: vi.fn(),
  applyBudget: vi.fn(),
  updateMetrics: vi.fn(),
  clearMetrics: vi.fn(),
  upsertGoal: vi.fn(),
  abandonGoal: vi.fn(),
}));

import { abandonGoal, applyBudget, getPlan, updateMetrics } from '@/api/plan';

// The server sends its disclaimer in English and the projected date as a bare
// ISO day. The page shows both in the UI language: the disclaimer from the
// catalog, the date in the shared long day style.

const PLAN: PlanResponse = {
  unit: 'kg',
  metrics: { heightCm: 180, birthYear: 1990, sex: 'male', activityLevel: 'moderate', complete: true },
  currentWeight: 87.5,
  bmi: 27,
  bmiCategory: 'overweight',
  composition: null,
  healthyRange: { min: 59.9, max: 80.7 },
  goal: { target_weight: 80, start_weight: 92.5, pace_mode: 'rate', rate_per_week: 0.5, target_date: null } as unknown as PlanResponse['goal'],
  computed: null,
  trend: { slopePerWeek: -0.5, hasData: true, projectedWeeks: 14, projectedDate: '2027-02-07', status: 'on_track' },
  currentCalorieGoal: 2000,
  series: [],
  warnings: [],
  disclaimer: 'This plan is an estimate (server copy).',
};

function renderPlan() {
  return render(
    <MemoryRouter>
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <Plan />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

describe('Plan page in German', () => {
  beforeEach(async () => {
    vi.mocked(getPlan).mockResolvedValue(PLAN);
    await i18n.changeLanguage('de');
  });
  afterEach(async () => {
    await i18n.changeLanguage('en');
  });

  it('shows the translated disclaimer, not the server copy', async () => {
    renderPlan();
    expect(await screen.findByText(/^Dieser Plan ist eine Schätzung/)).toBeInTheDocument();
    expect(screen.queryByText('This plan is an estimate (server copy).')).not.toBeInTheDocument();
  });

  it('labels and formats the at-current-trend date', async () => {
    renderPlan();
    expect(await screen.findByText('Beim aktuellen Trend: 7. Feb. 2027')).toBeInTheDocument();
    expect(screen.queryByText(/2027-02-07/)).not.toBeInTheDocument();
  });
});

// Plan must hand PlanChart the user's stored zone: that zone decides which
// calendar day the chart calls "today", and it is the zone the server dated the
// series and the ETA from. Dropping the prop silently falls back to the
// browser's zone.
describe('Plan chart timezone', () => {
  beforeEach(() => {
    vi.mocked(getPlan).mockResolvedValue(PLAN);
  });

  it("passes the user's stored timezone to PlanChart", async () => {
    renderPlan();
    expect(await screen.findByTestId('plan-chart')).toHaveAttribute('data-timezone', 'Pacific/Auckland');
  });
});

// Until height, weight and a goal exist the page leads with what is missing;
// the chart and progress have nothing honest to show yet.
describe('Plan setup', () => {
  it('leads with the setup card and hides the chart and progress when details are missing', async () => {
    vi.mocked(getPlan).mockResolvedValue({
      ...PLAN,
      metrics: { heightCm: null, birthYear: null, sex: null, activityLevel: null, complete: false },
      currentWeight: null,
      bmi: null,
      bmiCategory: null,
      goal: null,
      trend: null,
    } as unknown as PlanResponse);
    renderPlan();
    const setup = await screen.findByTestId('plan-setup-card');
    expect(setup).toHaveTextContent('Complete your details');
    expect(screen.queryByTestId('plan-chart')).not.toBeInTheDocument();
    expect(screen.queryByTestId('plan-progress')).not.toBeInTheDocument();
    // The details come right after the setup card: a summary of dashes with
    // Edit as the primary action (the apps' MetricsCard), no inline form.
    const details = screen.getByTestId('plan-details');
    expect(screen.queryByLabelText('Height (cm)')).not.toBeInTheDocument();
    expect(within(details).getAllByText('—')).toHaveLength(4);
    expect(within(details).getByTestId('plan-details-edit')).toHaveAttribute('data-variant', 'default');
    expect(within(details).getByRole('button', { name: 'Clear' })).toBeDisabled();
    expect(screen.getByTestId('plan-goal-edit')).toHaveTextContent('Set a goal');
    expect(screen.queryByTestId('plan-goal-abandon')).not.toBeInTheDocument();
    expect(setup.compareDocumentPosition(screen.getByTestId('plan-details')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // Weight is logged on Today; the missing step links there.
    expect(screen.getByRole('link', { name: /Today/ })).toHaveAttribute('href', '/dashboard');
  });

  // Design review r1 #20: a done step is a check and muted text, never struck through.
  it('marks a finished setup step with a check and muted text, not a strikethrough', async () => {
    vi.mocked(getPlan).mockResolvedValue({ ...PLAN, currentWeight: null, bmi: null, bmiCategory: null, goal: null, trend: null } as unknown as PlanResponse);
    renderPlan();
    const setup = await screen.findByTestId('plan-setup-card');
    const done = setup.querySelector('[data-step="details"]')!;
    expect(done).toHaveAttribute('data-done', 'true');
    const label = within(done as HTMLElement).getByText('Your details');
    expect(label).toHaveClass('text-muted-foreground');
    expect(label).not.toHaveClass('line-through');
  });

  it('shows status, chart, goal and budget once everything is set, with the details as a summary', async () => {
    vi.mocked(getPlan).mockResolvedValue(PLAN);
    renderPlan();
    expect(await screen.findByTestId('plan-chart')).toBeInTheDocument();
    expect(screen.queryByTestId('plan-setup-card')).not.toBeInTheDocument();
    expect(screen.getByTestId('plan-progress')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Recommended budget' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Calorie and macro goals/ })).toHaveAttribute('href', '/settings#goals');
    expect(screen.queryByLabelText('Height (cm)')).not.toBeInTheDocument();
    const details = screen.getByTestId('plan-details');
    expect(details).toHaveTextContent('180');
    expect(details).toHaveTextContent('Moderate (3-5 days/week)');
    expect(within(details).getByTestId('plan-details-edit')).toHaveAttribute('data-variant', 'outline');
    expect(screen.getByTestId('plan-goal-edit')).toHaveTextContent('Edit goal');
    // Design review r1 P3: "Remove goal", a secondary (outline) button like Edit goal.
    expect(screen.getByTestId('plan-goal-abandon')).toHaveTextContent('Remove goal');
    expect(screen.getByTestId('plan-goal-abandon')).toHaveAttribute('data-variant', 'outline');
  });

  it('edits the details in a sheet with an explicit Save', async () => {
    vi.mocked(getPlan).mockResolvedValue(PLAN);
    vi.mocked(updateMetrics).mockResolvedValue({ ok: true } as never);
    const user = userEvent.setup();
    renderPlan();
    await user.click(await screen.findByTestId('plan-details-edit'));
    const height = await screen.findByLabelText('Height (cm)');
    await user.clear(height);
    await user.type(height, '181');
    expect(updateMetrics).not.toHaveBeenCalled();
    await user.click(screen.getByTestId('plan-details-save'));
    expect(updateMetrics).toHaveBeenCalledWith(expect.objectContaining({ height_cm: 181, birth_year: 1990, sex: 'male', activity_level: 'moderate' }));
    await waitFor(() => expect(screen.queryByLabelText('Height (cm)')).not.toBeInTheDocument());
  });

  it('removes the goal only after confirming', async () => {
    vi.mocked(getPlan).mockResolvedValue(PLAN);
    vi.mocked(abandonGoal).mockResolvedValue({ ok: true } as never);
    const user = userEvent.setup();
    renderPlan();
    await user.click(await screen.findByTestId('plan-goal-abandon'));
    expect(abandonGoal).not.toHaveBeenCalled();
    const dialog = await screen.findByRole('alertdialog');
    await user.click(within(dialog).getByRole('button', { name: 'Remove goal' }));
    expect(abandonGoal).toHaveBeenCalledTimes(1);
  });

  it('colours status: "On track" is a success-coloured badge with data-status', async () => {
    vi.mocked(getPlan).mockResolvedValue(PLAN);
    renderPlan();
    const badge = (await screen.findByText('On track')).closest('[data-slot="badge"]');
    expect(badge).toHaveAttribute('data-status', 'success');
    expect(badge).toHaveClass('text-success', 'border-success');
  });

  // Design review r1 #9: red is for limits; moving away from a goal is amber.
  it('shows "Wrong direction" amber, not red', async () => {
    vi.mocked(getPlan).mockResolvedValue({ ...PLAN, trend: { ...PLAN.trend!, status: 'wrong_direction' } });
    renderPlan();
    const badge = (await screen.findByText('Wrong direction')).closest('[data-slot="badge"]');
    expect(badge).toHaveAttribute('data-status', 'warning');
  });

  // Design review r1 #20: the current goal is named only when it differs from the budget.
  it('names the current calorie goal only when it differs from the budget', async () => {
    const computed = { bmr: 1800, tdee: 2500, budgetKcal: 2000, budgetClamped: false, ratePerWeek: 0.5, etaWeeks: 15, etaDate: '2027-03-01', planCurve: [], bmrFormula: 'mifflin' };
    vi.mocked(getPlan).mockResolvedValue({ ...PLAN, computed } as unknown as PlanResponse);
    const { unmount } = renderPlan();
    await screen.findByRole('heading', { name: 'Recommended budget' });
    expect(screen.queryByTestId('plan-current-goal')).not.toBeInTheDocument();
    unmount();
    vi.mocked(getPlan).mockResolvedValue({ ...PLAN, computed: { ...computed, budgetKcal: 2300 } } as unknown as PlanResponse);
    renderPlan();
    expect(await screen.findByTestId('plan-current-goal')).toHaveTextContent('Current calorie goal: 2000 kcal/day');
  });
});

describe('Plan load failure', () => {
  it('shows the error state with a retry', async () => {
    vi.mocked(getPlan).mockRejectedValue(new Error('boom'));
    renderPlan();
    expect(await screen.findByText('Something went wrong')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
  });
});

// WEB-5: applying the budget changes a setting, so a cached Settings form
// must be refetched; seeded from the old cache it autosaved the old goal back.
describe('Plan apply budget', () => {
  it('invalidates the cached settings', async () => {
    const computed = { bmr: 1800, tdee: 2500, budgetKcal: 1907, budgetClamped: false, ratePerWeek: 0.5, etaWeeks: 15, etaDate: '2027-03-01', planCurve: [], bmrFormula: 'mifflin' };
    vi.mocked(getPlan).mockResolvedValue({ ...PLAN, computed } as unknown as PlanResponse);
    vi.mocked(applyBudget).mockResolvedValue({ ok: true, budget: 1907 });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    client.setQueryData(['settings'], { user: { macroGoals: { calories: 0 } } });
    render(
      <MemoryRouter>
        <QueryClientProvider client={client}>
          <Plan />
        </QueryClientProvider>
      </MemoryRouter>,
    );
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Apply as my calorie goal' }));
    await waitFor(() => expect(client.getQueryState(['settings'])?.isInvalidated).toBe(true));
  });
});
