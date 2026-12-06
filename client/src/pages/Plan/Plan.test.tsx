import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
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

import { getPlan } from '@/api/plan';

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
    // The details are open for filling, and come right after the setup card.
    expect(screen.getByLabelText('Height (cm)')).toBeInTheDocument();
    expect(setup.compareDocumentPosition(screen.getByTestId('plan-details')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // Weight is logged on Today; the missing step links there.
    expect(screen.getByRole('link', { name: /Today/ })).toHaveAttribute('href', '/dashboard');
  });

  it('shows status, chart, goal and budget once everything is set, with the details folded', async () => {
    vi.mocked(getPlan).mockResolvedValue(PLAN);
    renderPlan();
    expect(await screen.findByTestId('plan-chart')).toBeInTheDocument();
    expect(screen.queryByTestId('plan-setup-card')).not.toBeInTheDocument();
    expect(screen.getByTestId('plan-progress')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Recommended Budget' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Calorie and macro goals/ })).toHaveAttribute('href', '/settings#goals');
    expect(screen.queryByLabelText('Height (cm)')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Your Details/ })).toHaveAttribute('aria-expanded', 'false');
  });

  it('encodes status without hue: "On track" is a secondary badge with data-status', async () => {
    vi.mocked(getPlan).mockResolvedValue(PLAN);
    renderPlan();
    const badge = (await screen.findByText('On track')).closest('[data-slot="badge"]');
    expect(badge).toHaveAttribute('data-status', 'success');
    expect(badge).toHaveAttribute('data-variant', 'secondary');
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
