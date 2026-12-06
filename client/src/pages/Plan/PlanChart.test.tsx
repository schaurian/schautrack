import { render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import PlanChart from './PlanChart';

// recharts draws through ChartContainer's ResponsiveContainer. jsdom has no
// layout, so a ResizeObserver would measure the container as 0x0 and recharts
// would draw nothing; without one it keeps the fixed initial size passed here.
const SIZE = { width: 640, height: 260 };
beforeEach(() => {
  vi.stubGlobal('ResizeObserver', undefined);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

async function tickLabels(container: HTMLElement) {
  await waitFor(() => expect(container.querySelector('.recharts-xAxis-tick-labels text')).not.toBeNull());
  return [...container.querySelectorAll('.recharts-xAxis-tick-labels text')].map((n) => n.textContent);
}

// The series dates are calendar days ("YYYY-MM-DD"). Parsed with new Date()
// they become UTC midnight, and the x-axis labels, formatted in the browser's
// zone, showed every endpoint one day early west of UTC.
const env = (globalThis as unknown as { process: { env: Record<string, string | undefined> } }).process.env;
const originalTz = env.TZ;
afterEach(() => {
  env.TZ = originalTz;
});

describe.each(['America/Los_Angeles', 'Pacific/Auckland', 'UTC'])('PlanChart x-axis in %s', (zone) => {
  it('labels the first and last weigh-in with their own calendar days', async () => {
    env.TZ = zone;
    const { container } = render(
      <PlanChart
        weightUnit="kg"
        initialSize={SIZE}
        series={[
          { date: '2026-09-01', weight: 82 },
          { date: '2026-10-25', weight: 80 },
          { date: '2027-01-01', weight: 79 },
        ]}
      />,
    );
    const labels = await tickLabels(container);
    expect(labels).toContain('Sep 1, 2026');
    expect(labels).toContain('Jan 1, 2027');
    expect(labels).not.toContain('Aug 31, 2026');
    expect(labels).not.toContain('Dec 31, 2026');
  });
});

describe('PlanChart "today" uses the stored zone', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("anchors the plan curve on the user's day, not the browser's", async () => {
    // Browser in LA (Nov 3, 11:00); the user's stored zone is Auckland, where
    // it is already Nov 4, the day the server dated the ETA from.
    env.TZ = 'America/Los_Angeles';
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-11-03T19:00:00Z'));
    const { container } = render(
      <PlanChart
        weightUnit="kg"
        initialSize={SIZE}
        timeZone="Pacific/Auckland"
        series={[
          { date: '2026-09-01', weight: 82 },
          { date: '2026-11-04', weight: 80 },
        ]}
        planCurve={[
          { week: 0, weight: 80 },
          { week: 2, weight: 79 },
        ]}
      />,
    );
    const labels = await tickLabels(container);
    // The curve ends two weeks after the user's today (Nov 4 + 14 = Nov 18).
    expect(labels).toContain('Nov 18, 2026');
    expect(labels).not.toContain('Nov 17, 2026');
  });
});

describe('PlanChart series (monochrome recharts)', () => {
  const props = {
    weightUnit: 'kg',
    initialSize: SIZE,
    series: [
      { date: '2026-09-01', weight: 90 },
      { date: '2026-09-15', weight: 88.5 },
      { date: '2026-10-01', weight: 87 },
      { date: '2026-10-15', weight: 86.2 },
    ],
    planCurve: [
      { week: 0, weight: 86 },
      { week: 4, weight: 84 },
      { week: 8, weight: 82 },
    ],
    targetWeight: 80,
    healthyRange: { min: 60, max: 81 },
  };

  it('draws one line per series: Actual and Plan', async () => {
    const { container } = render(<PlanChart {...props} />);
    await waitFor(() => expect(container.querySelectorAll('.recharts-line')).toHaveLength(2));
    // Plan is dashed; Actual is solid.
    const curves = [...container.querySelectorAll('.recharts-line-curve')];
    expect(curves.map((c) => c.getAttribute('stroke-dasharray'))).toEqual(expect.arrayContaining(['6 4']));
    const actual = curves.find((c) => c.getAttribute('stroke') === 'var(--chart-1)');
    expect(actual).toBeDefined();
    expect(actual?.getAttribute('stroke-dasharray')).toBeNull();
  });

  it('marks only the latest weigh-in, once', async () => {
    const { container } = render(<PlanChart {...props} />);
    await waitFor(() => expect(container.querySelectorAll('.recharts-reference-dot')).toHaveLength(1));
    // Actual has no per-point dots; the single marker is the reference dot.
    expect(container.querySelectorAll('.recharts-line-dots')).toHaveLength(0);
  });

  it('draws the target dotted and the healthy band in muted', async () => {
    const { container } = render(<PlanChart {...props} />);
    // Two reference lines: the target, and the "today" divider between history and plan.
    await waitFor(() => expect(container.querySelector('.recharts-reference-line-line[stroke="var(--chart-3)"]')).not.toBeNull());
    const target = container.querySelector('.recharts-reference-line-line[stroke="var(--chart-3)"]');
    expect(target).toHaveAttribute('stroke', 'var(--chart-3)');
    expect(target).toHaveAttribute('stroke-dasharray', '2 4');
    expect(container.querySelector('.recharts-reference-area-rect')).toHaveAttribute('fill', 'var(--muted)');
  });

  it('keeps the outer date labels inside the frame', async () => {
    const { container } = render(<PlanChart {...props} />);
    await waitFor(() => expect(container.querySelectorAll('.recharts-xAxis-tick-labels text').length).toBeGreaterThanOrEqual(2));
    const anchors = [...container.querySelectorAll('.recharts-xAxis-tick-labels text')].map((n) => n.getAttribute('text-anchor'));
    expect(anchors[0]).toBe('start');
    expect(anchors[anchors.length - 1]).toBe('end');
  });

  it('names every series in the legend', () => {
    render(<PlanChart {...props} />);
    const legend = screen.getByTestId('plan-chart-legend');
    for (const name of ['Actual', 'Plan', 'Target', 'Healthy range']) {
      expect(legend).toHaveTextContent(name);
    }
  });

  it('shows the empty state below two weigh-ins', () => {
    render(<PlanChart weightUnit="kg" initialSize={SIZE} series={[{ date: '2026-09-01', weight: 90 }]} />);
    expect(screen.getByText('Log more weigh-ins to see your trend')).toBeInTheDocument();
    expect(screen.queryByTestId('plan-chart-legend')).not.toBeInTheDocument();
  });
});
