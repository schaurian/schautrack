import { describe, expect, it } from 'vitest';
import type { DailyStat } from '@/types';
import { goalRing, goalSpecs, isLogged, ringGeometry, timelineMatches, weekSummary } from './weekStrip';

const stat = (status: DailyStat['status'], total: number, date = '2026-12-08'): DailyStat => ({
  date, total, status, overThreshold: status === 'over_threshold',
});

describe('goalSpecs', () => {
  it('takes the goal list any day carries, else the calorie goal alone, else none', () => {
    const goals = [{ metric: 'calories', total: 0, goal: 2200, mode: 'limit', status: 'zero' as const }, { metric: 'protein', total: 0, goal: 150, mode: 'target', status: 'zero' as const }];
    expect(goalSpecs([stat('zero', 0), { ...stat('zero', 0), goals }], 2200)).toEqual([
      { metric: 'calories', goal: 2200, mode: 'limit' },
      { metric: 'protein', goal: 150, mode: 'target' },
    ]);
    expect(goalSpecs([stat('under', 1500)], 2000)).toEqual([{ metric: 'calories', goal: 2000, mode: 'limit' }]);
    expect(goalSpecs([], 0)).toEqual([]);
    expect(goalSpecs([], null)).toEqual([]);
  });
});

describe('goalRing', () => {
  const fat = { metric: 'fat', goal: 70, mode: 'limit' };
  const protein = { metric: 'protein', goal: 150, mode: 'target' };
  it('fills toward the goal in the metric colour, capped at full', () => {
    expect(goalRing(fat, { metric: 'fat', total: 35, goal: 70, mode: 'limit', status: 'under' })).toEqual({ metric: 'fat', fraction: 0.5, stroke: 'var(--macro-fat)', state: 'ok' });
    expect(goalRing(protein, { metric: 'protein', total: 300, goal: 150, mode: 'target', status: 'under' }).fraction).toBe(1);
  });
  it('turns a passed limit the over colour, never a target', () => {
    expect(goalRing(fat, { metric: 'fat', total: 75, goal: 70, mode: 'limit', status: 'over' })).toMatchObject({ fraction: 1, stroke: 'var(--warning)', dasharray: '6 4', state: 'over' });
    expect(goalRing(fat, { metric: 'fat', total: 99, goal: 70, mode: 'limit', status: 'over_threshold' })).toMatchObject({ fraction: 1, stroke: 'var(--destructive)', state: 'danger' });
    // A missed target is "over" in the dot vocabulary, but its ring stays its colour and short.
    expect(goalRing(protein, { metric: 'protein', total: 120, goal: 150, mode: 'target', status: 'over' })).toEqual({ metric: 'protein', fraction: 0.8, stroke: 'var(--macro-protein)', state: 'ok' });
  });
  it('uses the kcal colour for calories', () => {
    expect(goalRing({ metric: 'calories', goal: 2000, mode: 'limit' }, undefined).stroke).toBe('var(--macro-kcal)');
  });
});

describe('ringGeometry', () => {
  it('keeps one ring as the old single ring and fits six inside the band around the number', () => {
    expect(ringGeometry(0, 1)).toEqual({ r: 16, width: 4 });
    const six = [0, 1, 2, 3, 4, 5].map((i) => ringGeometry(i, 6));
    expect(six[0].r + six[0].width / 2).toBeCloseTo(18);
    expect(six[5].r - six[5].width / 2).toBeGreaterThanOrEqual(8.5);
    for (let i = 1; i < 6; i++) expect(six[i - 1].r - six[i - 1].width / 2).toBeGreaterThan(six[i].r + six[i].width / 2);
  });
});

describe('isLogged', () => {
  it('reads "zero" as empty and any verdict or a goalless total as logged', () => {
    expect(isLogged(stat('zero', 0))).toBe(false);
    expect(isLogged(stat('under', 0))).toBe(true);
    expect(isLogged(stat('pending', 300))).toBe(true);
    expect(isLogged(stat('none', 0))).toBe(false);
    expect(isLogged(stat('none', 10))).toBe(true);
  });
});

describe('weekSummary', () => {
  const week = ['2026-12-07', '2026-12-08', '2026-12-09', '2026-12-10', '2026-12-11', '2026-12-12', '2026-12-13'];
  const byDate = new Map<string, DailyStat>([
    ['2026-12-07', stat('under', 1980, '2026-12-07')],
    ['2026-12-08', stat('under', 2105, '2026-12-08')],
    ['2026-12-09', stat('zero', 0, '2026-12-09')],
    ['2026-12-10', stat('over', 2250, '2026-12-10')],
    ['2026-12-11', stat('pending', 1240, '2026-12-11')],
  ]);

  it('averages the settled logged days and counts those on goal, leaving out today and empty days', () => {
    // (1980 + 2105 + 2250) / 3 = 2111.67
    expect(weekSummary(week, byDate, '2026-12-11')).toEqual({ avg: 2112, onGoal: 2, days: 3 });
  });

  it('counts today in once it is over (a past week, or the next day)', () => {
    expect(weekSummary(week, byDate, '2026-12-12')).toEqual({ avg: 1894, onGoal: 2, days: 4 });
  });

  it('has nothing to say before the first settled day', () => {
    expect(weekSummary(week, byDate, '2026-12-07')).toEqual({ avg: null, onGoal: 0, days: 0 });
  });
});

describe('timelineMatches', () => {
  it('knows a past week by its first day and this week by ending today', () => {
    expect(timelineMatches({ start: '2026-11-30', end: '2026-12-06' }, '2026-11-30', '2026-12-11')).toBe(true);
    // keepPreviousData: this week's response still in hand while last week loads.
    expect(timelineMatches({ start: '2026-11-28', end: '2026-12-11' }, '2026-11-30', '2026-12-11')).toBe(false);
    expect(timelineMatches({ start: '2026-11-28', end: '2026-12-11' }, undefined, '2026-12-11')).toBe(true);
    expect(timelineMatches({ start: '2026-11-30', end: '2026-12-06' }, undefined, '2026-12-11')).toBe(false);
  });
});
