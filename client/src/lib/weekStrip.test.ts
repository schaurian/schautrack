import { describe, expect, it } from 'vitest';
import type { DailyStat } from '@/types';
import { isLogged, ringFor, timelineMatches, weekSummary } from './weekStrip';

const stat = (status: DailyStat['status'], total: number, date = '2026-12-08'): DailyStat => ({
  date, total, status, overThreshold: status === 'over_threshold',
});

describe('ringFor', () => {
  it('fills an under-goal day by its share of the goal, in the success colour', () => {
    expect(ringFor(stat('under', 1500), 2000, false)).toEqual({ fraction: 0.75, status: 'success', logged: true });
  });

  it('closes the ring on an over and a well-over day, amber and red', () => {
    expect(ringFor(stat('over', 2150), 2000, false)).toEqual({ fraction: 1, status: 'warning', logged: true });
    expect(ringFor(stat('over_threshold', 2600), 2000, false)).toEqual({ fraction: 1, status: 'danger', logged: true });
    // A macro can make a day amber while its calories are under the goal: still a full ring.
    expect(ringFor(stat('over', 1200), 2000, false).fraction).toBe(1);
  });

  it('keeps today neutral, filled by its share so far, even once it is already over', () => {
    expect(ringFor(stat('pending', 500), 2000, true)).toEqual({ fraction: 0.25, status: 'none', logged: true });
    expect(ringFor(stat('over', 2400), 2000, true)).toEqual({ fraction: 1, status: 'none', logged: true });
  });

  it('caps the arc at a full ring', () => {
    expect(ringFor(stat('under', 2600), 2000, false).fraction).toBe(1);
  });

  it('draws no arc on a day with nothing logged, or none loaded', () => {
    expect(ringFor(stat('zero', 0), 2000, false)).toEqual({ fraction: 0, status: 'none', logged: false });
    expect(ringFor(undefined, 2000, false)).toEqual({ fraction: 0, status: 'none', logged: false });
  });

  it('without a calorie goal: a full ring when anything was logged, neutral unless a macro judged it', () => {
    expect(ringFor(stat('none', 1800), null, false)).toEqual({ fraction: 1, status: 'none', logged: true });
    expect(ringFor(stat('none', 1800), 0, false)).toEqual({ fraction: 1, status: 'none', logged: true });
    expect(ringFor(stat('over', 1800), null, false)).toEqual({ fraction: 1, status: 'warning', logged: true });
    expect(ringFor(stat('none', 0), null, false)).toEqual({ fraction: 0, status: 'none', logged: false });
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
