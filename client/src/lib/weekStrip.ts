import type { DailyStat, DayGoal } from '@/types';
import { MACRO_STROKE, STATUS_STROKE, type Status } from '@/lib/status';
import { DEFAULT_GOAL_MODES, MACRO_LABELS, type MacroKey } from '@/lib/macros';

// The week strip's rings (Dashboard Timeline): one ring per goal on each day,
// each filling toward its own goal (goalRing).

/** The server's day status as a status colour; open and empty days are neutral. */
export const RING_STATUS: Record<DailyStat['status'], Status> = {
  under: 'success',
  over: 'warning',
  over_threshold: 'danger',
  pending: 'none',
  zero: 'none',
  none: 'none',
};

/** A positive calorie goal, else null (no goal, or a goal of 0). */
function usableGoal(goal: number | null | undefined): number | null {
  return typeof goal === 'number' && goal > 0 ? goal : null;
}

/**
 * Whether a day has entries. With a calorie goal the server says so outright
 * ('zero' = nothing logged; any verdict or 'pending' needs entries). Without
 * one a day stays 'none' unless a macro goal judged it, so the total is the
 * only signal left.
 */
export function isLogged(stat: DailyStat | undefined): boolean {
  if (!stat || stat.status === 'zero') return false;
  return stat.status !== 'none' || stat.total > 0;
}

export interface WeekSummary {
  /** Mean total over the settled logged days, rounded; null when there are none. */
  avg: number | null;
  /** Settled logged days on goal (status 'under'). */
  onGoal: number;
  /** Settled logged days: before the person's today, with something logged. */
  days: number;
}

/**
 * A person's week in numbers, over the days that are settled and logged:
 * before their own today (today is still running) and not empty. Future days
 * have no stat and drop out with the empty ones.
 */
export function weekSummary(dates: string[], byDate: Map<string, DailyStat>, personToday: string): WeekSummary {
  const settled = dates
    .filter((d) => d < personToday)
    .map((d) => byDate.get(d))
    .filter((s): s is DailyStat => isLogged(s));
  if (settled.length === 0) return { avg: null, onGoal: 0, days: 0 };
  const sum = settled.reduce((acc, s) => acc + s.total, 0);
  return {
    avg: Math.round(sum / settled.length),
    onGoal: settled.filter((s) => s.status === 'under').length,
    days: settled.length,
  };
}

/**
 * Whether the loaded dashboard's range is the week the Timeline asks for: a
 * past week by its first day, this week (no range sent) by ending today.
 */
export function timelineMatches(range: { start: string; end: string }, weekStart: string | undefined, todayStr: string): boolean {
  return weekStart ? range.start === weekStart : range.end === todayStr;
}

// --- One ring per goal -------------------------------------------------------

/** A goal the person sets: which metric, its goal and its mode. */
export interface GoalSpec {
  metric: string;
  goal: number;
  mode: string;
}

/**
 * The goals a person's rings are drawn for, outermost first: the goals the
 * server sent with any of their days (every day carries the same list), else
 * the calorie goal alone, else none.
 */
export function goalSpecs(stats: DailyStat[], dailyGoal: number | null | undefined): GoalSpec[] {
  const withGoals = stats.find((s) => s.goals && s.goals.length > 0);
  if (withGoals?.goals) return withGoals.goals.map(({ metric, goal, mode }) => ({ metric, goal, mode }));
  const g = usableGoal(dailyGoal);
  return g === null ? [] : [{ metric: 'calories', goal: g, mode: DEFAULT_GOAL_MODES.calories }];
}

/** A goal's name as the Timeline says it: "Calories", "Protein", … */
export function goalName(metric: string, translate: (k: string) => string): string {
  // Named `translate`, not `t`: the extractor would file this key under the
  // default `common` namespace. Callers pass the `dashboard` t.
  return metric === 'calories' ? translate('entries.caloriesLabel') : MACRO_LABELS[metric as MacroKey]?.label || metric;
}

/** The macro colour key of a metric ('calories' is the kcal colour). */
export function colourKey(metric: string): string {
  return metric === 'calories' ? 'kcal' : metric;
}

export interface GoalRing {
  metric: string;
  /** How much of the ring the arc covers, 0 … 1. */
  fraction: number;
  stroke: string;
  /** Dashed when over a limit within the threshold (lib/status). */
  dasharray?: string;
  /** 'over' past a limit within the threshold, 'danger' well past it, else 'ok'. */
  state: 'ok' | 'over' | 'danger';
}

/**
 * One goal's ring on one day, in the Today ring's style: the arc is the
 * day's total against the goal, capped at a full ring, in the metric's own
 * colour. Past a limit the ring turns the over colour (amber dashed, red well
 * past it); a target keeps its colour and a full ring means met.
 */
export function goalRing(spec: GoalSpec, dayGoal: DayGoal | undefined): GoalRing {
  const total = dayGoal?.total ?? 0;
  const fraction = spec.goal > 0 ? Math.min(Math.max(total / spec.goal, 0), 1) : 0;
  const isLimit = spec.mode !== 'target';
  const status = dayGoal?.status;
  if (isLimit && status === 'over_threshold') return { metric: spec.metric, fraction: 1, stroke: STATUS_STROKE.danger.stroke, state: 'danger' };
  if (isLimit && status === 'over') {
    return { metric: spec.metric, fraction: 1, stroke: STATUS_STROKE.warning.stroke, dasharray: STATUS_STROKE.warning.dasharray, state: 'over' };
  }
  return { metric: spec.metric, fraction, stroke: MACRO_STROKE[colourKey(spec.metric)] ?? STATUS_STROKE.none.stroke, state: 'ok' };
}

/** The day's rings, one per spec, outermost first; an empty list when nothing was logged. */
export function goalRings(specs: GoalSpec[], stat: DailyStat | undefined): GoalRing[] {
  if (!isLogged(stat)) return specs.map((s): GoalRing => ({ metric: s.metric, fraction: 0, stroke: MACRO_STROKE[colourKey(s.metric)] ?? '', state: 'ok' }));
  return specs.map((s) => goalRing(s, stat?.goals?.find((g) => g.metric === s.metric)));
}

/**
 * The radius and stroke width of ring i of n in the 40-unit day box: the rings
 * share the band between r = 18 and the 8.5 the date number needs, one ring
 * as wide as the single kcal ring was (r 16, stroke 4).
 */
export function ringGeometry(i: number, n: number): { r: number; width: number } {
  const per = 9.5 / Math.max(n, 1);
  const width = Math.min(4, per * 0.75);
  return { r: 18 - per * i - width / 2, width };
}
