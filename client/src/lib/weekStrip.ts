import type { DailyStat } from '@/types';
import type { Status } from '@/lib/status';

// The week strip's rings (Dashboard Timeline): one ring per day, its arc the
// day's total against the calorie goal, its colour the day's status.

/** The server's day status as a status colour; open and empty days are neutral. */
export const RING_STATUS: Record<DailyStat['status'], Status> = {
  under: 'success',
  over: 'warning',
  over_threshold: 'danger',
  pending: 'none',
  zero: 'none',
  none: 'none',
};

export interface Ring {
  /** How much of the ring the arc covers, 0 … 1. */
  fraction: number;
  /** The arc's colour; 'none' draws it in muted-foreground. */
  status: Status;
  /** Anything was logged that day. */
  logged: boolean;
}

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

/**
 * The ring for one day.
 *
 * - Under goal, and today: the arc is total / goal, capped at a full ring.
 * - Over or well over: always a full ring; the colour (and, for amber, the
 *   dashed stroke) says by how much.
 * - Today is never judged (the day is still running): its arc is neutral,
 *   whatever the server's status so far.
 * - No calorie goal: a logged day is a full ring, coloured by its status (a
 *   macro goal can still judge it) or neutral when nothing judged it.
 * - Nothing logged: no arc, just the track.
 */
export function ringFor(stat: DailyStat | undefined, goal: number | null | undefined, isToday: boolean): Ring {
  const logged = isLogged(stat);
  if (!stat || !logged) return { fraction: 0, status: 'none', logged: false };
  const g = usableGoal(goal);
  const status = isToday ? 'none' : RING_STATUS[stat.status] ?? 'none';
  if (g === null) return { fraction: 1, status, logged };
  const judgedOver = !isToday && (stat.status === 'over' || stat.status === 'over_threshold');
  const fraction = judgedOver ? 1 : Math.min(Math.max(stat.total / g, 0), 1);
  return { fraction, status, logged };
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
