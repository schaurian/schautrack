// Ring math for the Today rings: percent-of-goal and the monochrome stroke for
// a status (see lib/status.ts).
import { STATUS_STROKE, toStatus } from './status';

export function ringProgress(value: number, goal: number | null): number {
  if (!goal || goal <= 0) return 100;
  return Math.min(100, Math.max(0, (value / goal) * 100));
}

export function ringStroke(statusClass: string): { stroke: string; dasharray?: string } {
  return STATUS_STROKE[toStatus(statusClass)];
}

/**
 * @deprecated Bridge for the un-migrated TodayPanel (L1 removes it): the stroke
 * colour only, ignoring the macro key, so no hue is left.
 */
export function ringColor(statusClass: string, _macroKey?: string): string {
  return ringStroke(statusClass).stroke;
}
