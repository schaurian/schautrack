// Ring math for the Today rings: percent-of-goal and the stroke for a status
// (see lib/status.ts). Without a status the ring takes the macro's own colour.
import { MACRO_STROKE, STATUS_STROKE, toStatus } from './status';

export function ringProgress(value: number, goal: number | null): number {
  if (!goal || goal <= 0) return 100;
  return Math.min(100, Math.max(0, (value / goal) * 100));
}

export function ringStroke(statusClass: string, macroKey?: string): { stroke: string; dasharray?: string } {
  const status = toStatus(statusClass);
  if (status === 'none' && macroKey && MACRO_STROKE[macroKey]) return { stroke: MACRO_STROKE[macroKey] };
  return STATUS_STROKE[status];
}
