// The single source of the status colours: green when on goal, amber when over
// a limit within the threshold or short of a target on a finished day, red only
// over a limit beyond the threshold. A goal on a day that is still running and
// whose outcome is open (macro-stat--pending) maps to 'none': neutral, drawn in
// the macro's own colour, never judged.
// Colour is never the only cue: deltas carry a check/triangle icon and text,
// the near ring is dashed, and status-bearing elements carry data-status so
// tests and assistive styling can key on it.

export type Status = 'success' | 'warning' | 'danger' | 'none';

const FROM_CLASS: Record<string, Status> = {
  'macro-stat--success': 'success',
  'macro-stat--warning': 'warning',
  'macro-stat--danger': 'danger',
};

/** Maps the server's statusClass ('macro-stat--success', …) to a Status; '' or unknown → 'none'. */
export function toStatus(statusClass: string): Status {
  return FROM_CLASS[statusClass] ?? 'none';
}

export const STATUS_BAR: Record<Status, string> = {
  success: 'bg-success',
  warning: 'bg-warning',
  danger: 'bg-destructive',
  none: 'bg-muted-foreground',
};

export const STATUS_TEXT: Record<Status, string> = {
  success: 'text-success',
  warning: 'text-warning',
  danger: 'text-destructive',
  none: 'text-muted-foreground',
};

export const STATUS_STROKE: Record<Status, { stroke: string; dasharray?: string }> = {
  success: { stroke: 'var(--success)' },
  warning: { stroke: 'var(--warning)', dasharray: '6 4' },
  danger: { stroke: 'var(--destructive)' },
  none: { stroke: 'var(--muted-foreground)' },
};

/** An outline badge in the status colour (Plan's trend and category badges). */
export const STATUS_BADGE: Record<Status, string> = {
  success: 'border-success text-success',
  warning: 'border-warning text-warning',
  danger: 'border-destructive text-destructive',
  none: 'text-muted-foreground',
};

export type DotStatus = 'under' | 'pending' | 'over' | 'over_threshold' | 'zero' | 'none';

export const DOT_CLASS: Record<DotStatus, string> = {
  under: 'bg-success',
  // Today, still open: an outlined muted square, neither a verdict nor "nothing logged".
  pending: 'border-2 border-muted-foreground/60 bg-muted',
  over: 'bg-warning',
  over_threshold: 'bg-destructive',
  zero: 'bg-muted',
  none: 'border border-dashed border-border',
};

/** Each macro's identity colour (legend swatches, entry chips, a goal-less ring). */
export const MACRO_SWATCH: Record<string, string> = {
  kcal: 'bg-macro-kcal',
  protein: 'bg-macro-protein',
  carbs: 'bg-macro-carbs',
  fat: 'bg-macro-fat',
  fiber: 'bg-macro-fiber',
  sugar: 'bg-macro-sugar',
};

/** A macro's short label in its own colour (entry rows); all pass 4.5:1 on card. */
export const MACRO_TEXT: Record<string, string> = {
  kcal: 'text-macro-kcal',
  protein: 'text-macro-protein',
  carbs: 'text-macro-carbs',
  fat: 'text-macro-fat',
  fiber: 'text-macro-fiber',
  sugar: 'text-macro-sugar',
};

export const MACRO_STROKE: Record<string, string> = {
  kcal: 'var(--macro-kcal)',
  protein: 'var(--macro-protein)',
  carbs: 'var(--macro-carbs)',
  fat: 'var(--macro-fat)',
  fiber: 'var(--macro-fiber)',
  sugar: 'var(--macro-sugar)',
};
