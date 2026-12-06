// The single source of the monochrome status encoding (no hue): fill, hatch,
// dash pattern and text weight say what green/amber/red used to. Destructive red
// is reserved for "beyond threshold". Status-bearing elements also carry
// data-status so tests and assistive styling can key on it.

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
  success: 'bg-foreground',
  warning: 'bg-hatch',
  danger: 'bg-destructive',
  none: 'bg-muted-foreground',
};

export const STATUS_TEXT: Record<Status, string> = {
  success: 'text-foreground',
  warning: 'text-foreground',
  danger: 'text-destructive',
  none: 'text-muted-foreground',
};

export const STATUS_STROKE: Record<Status, { stroke: string; dasharray?: string }> = {
  success: { stroke: 'var(--foreground)' },
  warning: { stroke: 'var(--foreground)', dasharray: '6 4' },
  danger: { stroke: 'var(--destructive)' },
  none: { stroke: 'var(--muted-foreground)' },
};

export type DotStatus = 'under' | 'over' | 'over_threshold' | 'zero' | 'none';

export const DOT_CLASS: Record<DotStatus, string> = {
  under: 'bg-foreground',
  over: 'bg-hatch border border-foreground',
  over_threshold: 'bg-destructive',
  zero: 'bg-muted',
  none: 'border border-dashed border-border',
};
