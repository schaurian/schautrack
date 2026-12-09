import { useEffect, useState } from 'react';
import type { MacroStatus } from '@/types';
import { ringProgress, ringStroke } from '@/lib/ring';
import { toStatus } from '@/lib/status';
import { cn } from '@/lib/utils';
import { formatNumber } from '@/lib/format';

/** The ring's goal line, "/ 3,157": grouped in the UI locale and spaced, the unit only when it is not kcal (design review r1 P3). */
export function ringGoalText(goal: number, unit: string): string {
  return `/ ${formatNumber(goal)}${unit !== 'kcal' ? unit : ''}`;
}

// SVG progress ring. The status is the stroke (lib/status.ts): solid success
// green when on track, dashed warning amber when over within the threshold,
// destructive red beyond it; without a status it takes the macro's colour. `stroke`/`dasharray`
// override the status stroke. Without a goal there is no progress semantics,
// just a hairline circle with the value. `delay` staggers the sweep-in.
export function Ring({ value, goal, unit, label, macroKey, status, size = 76, delay = 0, stroke, dasharray }: {
  value: number;
  goal: number | null;
  unit: string;
  label: string;
  /** The macro's own colour is used while there is no status. */
  macroKey?: string;
  status: MacroStatus;
  size?: number;
  delay?: number;
  stroke?: string;
  dasharray?: string;
}) {
  const hasGoal = goal != null && goal > 0;
  const pct = hasGoal ? ringProgress(value, goal) : 0;
  const statusStroke = ringStroke(status.statusClass, macroKey);
  const color = stroke ?? statusStroke.stroke;
  const dash = dasharray ?? statusStroke.dasharray;
  const large = size >= 90;
  const strokeWidth = large ? 7 : 5.5;
  const r = (size - strokeWidth - 4) / 2;
  const c = size / 2;
  const circumference = 2 * Math.PI * r;

  // Sweep the arc in on mount (global reduced-motion CSS neutralizes it).
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);
  const dashOffset = circumference * (1 - (mounted ? pct : 0) / 100);

  // A dashed arc cannot use the dashoffset sweep (the dash pattern is the
  // dasharray), so it is drawn as a path of the right length instead.
  const angle = (Math.min(pct, 99.99) / 100) * 2 * Math.PI;
  const arcPath = `M ${c + r} ${c} A ${r} ${r} 0 ${angle > Math.PI ? 1 : 0} 1 ${c + r * Math.cos(angle)} ${c + r * Math.sin(angle)}`;

  return (
    <div
      className="flex flex-col items-center"
      role="img"
      data-status={toStatus(status.statusClass)}
      aria-label={`${label}: ${value}${hasGoal ? ` / ${goal}` : ''} ${unit}`}
      title={status.statusText || undefined}
    >
      <div className="relative" style={{ width: size, height: size }}>
        <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90" aria-hidden="true">
          <circle
            cx={c}
            cy={c}
            r={r}
            fill="none"
            className="stroke-muted"
            strokeWidth={hasGoal ? strokeWidth : 2}
          />
          {hasGoal && dash && pct > 0 && (
            <path d={arcPath} fill="none" stroke={color} strokeWidth={strokeWidth} strokeDasharray={dash} />
          )}
          {hasGoal && !dash && (
            <circle
              cx={c}
              cy={c}
              r={r}
              fill="none"
              stroke={color}
              strokeWidth={strokeWidth}
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
              style={{ transition: `stroke-dashoffset 0.9s cubic-bezier(0.22, 1, 0.36, 1) ${delay}ms` }}
            />
          )}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center leading-none">
          <span className={cn('font-semibold tabular-nums', large ? 'text-2xl' : 'text-sm')}>{formatNumber(value)}</span>
          {hasGoal && (
            <span className={cn('mt-0.5 tabular-nums text-muted-foreground', large ? 'text-xs' : 'text-[10px]')}>
              {ringGoalText(goal ?? 0, unit)}
            </span>
          )}
        </div>
      </div>
      <span className={cn('mt-1.5 font-medium text-muted-foreground', large ? 'text-sm' : 'text-xs')}>
        {label}
      </span>
    </div>
  );
}
