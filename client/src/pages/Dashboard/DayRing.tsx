import { useTranslation } from 'react-i18next';
import type { DailyStat } from '@/types';
import { cn } from '@/lib/utils';
import { formatDay, formatNumber } from '@/lib/format';
import { parseLocalDate } from '@/lib/date';
import { MACRO_LABELS, type MacroKey } from '@/lib/macros';
import { STATUS_STROKE } from '@/lib/status';
import { RING_STATUS, ringFor } from '@/lib/weekStrip';

interface Props {
  date: string;
  /** The day's stat; undefined for a future day or one still loading. */
  stat?: DailyStat;
  /** The person's calorie goal (null: none). */
  goal: number | null;
  isToday: boolean;
  isFuture: boolean;
  isSelected: boolean;
  onClick: () => void;
}

// r=16 in a 40-unit box, stroke 4: the ring's circumference.
const R = 16;
const C = 2 * Math.PI * R;

/**
 * One day in the Timeline's week strip: a ring whose arc is the day's total
 * against the goal, coloured by the day's status (lib/weekStrip ringFor), with
 * the date number inside.
 *
 * Colour is never the only cue (lib/status): amber is a dashed arc, red adds a
 * thin inner ring, green is a plain arc; the button carries data-status (the
 * server's verdict), and its title and label name the date, the verdict, the
 * metric behind it and the day's total.
 * Today is outlined and its arc stays neutral; the selected day takes the
 * accent background and a primary border. A future day is a dotted track and
 * cannot be picked.
 *
 * The button fills its week-grid column up to 52px (WEEK_GRID_CLASS), so
 * neighbouring hit areas touch without overlapping and are at least 44px wide
 * from 360px up; in the narrower lg right column it narrows with the column
 * and the ring scales down inside it.
 */
export default function DayRing({ date, stat, goal, isToday, isFuture, isSelected, onClick }: Props) {
  const { t } = useTranslation('dashboard');
  const ring = ringFor(stat, goal, isToday);
  const status = stat?.status ?? 'none';
  const reason = stat?.reason;

  const statusLabels: Record<string, string> = {
    under: t('dayDot.status.under'),
    pending: t('dayDot.status.pending'),
    over: t('dayDot.status.over'),
    over_threshold: t('dayDot.status.overThreshold'),
    zero: t('dayDot.status.zero'),
    none: t('dayDot.status.none'),
  };
  // A missed target colours the day like an overshoot does, but calling it
  // "over goal" next to "10% under target" contradicts itself.
  const statusLabel = isFuture
    ? t('timeline.future')
    : reason?.direction === 'under'
      ? t('dayDot.status.missedTarget')
      : statusLabels[status] || t('dayDot.status.none');
  const dateLabel = formatDay(date, 'short');
  const totalText = ring.logged && stat ? t('timeline.kcal', { value: formatNumber(stat.total) }) : '';

  let reasonText = '';
  if (reason) {
    const metric = reason.metric === 'calories'
      ? t('entries.caloriesLabel')
      : MACRO_LABELS[reason.metric as MacroKey]?.label || reason.metric;
    reasonText = reason.direction === 'over'
      ? t('dayDot.reason.over', { metric, pct: reason.pct })
      : t('dayDot.reason.under', { metric, pct: reason.pct });
  }

  const stroke = STATUS_STROKE[ring.status];
  const full = ring.fraction >= 1;
  // A full amber ring is dashed (butt caps, or the round caps close the gaps);
  // a partial arc is a single dash from 12 o'clock, round-capped.
  const arcDash = ring.status === 'warning' ? stroke.dasharray : full ? undefined : `${(ring.fraction * C).toFixed(2)} ${C.toFixed(2)}`;
  const details = [reasonText, totalText].filter(Boolean).join(', ');

  return (
    <button
      type="button"
      disabled={isFuture}
      className={cn(
        'relative flex h-13 w-full max-w-13 min-w-0 cursor-pointer items-center justify-center rounded-lg border bg-transparent p-0 outline-none transition-colors focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:cursor-default',
        isSelected
          ? 'border-primary bg-accent'
          : isToday
            ? 'border-muted-foreground hover:bg-muted'
            : 'border-transparent enabled:hover:bg-muted',
      )}
      onClick={onClick}
      // The server's verdict, as the label says it; today's arc is drawn
      // neutral all the same (data-today marks that).
      data-status={isFuture ? 'none' : RING_STATUS[status] ?? 'none'}
      data-fraction={ring.fraction.toFixed(2)}
      data-today={isToday || undefined}
      data-future={isFuture || undefined}
      aria-pressed={isSelected}
      title={`${dateLabel} — ${statusLabel}${details ? `: ${details}` : ''}`}
      // The ISO date leads so the label stays unique and machine-findable.
      aria-label={`${date}: ${statusLabel}${details ? `, ${details}` : ''}, ${dateLabel}`}
    >
      <svg viewBox="0 0 40 40" className="aspect-square h-auto w-10 max-w-full" aria-hidden="true" focusable="false">
        <circle
          cx="20"
          cy="20"
          r={R}
          fill="none"
          stroke="var(--border)"
          strokeWidth={isFuture ? 2 : 4}
          strokeDasharray={isFuture ? '2 4' : undefined}
        />
        {ring.fraction > 0 && (
          <circle
            data-arc
            cx="20"
            cy="20"
            r={R}
            fill="none"
            stroke={stroke.stroke}
            strokeWidth={4}
            strokeLinecap={arcDash && ring.status !== 'warning' ? 'round' : 'butt'}
            strokeDasharray={arcDash}
            transform="rotate(-90 20 20)"
          />
        )}
        {ring.status === 'danger' && (
          <circle data-inner cx="20" cy="20" r={11} fill="none" stroke={stroke.stroke} strokeWidth={1.5} />
        )}
      </svg>
      <span
        aria-hidden="true"
        className={cn(
          'absolute inset-0 flex items-center justify-center text-[13px] tabular-nums',
          isToday ? 'font-bold' : 'font-medium',
          isFuture ? 'text-muted-foreground/60' : ring.logged || isToday ? 'text-foreground' : 'text-muted-foreground',
        )}
      >
        {parseLocalDate(date).getDate()}
      </span>
    </button>
  );
}
