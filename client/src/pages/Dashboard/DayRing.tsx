import { useTranslation } from 'react-i18next';
import type { DailyStat } from '@/types';
import { cn } from '@/lib/utils';
import { formatDay, formatNumber } from '@/lib/format';
import { parseLocalDate } from '@/lib/date';
import { STATUS_STROKE } from '@/lib/status';
import { RING_STATUS, goalName, goalRings, isLogged, ringGeometry, type GoalSpec } from '@/lib/weekStrip';

interface Props {
  date: string;
  /** The day's stat; undefined for a future day or one still loading. */
  stat?: DailyStat;
  /** The person's goals, outermost ring first (lib/weekStrip goalSpecs). */
  specs: GoalSpec[];
  isToday: boolean;
  isFuture: boolean;
  isSelected: boolean;
  onClick: () => void;
}

/**
 * One day in the Timeline's week strip: concentric rings, one per goal the
 * person sets (outermost first: calories, then the macros), each filling
 * toward its own goal in that metric's colour (lib/weekStrip goalRing). Past
 * a limit a ring turns the over colour, amber and dashed, or red well past
 * it (a single ring adds an inner hairline); a target that is met is a
 * full ring. The date number sits in the middle.
 *
 * Colour is never the only cue: each ring's fill is its progress; the button
 * carries data-status (the server's verdict for the day), and its title and
 * label name the date, the verdict, the deciding metric and every goal's
 * numbers. Today is outlined (and named in the label); the selected day takes
 * the accent background and a primary border. A day with nothing logged keeps
 * its bare tracks in a 3:1 outline colour (--control-border, --muted-foreground
 * when selected; legend "Nothing logged"). A future day draws no ring at all, only its muted number, and
 * cannot be picked: a dotted track read as the amber dashed "over" ring.
 * Without any goal a logged day is one full neutral ring.
 *
 * The button fills its week-grid column up to 52px (WEEK_GRID_CLASS), so
 * neighbouring hit areas touch without overlapping and are at least 44px wide
 * from 360px up.
 */
export default function DayRing({ date, stat, specs, isToday, isFuture, isSelected, onClick }: Props) {
  const { t } = useTranslation('dashboard');
  const logged = isLogged(stat);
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
      // No goal means no verdict ('none'), but a day with food on it is not
      // "no entries": say it was logged.
      : status === 'none' && logged
        ? t('dayDot.status.logged')
        : statusLabels[status] || t('dayDot.status.none');
  const dateLabel = formatDay(date, 'short');
  const todayText = isToday ? `${t('dashboard.todayLabel')}, ` : '';

  let reasonText = '';
  if (reason) {
    const metric = goalName(reason.metric, t);
    reasonText = reason.direction === 'over'
      ? t('dayDot.reason.over', { metric, pct: reason.pct })
      : t('dayDot.reason.under', { metric, pct: reason.pct });
  }

  // Every goal's numbers: "1,930 kcal of 2,200", "Protein 142 of 150 g".
  const goalTexts: string[] = [];
  if (logged && stat) {
    const kcal = specs.find((sp) => sp.metric === 'calories');
    goalTexts.push(kcal
      ? t('timeline.kcalOfGoal', { value: formatNumber(stat.total), goal: formatNumber(kcal.goal) })
      : t('timeline.kcal', { value: formatNumber(stat.total) }));
    for (const sp of specs) {
      if (sp.metric === 'calories') continue;
      const total = stat.goals?.find((g) => g.metric === sp.metric)?.total ?? 0;
      goalTexts.push(t('timeline.macroOfGoal', { metric: goalName(sp.metric, t), total: formatNumber(total), goal: formatNumber(sp.goal) }));
    }
  }
  const details = [reasonText, ...goalTexts].filter(Boolean).join(', ');

  const rings = specs.length > 0
    ? goalRings(specs, stat)
    : [{ metric: 'none', fraction: logged ? 1 : 0, stroke: STATUS_STROKE.none.stroke, dasharray: undefined, state: 'ok' as const }];
  const n = rings.length;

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
      // The server's verdict for the whole day, as the label says it.
      data-status={isFuture ? 'none' : RING_STATUS[status] ?? 'none'}
      data-rings={n}
      data-today={isToday || undefined}
      data-future={isFuture || undefined}
      aria-pressed={isSelected}
      title={`${dateLabel} — ${statusLabel}${details ? `: ${details}` : ''}`}
      // The ISO date leads so the label stays unique and machine-findable.
      aria-label={`${date}: ${statusLabel}${details ? `, ${details}` : ''}, ${todayText}${dateLabel}`}
    >
      <svg viewBox="0 0 40 40" className="aspect-square h-auto w-10 max-w-full" aria-hidden="true" focusable="false">
        {!isFuture && rings.map((ring, i) => {
          const { r, width } = ringGeometry(i, n);
          const c = 2 * Math.PI * r;
          const full = ring.fraction >= 1;
          // A dashed (over) ring is always full, butt-capped so the gaps
          // stay open; a partial arc is one round-capped dash from 12 o'clock.
          const arcDash = ring.dasharray ?? (full ? undefined : `${(ring.fraction * c).toFixed(2)} ${c.toFixed(2)}`);
          return (
            <g key={ring.metric} data-ring={ring.metric}>
              {/* The track: a quiet guide under an arc; on a day with nothing
                  logged it is all there is, so it takes the 3:1 outline colour
                  (on the selected day's accent background --control-border
                  drops to 2.6:1 in dark, so there it is --muted-foreground). */}
              <circle
                data-track
                cx="20"
                cy="20"
                r={r}
                fill="none"
                stroke={logged ? 'var(--border)' : isSelected ? 'var(--muted-foreground)' : 'var(--control-border)'}
                strokeWidth={logged ? width : Math.min(width, 2)}
              />
              {ring.fraction > 0 && (
                <circle
                  data-arc
                  data-metric={ring.metric}
                  data-state={ring.state}
                  data-fraction={ring.fraction.toFixed(2)}
                  cx="20"
                  cy="20"
                  r={r}
                  fill="none"
                  stroke={ring.stroke}
                  strokeWidth={width}
                  strokeLinecap={arcDash && !ring.dasharray ? 'round' : 'butt'}
                  strokeDasharray={arcDash}
                  transform="rotate(-90 20 20)"
                />
              )}
              {/* One ring has room for the red ring's inner hairline; stacked rings would touch it. */}
              {ring.state === 'danger' && n === 1 && (
                <circle data-inner cx="20" cy="20" r={r - width / 2 - 0.6} fill="none" stroke={ring.stroke} strokeWidth={0.75} />
              )}
            </g>
          );
        })}
      </svg>
      <span
        aria-hidden="true"
        className={cn(
          'absolute inset-0 flex items-center justify-center tabular-nums',
          n >= 3 ? 'text-[11px]' : 'text-[13px]',
          isToday ? 'font-bold' : 'font-medium',
          isFuture ? 'text-muted-foreground/60' : logged || isToday ? 'text-foreground' : 'text-muted-foreground',
        )}
      >
        {parseLocalDate(date).getDate()}
      </span>
    </button>
  );
}
