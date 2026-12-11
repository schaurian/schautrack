import { useTranslation } from 'react-i18next';
import type { DailyStat } from '@/types';
import { cn } from '@/lib/utils';
import { formatDay } from '@/lib/format';
import { MACRO_LABELS, type MacroKey } from '@/lib/macros';
import { DOT_CLASS, type DotStatus, type Status } from '@/lib/status';

interface Props {
  date: string;
  status: string;
  reason?: DailyStat['reason'];
  isToday: boolean;
  isSelected: boolean;
  onClick: () => void;
}

const DOT_STATUS: Record<DotStatus, Status> = {
  under: 'success',
  pending: 'none',
  over: 'warning',
  over_threshold: 'danger',
  zero: 'none',
  none: 'none',
};

// A dot takes the worst status across calories and every macro, so it can be
// destructive while the calorie ring is only dashed (see lib/status.ts for the
// fill / hatch / destructive encoding). The tooltip and label name the
// date and the metric that decided the colour.
export default function DayDot({ date, status, reason, isToday, isSelected, onClick }: Props) {
  const { t } = useTranslation('dashboard');
  const statusLabels: Record<string, string> = {
    under: t('dayDot.status.under'),
    pending: t('dayDot.status.pending'),
    over: t('dayDot.status.over'),
    over_threshold: t('dayDot.status.overThreshold'),
    zero: t('dayDot.status.zero'),
    none: t('dayDot.status.none'),
  };
  // A missed target colours the dot like an overshoot does, but calling it
  // "over goal" next to "10% under target" contradicts itself.
  const statusLabel = reason?.direction === 'under'
    ? t('dayDot.status.missedTarget')
    : statusLabels[status] || t('dayDot.status.none');
  // The shared short day style (same as the date pill and entries header).
  const dateLabel = formatDay(date, 'short');

  let reasonText = '';
  if (reason) {
    const metric = reason.metric === 'calories'
      ? t('entries.caloriesLabel')
      : MACRO_LABELS[reason.metric as MacroKey]?.label || reason.metric;
    reasonText = reason.direction === 'over'
      ? t('dayDot.reason.over', { metric, pct: reason.pct })
      : t('dayDot.reason.under', { metric, pct: reason.pct });
  }

  const known = status in DOT_CLASS ? (status as DotStatus) : 'none';

  // The button is the 44x44 hit area with the 22px square centred in it.
  // It fills its week-grid column up to 44px (ShareCard, WEEK_GRID_CLASS), so
  // neighbouring hit areas touch without overlapping: below lg the column is
  // at least 44px from 360px up; in the narrower lg right column the button
  // narrows with it instead of reaching into the next day. Today is a 2px bar under the square (drawn as a
  // pseudo-element, so the square stays the only child); the selected day gets
  // an offset ring.
  return (
    <button
      type="button"
      className="group/dot flex h-11 w-full max-w-11 min-w-0 cursor-pointer items-center justify-center rounded-md border-0 bg-transparent p-0 outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50"
      onClick={onClick}
      data-status={DOT_STATUS[known]}
      data-today={isToday || undefined}
      aria-pressed={isSelected}
      title={`${dateLabel} — ${statusLabel}${reasonText ? `: ${reasonText}` : ''}`}
      // The ISO date leads so the label stays unique and machine-findable.
      aria-label={`${date}: ${statusLabel}${reasonText ? `, ${reasonText}` : ''}, ${dateLabel}`}
    >
      <span
        aria-hidden="true"
        className={cn(
          'relative size-[22px] shrink-0 rounded-md transition-shadow',
          DOT_CLASS[known],
          isToday && "after:absolute after:inset-x-0.5 after:-bottom-1.5 after:h-0.5 after:rounded-full after:bg-foreground after:content-['']",
          isSelected
            ? 'ring-2 ring-foreground ring-offset-2 ring-offset-background'
            : 'group-hover/dot:ring-1 group-hover/dot:ring-muted-foreground',
        )}
      />
    </button>
  );
}
