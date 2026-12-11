import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import type { SharedView } from '@/types';
import { Button } from '@/components/ui/button';
import ShareCard from './ShareCard';
import { activeLocale } from '@/lib/format';
import { STATUS_STROKE, type Status } from '@/lib/status';
import { cn } from '@/lib/utils';
import { MAX_WEEKS_BACK, WEEK_GRID_CLASS, browserFirstWeekday, weekDates, weekTitle, weekdayLabels } from '@/lib/weekGrid';

interface Props {
  sharedViews: SharedView[];
  /** Column 0 of the week, 0 = Sunday; defaults to the browser's region. */
  firstDay?: number;
  /** The week shown: 0 = this week, -1 = last week, … */
  weekOffset: number;
  onWeekChange: (offset: number) => void;
  /** The shown week's stats have not arrived yet (the previous week's are still in hand). */
  loading?: boolean;
  todayStr: string;
  /** The dashboard's selected day and viewed user (from the URL). */
  selectedDate: string;
  viewedUserId: number | undefined;
  /** A day ring: show that person's day. */
  onPick: (userId: number, date: string) => void;
  /** The card itself: switch to that person, keeping the day. */
  onSelectUser: (userId: number) => void;
}

/** A legend swatch: the day ring in miniature, drawn the way DayRing draws it. */
function RingSwatch({ status, fraction, inner = false }: { status: Status; fraction: number; inner?: boolean }) {
  const r = 5;
  const c = 2 * Math.PI * r;
  const stroke = STATUS_STROKE[status];
  return (
    <svg viewBox="0 0 14 14" className="size-3.5 shrink-0" aria-hidden="true" focusable="false">
      <circle cx="7" cy="7" r={r} fill="none" stroke="var(--border)" strokeWidth={2} />
      {fraction > 0 && (
        <circle
          cx="7"
          cy="7"
          r={r}
          fill="none"
          stroke={stroke.stroke}
          strokeWidth={2}
          strokeDasharray={status === 'warning' ? '2.5 1.5' : fraction < 1 ? `${fraction * c} ${c}` : undefined}
          transform="rotate(-90 7 7)"
        />
      )}
      {inner && <circle cx="7" cy="7" r={2.5} fill="none" stroke={stroke.stroke} strokeWidth={1} />}
    </svg>
  );
}

/**
 * History as a week strip: one row of day rings per person (you, then
 * everyone sharing with you), a week at a time, with ‹ › to step through the
 * weeks. Always open, on a phone and at lg.
 */
export default function Timeline({ sharedViews, firstDay: firstDayProp, weekOffset, onWeekChange, loading = false, todayStr, selectedDate, viewedUserId, onPick, onSelectUser }: Props) {
  const { t } = useTranslation('dashboard');
  const locale = activeLocale();
  const firstDay = firstDayProp ?? browserFirstWeekday(locale);
  const weekdays = weekdayLabels(locale, firstDay);
  const dates = weekDates(todayStr, firstDay, weekOffset);
  const canPrev = weekOffset > -MAX_WEEKS_BACK;
  const canNext = weekOffset < 0;
  const ago = weekOffset === 0
    ? t('timeline.thisWeek')
    : weekOffset === -1
      ? t('timeline.lastWeek')
      : t('timeline.weeksAgo', { count: -weekOffset });

  // The legend's swatches, in the order a day can go: open, on goal, off a
  // little, well over a limit; and empty.
  const legend: { key: string; swatch: ReactNode; label: string }[] = [
    { key: 'pending', swatch: <RingSwatch status="none" fraction={0.6} />, label: t('timeline.legend.pending') },
    { key: 'under', swatch: <RingSwatch status="success" fraction={0.8} />, label: t('timeline.legend.under') },
    { key: 'over', swatch: <RingSwatch status="warning" fraction={1} />, label: t('timeline.legend.over') },
    { key: 'over_threshold', swatch: <RingSwatch status="danger" fraction={1} inner />, label: t('timeline.legend.overThreshold') },
    { key: 'zero', swatch: <RingSwatch status="none" fraction={0} />, label: t('timeline.legend.zero') },
  ];

  return (
    <section
      aria-labelledby="history-heading"
      data-testid="timeline"
      className="flex flex-col gap-3 rounded-xl border bg-card p-4 text-card-foreground lg:p-6"
    >
      <h2 id="history-heading" className="sr-only">{t('dashboard.timelineTitle')}</h2>
      <div className="flex items-center justify-between gap-2">
        <Button
          variant="outline"
          size="icon"
          className="size-11"
          aria-label={t('timeline.previousWeek')}
          disabled={!canPrev}
          onClick={() => onWeekChange(weekOffset - 1)}
        >
          <ChevronLeft aria-hidden="true" />
        </Button>
        <p data-testid="week-title" aria-live="polite" className="flex min-w-0 flex-col items-center text-center">
          <span className="text-base font-semibold tabular-nums">{weekTitle(dates[0], dates[6], locale)}</span>
          <span className="text-xs text-muted-foreground">{ago}</span>
        </p>
        <Button
          variant="outline"
          size="icon"
          className="size-11"
          aria-label={t('timeline.nextWeek')}
          disabled={!canNext}
          onClick={() => onWeekChange(weekOffset + 1)}
        >
          <ChevronRight aria-hidden="true" />
        </Button>
      </div>

      <div className="flex flex-col gap-2">
        {/* The same 4px inset and grid as a ShareCard's rings, so each
            letter sits over its column. */}
        <div className="px-1">
          <div data-testid="week-header" aria-hidden="true" className={cn(WEEK_GRID_CLASS, 'text-xs font-medium text-muted-foreground')}>
            {weekdays.map((d, i) => <span key={i}>{d}</span>)}
          </div>
        </div>
        {sharedViews.map((view) => (
          <ShareCard
            key={view.userId}
            view={view}
            todayStr={todayStr}
            dates={dates}
            loading={loading}
            selectedDate={selectedDate}
            isActive={viewedUserId === view.userId}
            onDotClick={(date) => onPick(view.userId, date)}
            onSelect={() => onSelectUser(view.userId)}
          />
        ))}
      </div>

      <ul data-testid="timeline-legend" className="flex flex-wrap gap-x-4 gap-y-1.5 text-xs text-muted-foreground">
        {legend.map(({ key, swatch, label }) => (
          <li key={key} data-legend={key} className="flex items-center gap-1.5">
            {swatch}
            {label}
          </li>
        ))}
      </ul>
    </section>
  );
}
