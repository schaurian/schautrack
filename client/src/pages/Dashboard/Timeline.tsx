import { useTranslation } from 'react-i18next';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import type { DailyStat, SharedView } from '@/types';
import { Button } from '@/components/ui/button';
import ShareCard from './ShareCard';
import { viewLabel } from './viewLabel';
import { activeLocale, formatDay, formatNumber } from '@/lib/format';
import { MACRO_STROKE, STATUS_STROKE, STATUS_TEXT } from '@/lib/status';
import { colourKey, goalName, goalSpecs, isLogged, type GoalSpec } from '@/lib/weekStrip';
import { MAX_WEEKS_BACK, resolveFirstDay, weekDates, weekTitle, weekdayLabels } from '@/lib/weekGrid';

interface Props {
  sharedViews: SharedView[];
  /** Column 0 of the week, 0 = Sunday; defaults to Automatic (the browser's locale). */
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
  /** "Open day" under the detail line: bring the picked day's view into sight. */
  onOpenDay?: () => void;
}

/** The goals in ring order, so the legend lists every metric any row draws, once. */
const METRIC_ORDER = ['calories', 'protein', 'carbs', 'fat', 'fiber', 'sugar'];

/** A legend swatch: one ring in miniature, drawn the way DayRing draws it; no stroke is the bare track of an empty day. */
function RingSwatch({ stroke, dasharray }: { stroke?: string; dasharray?: string }) {
  const r = 5;
  const c = 2 * Math.PI * r;
  return (
    <svg viewBox="0 0 14 14" className="size-3.5 shrink-0" aria-hidden="true" focusable="false">
      <circle cx="7" cy="7" r={r} fill="none" stroke={stroke ? 'var(--border)' : 'var(--control-border)'} strokeWidth={stroke ? 2 : 1.5} />
      {stroke && <circle
        cx="7"
        cy="7"
        r={r}
        fill="none"
        stroke={stroke}
        strokeWidth={2}
        strokeDasharray={dasharray ? '2.5 1.5' : `${0.7 * c} ${c}`}
        strokeLinecap={dasharray ? 'butt' : 'round'}
        transform="rotate(-90 7 7)"
      />}
    </svg>
  );
}

/**
 * History as a week strip: one row of day rings per person (you, then
 * everyone sharing with you), a week at a time, with ‹ › to step through the
 * weeks. Each day has one ring per goal (DayRing). The picked day's goals are
 * spelled out under the rows, with "Open day". Always open, on a phone and at lg.
 */
export default function Timeline({ sharedViews, firstDay: firstDayProp, weekOffset, onWeekChange, loading = false, todayStr, selectedDate, viewedUserId, onPick, onSelectUser, onOpenDay }: Props) {
  const { t } = useTranslation('dashboard');
  const locale = activeLocale();
  const firstDay = firstDayProp ?? resolveFirstDay(null, null);
  const weekdays = weekdayLabels(locale, firstDay);
  const dates = weekDates(todayStr, firstDay, weekOffset);
  const canPrev = weekOffset > -MAX_WEEKS_BACK;
  const canNext = weekOffset < 0;
  const ago = weekOffset === 0
    ? t('timeline.thisWeek')
    : weekOffset === -1
      ? t('timeline.lastWeek')
      : t('timeline.weeksAgo', { count: -weekOffset });

  // The legend: each goal any row draws, in its colour, and the over colour
  // when any of them is a limit.
  const specsByView = new Map(sharedViews.map((v) => [v.userId, goalSpecs(v.dailyStats, v.dailyGoal)]));
  const allSpecs = [...specsByView.values()].flat();
  const metrics = METRIC_ORDER.filter((m) => allSpecs.some((sp) => sp.metric === m));
  const anyLimit = allSpecs.some((sp) => sp.mode !== 'target');

  // The detail line's goals: "Protein 142 / 150 g · Fat 61 / 70 g ·
  // 1,930 / 2,200 kcal", macros first; a passed limit is flagged.
  function goalParts(specs: GoalSpec[], stat: DailyStat): { key: string; text: string; over: 'warning' | 'danger' | null }[] {
    if (specs.length === 0) return [{ key: 'kcal', text: t('timeline.kcal', { value: formatNumber(stat.total) }), over: null }];
    const ordered = [...specs.filter((sp) => sp.metric !== 'calories'), ...specs.filter((sp) => sp.metric === 'calories')];
    return ordered.map((sp) => {
      const g = stat.goals?.find((x) => x.metric === sp.metric);
      const total = sp.metric === 'calories' ? stat.total : g?.total ?? 0;
      const over = sp.mode !== 'target' && g?.status === 'over_threshold' ? 'danger' : sp.mode !== 'target' && g?.status === 'over' ? 'warning' : null;
      const text = sp.metric === 'calories'
        ? t('timeline.goalKcal', { total: formatNumber(total), goal: formatNumber(sp.goal) })
        : t('timeline.goalMacro', { metric: goalName(sp.metric, t), total: formatNumber(total), goal: formatNumber(sp.goal) });
      return { key: sp.metric, text, over };
    });
  }

  // The detail line: the viewed person's selected day, when it is in this week.
  const viewed = sharedViews.find((v) => v.userId === viewedUserId);
  const showDetail = !loading && viewed !== undefined && dates.includes(selectedDate) && selectedDate <= todayStr
    && (viewed.isSelf || !!viewed.shares?.nutrition);
  const detailStat = showDetail && viewed ? viewed.dailyStats.find((d) => d.date === selectedDate) : undefined;
  const detailParts = viewed && detailStat && isLogged(detailStat) ? goalParts(specsByView.get(viewed.userId) ?? [], detailStat) : [];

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
        {/* The weekday letters sit right over the first row's rings (in its
            grid, so each letter is over its column), not over its name. */}
        {sharedViews.map((view, i) => (
          <ShareCard
            key={view.userId}
            view={view}
            todayStr={todayStr}
            dates={dates}
            loading={loading}
            selectedDate={selectedDate}
            isActive={viewedUserId === view.userId}
            selectable={sharedViews.length > 1}
            weekdays={i === 0 ? weekdays : undefined}
            onDotClick={(date) => onPick(view.userId, date)}
            onSelect={() => onSelectUser(view.userId)}
          />
        ))}
      </div>

      {showDetail && viewed && (
        <div data-testid="timeline-detail" className="flex items-center justify-between gap-3 border-t pt-3">
          <div className="flex min-w-0 flex-col gap-0.5">
            <span className="text-sm text-muted-foreground">
              {viewLabel(viewed, t)} · {formatDay(selectedDate, 'short')}
            </span>
            <p data-testid="timeline-detail-goals" className="text-sm font-semibold tabular-nums">
              {detailParts.length === 0
                ? t('timeline.legend.zero')
                : detailParts.map((part, i) => (
                  <span key={part.key} data-metric={part.key} data-over={part.over ?? undefined}>
                    {i > 0 && <span aria-hidden="true" className="font-normal text-muted-foreground"> · </span>}
                    <span className={part.over ? STATUS_TEXT[part.over] : undefined}>{part.text}</span>
                  </span>
                ))}
            </p>
          </div>
          {onOpenDay && (
            <Button variant="outline" className="min-h-11 shrink-0" onClick={onOpenDay}>
              {t('timeline.openDay')}
            </Button>
          )}
        </div>
      )}

      {metrics.length > 0 && (
        <ul data-testid="timeline-legend" className="flex flex-wrap gap-x-4 gap-y-1.5 text-xs text-muted-foreground">
          {metrics.map((m) => (
            <li key={m} data-legend={m} className="flex items-center gap-1.5">
              <RingSwatch stroke={MACRO_STROKE[colourKey(m)]} />
              {goalName(m, t)}
            </li>
          ))}
          <li data-legend="zero" className="flex items-center gap-1.5">
            <RingSwatch />
            {t('timeline.legend.zero')}
          </li>
          {anyLimit && (
            <li data-legend="over" className="flex items-center gap-1.5">
              <RingSwatch stroke={STATUS_STROKE.warning.stroke} dasharray={STATUS_STROKE.warning.dasharray} />
              {t('timeline.legend.overLimit')}
            </li>
          )}
        </ul>
      )}
    </section>
  );
}
