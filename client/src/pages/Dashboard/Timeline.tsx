import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ChevronDown } from 'lucide-react';
import type { SharedView } from '@/types';
import { useDashboardStore } from '@/stores/dashboardStore';
import { useMediaQuery } from '@/hooks/useMediaQuery';
import { Button } from '@/components/ui/button';
import { DateInput } from '@/components/app/DateInput';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import ShareCard from './ShareCard';
import { activeLocale } from '@/lib/format';
import { DOT_CLASS, type DotStatus } from '@/lib/status';
import { cn } from '@/lib/utils';
import { WEEK_GRID_CLASS, firstWeekday, weekdayLabels } from '@/lib/weekGrid';

/** The week's first day comes from the browser's region (en-GB starts on Monday, en-US on Sunday). */
function browserFirstWeekday(): number {
  const tag = typeof navigator !== 'undefined' && navigator.language ? navigator.language : activeLocale();
  return firstWeekday(tag);
}

const RANGE_PRESETS = [7, 14, 30, 60, 120];

interface Props {
  sharedViews: SharedView[];
  /** Column 0 of the week grid, 0 = Sunday; defaults to the browser's region. */
  firstDay?: number;
  range: { start: string; end: string; days: number; preset: number | null };
  todayStr: string;
  /** The dashboard's selected day and viewed user (from the URL). */
  selectedDate: string;
  viewedUserId: number | undefined;
  /** A day dot: show that person's day. */
  onPick: (userId: number, date: string) => void;
  /** The card itself: switch to that person, keeping the day. */
  onSelectUser: (userId: number) => void;
}

/**
 * History: one strip of day squares per person (you and everyone sharing with
 * you), with the range presets. Collapsed by default on a phone, where it sits
 * below the day; open at lg in the right column.
 */
export default function Timeline({ sharedViews, firstDay: firstDayProp, range, todayStr, selectedDate, viewedUserId, onPick, onSelectUser }: Props) {
  const { t } = useTranslation('dashboard');
  const firstDay = firstDayProp ?? browserFirstWeekday();
  const weekdays = weekdayLabels(activeLocale(), firstDay);
  // The legend's swatches, in the order a day can go: open, on goal, off a
  // little, well over a limit; and empty.
  const legend: { status: DotStatus; label: string }[] = [
    { status: 'pending', label: t('timeline.legend.pending') },
    { status: 'under', label: t('timeline.legend.under') },
    { status: 'over', label: t('timeline.legend.over') },
    { status: 'over_threshold', label: t('timeline.legend.overThreshold') },
    { status: 'zero', label: t('timeline.legend.zero') },
  ];
  const { rangePreset, setRange } = useDashboardStore();
  const lg = useMediaQuery('(min-width: 1024px)');
  const [openChoice, setOpenChoice] = useState<boolean | null>(null);
  const open = openChoice ?? lg;
  const [showCustom, setShowCustom] = useState(false);
  const [customStart, setCustomStart] = useState(range.start);
  const [customEnd, setCustomEnd] = useState(range.end);
  const isCustomActive = rangePreset === null;

  useEffect(() => {
    setCustomStart(range.start);
    setCustomEnd(range.end);
  }, [range.start, range.end]);

  const active = rangePreset || range.preset;
  const toggleValue = showCustom || isCustomActive ? 'custom' : active ? String(active) : '';

  const handleRange = (v: string) => {
    if (!v) return;
    if (v === 'custom') {
      setShowCustom(true);
      return;
    }
    setShowCustom(false);
    setRange(Number(v), '', '');
  };

  const handleCustomApply = () => {
    if (customStart && customEnd) setRange(null, customStart, customEnd);
  };

  return (
    <section aria-labelledby="history-heading" className="rounded-xl border bg-card p-4 text-card-foreground lg:p-6">
      <Collapsible open={open} onOpenChange={setOpenChoice}>
        <div className="flex items-center justify-between gap-2">
          <h2 id="history-heading" className="text-base font-semibold">
            {t('dashboard.timelineTitle')}
          </h2>
          <div className="flex items-center gap-2">
            <span className="text-sm text-muted-foreground tabular-nums">{t('dashboard.rangeDays', { count: range.days })}</span>
            <CollapsibleTrigger asChild>
              <Button variant="ghost" size="icon-sm" className="-mr-2" aria-label={open ? t('dayCards.hideHistory') : t('dayCards.showHistory')}>
                <ChevronDown className="transition-transform data-[open=true]:rotate-180" data-open={open} aria-hidden="true" />
              </Button>
            </CollapsibleTrigger>
          </div>
        </div>
        <CollapsibleContent className="flex flex-col gap-3 pt-3">
          <ToggleGroup
            type="single"
            variant="outline"
            size="sm"
            value={toggleValue}
            onValueChange={handleRange}
            className="w-full flex-wrap"
          >
            {RANGE_PRESETS.map((days) => (
              <ToggleGroupItem key={days} value={String(days)} className="min-h-11 flex-1 tabular-nums lg:min-h-8">
                {t('dashboard.rangeDays', { count: days })}
              </ToggleGroupItem>
            ))}
            <ToggleGroupItem value="custom" className="min-h-11 min-w-fit flex-1 px-3 lg:min-h-8">
              {t('dashboard.customRangeButton')}
            </ToggleGroupItem>
          </ToggleGroup>

          {showCustom && (
            <div className="flex flex-wrap items-center gap-2 rounded-md border p-3">
              <DateInput data-testid="range-start" wrapperClassName="flex-1" className="w-full" value={customStart} max={todayStr} onChange={(e) => setCustomStart(e.target.value)} />
              <span className="text-sm text-muted-foreground">{t('dashboard.customRangeTo')}</span>
              <DateInput data-testid="range-end" wrapperClassName="flex-1" className="w-full" value={customEnd} max={todayStr} onChange={(e) => setCustomEnd(e.target.value)} />
              <Button size="sm" onClick={handleCustomApply}>{t('dashboard.customRangeApply')}</Button>
            </div>
          )}

          <div className="flex flex-col gap-2">
            {/* The same 4px inset and grid as a ShareCard's dots, so each
                letter sits over its column. */}
            <div className="px-1">
              <div data-testid="week-header" aria-hidden="true" className={cn(WEEK_GRID_CLASS, 'text-xs text-muted-foreground')}>
                {weekdays.map((d, i) => <span key={i}>{d}</span>)}
              </div>
            </div>
            {sharedViews.map((view) => (
              <ShareCard
                key={view.userId}
                view={view}
                todayStr={todayStr}
                selectedDate={selectedDate}
                isActive={viewedUserId === view.userId}
                firstDay={firstDay}
                onDotClick={(date) => onPick(view.userId, date)}
                onSelect={() => onSelectUser(view.userId)}
              />
            ))}
          </div>

          <ul data-testid="timeline-legend" className="flex flex-wrap gap-x-4 gap-y-1.5 text-xs text-muted-foreground">
            {legend.map(({ status, label }) => (
              <li key={status} className="flex items-center gap-1.5">
                <span aria-hidden="true" data-legend={status} className={cn('size-3 shrink-0 rounded-[3px]', DOT_CLASS[status])} />
                {label}
              </li>
            ))}
          </ul>
        </CollapsibleContent>
      </Collapsible>
    </section>
  );
}
