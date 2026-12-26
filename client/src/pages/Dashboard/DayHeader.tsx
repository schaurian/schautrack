import { Suspense, useState } from 'react';
import type * as React from 'react';
import { useTranslation } from 'react-i18next';
import { CalendarDays, ChevronLeft, ChevronRight, Plus } from 'lucide-react';
import { PageHeader } from '@/components/app/PageHeader';
import { Button } from '@/components/ui/button';
import { lazyRoute } from '@/lib/lazyRoute';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { localDateStr, parseLocalDate } from '@/lib/date';
import { formatDate, formatDay } from '@/lib/format';
import { addDays } from './useDashboardParams';

// react-day-picker and date-fns (~35 KB gzipped) are only needed once the
// picker opens, so they stay out of the dashboard's initial JS. Hovering,
// focusing or pressing the trigger starts the download, which is normally done
// before the popover has finished opening.
const loadCalendar = () => import('@/components/ui/calendar').then((m) => ({ default: m.Calendar }));
const Calendar = lazyRoute(loadCalendar);
const preloadCalendar = () => {
  void loadCalendar().catch(() => {});
};

// The title is compact so it fits beside ‹ date › at 360px without an
// ellipsis; the pill next to it carries the weekday.
const TITLE_THIS_YEAR: Intl.DateTimeFormatOptions = { month: 'short', day: 'numeric' };
const TITLE_OTHER_YEAR: Intl.DateTimeFormatOptions = { year: '2-digit', month: 'numeric', day: 'numeric' };

interface Props {
  date: string;
  todayStr: string;
  /** The calendar's first column, 0 = Sunday: the same week start as the Timeline. */
  firstDay?: 0 | 1 | 2 | 3 | 4 | 5 | 6;
  setDate: (d: string) => void;
  /** Rendered only for your own day; a friend's day is read-only. */
  onAddFood?: () => void;
  /** The view switcher row, if any. */
  children?: React.ReactNode;
}

/**
 * The viewed day's name as the title ("Today", "Yesterday", else the date in
 * the active locale, with its year when that is not this year; compact), so a past day
 * never reads as today while you add to it. ‹ date › on the right opens a
 * calendar; days after the server's today are disabled there and on ›. The header carries the
 * one "Add food" button: at lg beside the date, below lg at the end of the row
 * under the title (there is no floating button, which covered page content).
 */
export default function DayHeader({ date, todayStr, firstDay, setDate, onAddFood, children }: Props) {
  const { t } = useTranslation('dashboard');
  const [open, setOpen] = useState(false);
  const isToday = date === todayStr;
  const label = isToday ? t('dashboard.todayLabel') : formatDay(date, 'short');
  const title = isToday
    ? t('nav.today', { ns: 'common' })
    : date === addDays(todayStr, -1)
      ? t('dayHeader.yesterday')
      : formatDate(date, undefined, date.slice(0, 4) === todayStr.slice(0, 4) ? TITLE_THIS_YEAR : TITLE_OTHER_YEAR);
  const selected = parseLocalDate(date);
  const today = parseLocalDate(todayStr);

  const backToToday = !isToday ? (
    <Button variant="ghost" size="sm" onClick={() => setDate(todayStr)} className="-ml-3 lg:ml-0">
      {t('dayHeader.backToToday')}
    </Button>
  ) : null;

  return (
    <PageHeader
      title={title}
      // Below 380px a 24px "Yesterday" does not fit beside ‹ date ›.
      titleClassName="max-[379px]:text-xl"
      actions={
        <>
          <div className="flex items-center">
            <Button
              variant="ghost"
              size="icon"
              aria-label={t('dayHeader.previousDay')}
              onClick={() => setDate(addDays(date, -1))}
            >
              <ChevronLeft />
            </Button>
            <Popover open={open} onOpenChange={setOpen}>
              <PopoverTrigger asChild>
                <Button
                  variant="ghost"
                  className="px-2 tabular-nums"
                  aria-label={t('dayHeader.pickDate', { date: label })}
                  data-testid="day-picker-trigger"
                  onPointerEnter={preloadCalendar}
                  onPointerDown={preloadCalendar}
                  onFocus={preloadCalendar}
                  data-date={date}
                >
                  <CalendarDays className="text-muted-foreground" aria-hidden="true" />
                  <span>{label}</span>
                </Button>
              </PopoverTrigger>
              <PopoverContent align="end" className="w-auto p-0">
                <Suspense fallback={<div className="size-72" aria-hidden="true" />}>
                <Calendar
                  mode="single"
                  selected={selected}
                  defaultMonth={selected}
                  today={today}
                  disabled={{ after: today }}
                  endMonth={today}
                  weekStartsOn={firstDay}
                  onSelect={(d) => {
                    if (!d) return;
                    setDate(localDateStr(d));
                    setOpen(false);
                  }}
                  className="[--cell-size:--spacing(11)] lg:[--cell-size:--spacing(8)]"
                />
                </Suspense>
              </PopoverContent>
            </Popover>
            <Button
              variant="ghost"
              size="icon"
              aria-label={t('dayHeader.nextDay')}
              disabled={date >= todayStr}
              onClick={() => setDate(addDays(date, 1))}
            >
              <ChevronRight />
            </Button>
          </div>
          {onAddFood && (
            <Button className="hidden lg:inline-flex" onClick={onAddFood}>
              <Plus aria-hidden="true" />
              {t('entries.addFood')}
            </Button>
          )}
        </>
      }
    >
      {(children || backToToday || onAddFood) && (
        <div className="flex items-center gap-2">
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
            {children}
            {backToToday}
          </div>
          {onAddFood && (
            <Button className="shrink-0 lg:hidden" onClick={onAddFood} data-testid="add-food-mobile">
              <Plus aria-hidden="true" />
              {t('entries.addFood')}
            </Button>
          )}
        </div>
      )}
    </PageHeader>
  );
}
