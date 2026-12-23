import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import type { SharedView } from '@/types';
import { updateLinkLabel } from '@/api/links';
import { useToastStore } from '@/stores/toastStore';
import DayRing from './DayRing';
import { cn } from '@/lib/utils';
import { formatNumber } from '@/lib/format';
import { viewLabel } from './viewLabel';
import { InlineEditInput } from '@/components/ui/InlineEditInput';
import { WEEK_GRID_CLASS } from '@/lib/weekGrid';
import { goalSpecs, weekSummary } from '@/lib/weekStrip';

interface Props {
  view: SharedView;
  /** The viewer's today: later days are in the future (no data reaches past it). */
  todayStr: string;
  /** The seven dates of the week shown, in column order. */
  dates: string[];
  /** The week's stats are still loading: draw empty rings, no summary. */
  loading?: boolean;
  /** The dashboard's selected day and whether this card's person is the one shown. */
  selectedDate: string;
  isActive: boolean;
  /**
   * More than one person in the strip: the card is a tab that switches to its
   * person. Alone, there is nothing to switch to, so it is a plain row with
   * no underline.
   */
  selectable?: boolean;
  /** The weekday letters, drawn right over this card's rings (the first card's). */
  weekdays?: string[];
  onDotClick: (date: string) => void;
  onSelect: () => void;
}

export default function ShareCard({ view, todayStr, dates, loading = false, selectedDate, isActive, selectable = true, weekdays, onDotClick, onSelect }: Props) {
  const { t } = useTranslation('dashboard');
  const byDate = new Map(loading ? [] : view.dailyStats.map((s) => [s.date, s]));
  // The person's own today (their timezone): that day is still running.
  const personToday = view.todayStr || todayStr;
  const summary = weekSummary(dates, byDate, personToday);
  const hasGoal = typeof view.dailyGoal === 'number' && view.dailyGoal > 0;
  // One ring per goal; every day carries the same list, so the loaded days
  // give it even to a future day or a week still loading.
  const specs = goalSpecs(view.dailyStats, view.dailyGoal);
  // Someone who does not share nutrition sends no days at all: no rings
  // (empty ones would claim "nothing logged"), just the card to select them.
  const showDays = view.isSelf || !!view.shares?.nutrition;
  const summaryText = !showDays || loading || summary.avg === null
    ? ''
    : hasGoal
      ? t('timeline.summary', { avg: formatNumber(summary.avg), onGoal: summary.onGoal, days: summary.days })
      : specs.length > 0
        // Macro goals without a calorie goal: an average of kcal says nothing about them.
        ? t('timeline.summaryGoals', { onGoal: summary.onGoal, days: summary.days })
        : t('timeline.summaryNoGoal', { avg: formatNumber(summary.avg), count: summary.days });
  const queryClient = useQueryClient();
  const [editing, setEditing] = useState(false);
  const [label, setLabel] = useState(view.label);

  const canEditLabel = !view.isSelf && view.linkId;

  const handleSave = async () => {
    if (!view.linkId) return;
    const trimmed = label.trim();
    if (trimmed && trimmed !== view.label) {
      try {
        await updateLinkLabel(view.linkId, trimmed);
        queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      } catch (err) {
        useToastStore.getState().addToast('error', err instanceof Error ? err.message : t('dashboard.toastUpdateLabelFailed'));
      }
    } else {
      setLabel(view.label);
    }
    setEditing(false);
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter') handleSave();
    if (e.key === 'Escape') { setEditing(false); setLabel(view.label); }
  };

  const selectLabel = view.isSelf ? t('dashboard.viewOwnDayAriaLabel') : t('dashboard.viewFriendDayAriaLabel', { label: view.label });

  // A selectable card is NOT itself a button: it holds the label-edit button
  // and the day rings, and a button inside a button is one control to a screen
  // reader and unreachable to a keyboard (axe nested-interactive). The "switch
  // person" control is an empty sibling button laid over the whole card (the
  // stretched-control idea of AccountRow), so a click anywhere on the card
  // still selects. The card's content sits above it with pointer events off, and
  // only the real controls (label button, label input, week grid) take them
  // back. The focus ring is drawn on the card while that button has focus.
  return (
    <div
      data-testid="share-card"
      data-selectable={selectable || undefined}
      className={cn(
        'group relative rounded-md px-1 py-1.5 outline-none',
        selectable && 'cursor-pointer has-[>[data-card-select]:focus-visible]:ring-[3px] has-[>[data-card-select]:focus-visible]:ring-ring/50',
      )}
    >
      {selectable && (
        <button
          type="button"
          data-card-select=""
          aria-pressed={isActive}
          aria-label={selectLabel}
          onClick={onSelect}
          className="absolute inset-0 cursor-pointer rounded-md outline-none"
        />
      )}
      <div className={cn(selectable && 'pointer-events-none relative')}>
        <div className="mb-1 flex items-baseline justify-between gap-2">
          <div className={cn(
            'inline-flex min-w-0 items-center gap-1.5 pb-0.5 text-sm font-semibold transition-colors',
            selectable && 'border-b-2',
            selectable && (isActive ? 'border-foreground' : 'border-transparent group-hover:border-border'),
          )}>
            {editing && canEditLabel ? (
              <InlineEditInput
                className="pointer-events-auto -ml-1.5 -my-0.5 rounded px-1.5 py-0.5 w-full"
                aria-label={t('dashboard.editLabelAriaLabel', { label: view.label })}
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                onBlur={handleSave}
                onKeyDown={handleKeyDown}
                maxLength={30}
                autoFocus
              />
            ) : canEditLabel ? (
              <button
                type="button"
                // The inner span truncates: a long label (the server allows 120
                // characters) ran out of the card. The ::after reaches 44px tall
                // below lg; the box itself stays put, so the inline editor lines
                // up with it. (Not truncate on the button: its overflow would
                // clip the ::after.) The button shrinks with the min-w-0 wrapper,
                // so it needs no max-width: a max-w-full here resolves against the
                // wrapper, which sizes to the button's margin box, and so cut the
                // text by the -ml-1.5 ("Alex" became "A…", #863).
                className="pointer-events-auto relative -ml-1.5 -my-0.5 inline-flex min-w-11 cursor-pointer rounded-sm border border-transparent bg-transparent px-1.5 py-0.5 text-left text-foreground underline-offset-4 after:absolute after:inset-x-0 after:-inset-y-2.5 hover:underline lg:min-w-0 lg:after:hidden"
                // Seed from the current label each time: a value captured at mount
                // would write an older label back over a rename made elsewhere.
                onClick={() => { setLabel(view.label); setEditing(true); }}
                aria-label={t('dashboard.editLabelAriaLabel', { label: view.label })}
                title={t('dashboard.clickToEditLabelTitle')}
              >
                <span className="truncate">{view.label}</span>
              </button>
            ) : (
              <span className="truncate text-foreground">
                {viewLabel(view, t)}
              </span>
            )}
          </div>
          {summaryText && (
            <span data-testid="week-summary" className="text-right text-xs text-muted-foreground tabular-nums">{summaryText}</span>
          )}
        </div>
        {/* One week, seven columns (WEEK_GRID_CLASS) from the locale's first
            weekday, so a column is always the same weekday and the Timeline's
            weekday header names it. A ring picks person and day in one update;
            the card's own "switch person" click must not also fire, as its
            separate URL update would land on the stale query string and drop
            the day. The grid takes pointer events back, so a click on it or
            between its rings never reaches the stretched select button. */}
        {showDays && weekdays && (
          <div data-testid="week-header" aria-hidden="true" className={cn(WEEK_GRID_CLASS, 'mb-1 text-xs font-medium text-muted-foreground')}>
            {weekdays.map((d, i) => <span key={i}>{d}</span>)}
          </div>
        )}
        {showDays && (
          <div
            data-testid="week-grid"
            aria-busy={loading || undefined}
            className={cn(WEEK_GRID_CLASS, 'pointer-events-auto')}
          >
            {dates.map((date) => (
              <DayRing
                key={date}
                date={date}
                stat={byDate.get(date)}
                specs={specs}
                isToday={date === personToday}
                // Past the viewer's today no data exists; past a linked user's own
                // today (they are behind in their timezone) their day has not begun.
                isFuture={date > todayStr || date > personToday}
                isSelected={isActive && date === selectedDate}
                onClick={() => onDotClick(date)}
              />
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
