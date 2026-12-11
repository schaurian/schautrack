import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import type { SharedView } from '@/types';
import { updateLinkLabel } from '@/api/links';
import { useToastStore } from '@/stores/toastStore';
import DayDot from './DayDot';
import { cn } from '@/lib/utils';
import { viewLabel } from './viewLabel';
import { InlineEditInput } from '@/components/ui/InlineEditInput';
import { WEEK_GRID_CLASS, weekRows } from '@/lib/weekGrid';

interface Props {
  view: SharedView;
  todayStr: string;
  /** The dashboard's selected day and whether this card's person is the one shown. */
  selectedDate: string;
  isActive: boolean;
  /** Column 0 of the week grid, 0 = Sunday (lib/weekGrid firstWeekday). */
  firstDay: number;
  onDotClick: (date: string) => void;
  onSelect: () => void;
}

export default function ShareCard({ view, todayStr, selectedDate, isActive, firstDay, onDotClick, onSelect }: Props) {
  const { t } = useTranslation('dashboard');
  const byDate = new Map(view.dailyStats.map((s) => [s.date, s]));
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

  return (
    <div
      data-testid="share-card"
      role="button"
      tabIndex={0}
      aria-pressed={isActive}
      aria-label={view.isSelf ? t('dashboard.viewOwnDayAriaLabel') : t('dashboard.viewFriendDayAriaLabel', { label: view.label })}
      onClick={onSelect}
      onKeyDown={(e) => {
        // Only self-trigger when the card itself is focused, so Enter/Escape
        // inside the label input (which bubbles up) doesn't also select.
        if ((e.key === 'Enter' || e.key === ' ') && e.target === e.currentTarget) {
          e.preventDefault();
          onSelect();
        }
      }}
      className="group cursor-pointer rounded-md px-1 py-1.5 outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50"
    >
      <div className={cn(
        'mb-1 inline-flex items-center gap-1.5 border-b-2 pb-0.5 text-sm font-medium transition-colors',
        isActive ? 'border-foreground' : 'border-transparent group-hover:border-border'
      )}>
        {editing && canEditLabel ? (
          <InlineEditInput
            className="-ml-1.5 -my-0.5 rounded px-1.5 py-0.5 w-full"
            value={label}
            onClick={(e) => e.stopPropagation()}
            onChange={(e) => setLabel(e.target.value)}
            onBlur={handleSave}
            onKeyDown={handleKeyDown}
            maxLength={30}
            autoFocus
          />
        ) : canEditLabel ? (
          <button
            type="button"
            className="-ml-1.5 -my-0.5 cursor-pointer rounded-sm border border-transparent bg-transparent px-1.5 py-0.5 text-left text-foreground underline-offset-4 hover:underline"
            onClick={(e) => { e.stopPropagation(); setEditing(true); }}
            aria-label={t('dashboard.editLabelAriaLabel', { label: view.label })}
            title={t('dashboard.clickToEditLabelTitle')}
          >
            {view.label}
          </button>
        ) : (
          <span className="text-foreground">
            {viewLabel(view, t)}
          </span>
        )}
      </div>
      {/* Calendar weeks: seven columns (WEEK_GRID_CLASS) from the locale's first weekday,
          oldest week on top, so a column is always the same weekday and the
          Timeline's weekday header names it. Blank cells pad the first and
          last week, sized like a DayDot so a 44px blank never reaches over
          a narrower dot (the lg right column). A dot picks person and day in one update; it must not
          also bubble up to the card's own "switch person" click, whose
          separate URL update would land on the stale query string and drop
          the day. */}
      <div
        data-testid="week-grid"
        className={cn(WEEK_GRID_CLASS, '-my-[3px]')}
        onClick={(e) => e.stopPropagation()}
      >
        {weekRows(view.dailyStats.map((s) => s.date), firstDay).flat().map((date, i) => {
          const stat = date ? byDate.get(date) : undefined;
          if (!date || !stat) return <span key={`pad-${i}`} aria-hidden="true" className="h-11 w-full max-w-11" />;
          return (
            <DayDot
              key={date}
              date={date}
              status={stat.status}
              reason={stat.reason}
              isToday={date === todayStr}
              isSelected={isActive && date === selectedDate}
              onClick={() => onDotClick(date)}
            />
          );
        })}
      </div>
    </div>
  );
}
