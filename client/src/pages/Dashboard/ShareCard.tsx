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

interface Props {
  view: SharedView;
  todayStr: string;
  /** The dashboard's selected day and whether this card's person is the one shown. */
  selectedDate: string;
  isActive: boolean;
  onDotClick: (date: string) => void;
  onSelect: () => void;
}

export default function ShareCard({ view, todayStr, selectedDate, isActive, onDotClick, onSelect }: Props) {
  const { t } = useTranslation('dashboard');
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
      {/* Each dot is a 44px hit area (DayDot) in a 44px track with no gap, so
          hit areas tile without overlapping. auto-fit collapses the unused
          tracks and justify-between spreads the rest across the full width,
          as the dots always were; auto-fill would keep the empty tracks and
          bunch the dots to the left on wide screens. The negative margins put
          the outer squares where they sat before the 44px hit areas: 4px in
          from the sides and 8px from the top and bottom. */}
      {/* A dot picks person and day in one update; it must not also bubble up
          to the card's own "switch person" click, whose separate URL update
          would land on the stale query string and drop the day. */}
      <div className="-mx-[7px] -my-[3px] grid grid-cols-[repeat(auto-fit,44px)] justify-between" onClick={(e) => e.stopPropagation()}>
        {view.dailyStats.map((stat) => (
          <DayDot
            key={stat.date}
            date={stat.date}
            status={stat.status}
            reason={stat.reason}
            isToday={stat.date === todayStr}
            isSelected={isActive && stat.date === selectedDate}
            onClick={() => onDotClick(stat.date)}
          />
        ))}
      </div>
    </div>
  );
}
