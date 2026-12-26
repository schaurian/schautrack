import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { listSavedFoodsWithShared, trackSavedFood } from '@/api/savedFoods';
import { deleteEntry } from '@/api/entries';
import { nextToastSeq, toastAccount, useToastStore } from '@/stores/toastStore';
import { Button } from '@/components/ui/button';
import { LoadingButton } from '@/components/app/LoadingButton';
import { Popover, PopoverAnchor, PopoverContent } from '@/components/ui/popover';
import { QuantityStepper } from '@/components/ui/QuantityStepper';
import { cn } from '@/lib/utils';
import type { SavedFood } from '@/types';

interface Props {
  selectedDate: string;
  /**
   * Called after a chip successfully tracks an entry. The add sheet uses it to
   * close itself, the same way submitting the form does — tracking a quick-add
   * is finishing the task, so leaving the sheet up is a dead end.
   */
  onTracked?: () => void;
  /** Opens the saved-foods manager (Add food's "manage" view). No button without it. */
  onManage?: () => void;
}

const DESKTOP_CHIPS = 8;
const MOBILE_CHIPS = 6;
const LONG_PRESS_MS = 450;

export default function SavedFoodsRow({ selectedDate, onTracked, onManage }: Props) {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const addToast = useToastStore((s) => s.addToast);
  const [tracking, setTracking] = useState<number | null>(null);
  // Keyed per rendered chip, not per food: the desktop and mobile cuts both
  // render (CSS hides one), and opening the picker on the hidden twin too
  // would float a second popover anchored to nothing.
  const [quantityPickerId, setQuantityPickerId] = useState<string | null>(null);
  // "+ more" unfolds the rest of the chips in place. It used to open the Manage
  // dialog, which stopped being able to track anything once the per-row Track
  // button was dropped — so every food past the cut became unloggable (#489).
  // Manage is still one tap away in the header; it is for editing the list.
  const [expanded, setExpanded] = useState(false);

  // scope=all, under a key nested beneath ['savedFoods'] so the existing
  // invalidateQueries({ queryKey: ['savedFoods'] }) calls still reach it by
  // prefix — and so the Manage dialog and the Settings counter, which share the
  // bare key, keep receiving own-foods-only.
  const { data } = useQuery({
    queryKey: ['savedFoods', 'all'],
    queryFn: listSavedFoodsWithShared,
  });

  const all = data?.savedFoods ?? [];
  // Split rather than interleave. Borrowed chips sort after the caller's own so
  // a friend adding a food never reshuffles positions the caller has muscle
  // memory for, and they get their own group so they stay reachable: ranked
  // into one list they would fall past the 6/8-chip cut for anyone with a
  // handful of foods, which hides the whole feature behind "+ more".
  const mine = all.filter((f) => !f.owner);
  const borrowed = all.filter((f) => f.owner);
  if (all.length === 0) return null;

  const handleTrack = async (food: SavedFood, quantity: number) => {
    if (tracking) return;
    const seq = nextToastSeq();
    const account = toastAccount();
    setTracking(food.id);
    try {
      const res = await trackSavedFood(food.id, selectedDate, quantity);
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      queryClient.invalidateQueries({ queryKey: ['day-entries'] });
      queryClient.invalidateQueries({ queryKey: ['savedFoods'] });
      const entryId = res.entry.id;
      const label = t('savedFoods.toastTracked', { count: quantity, name: food.name });
      addToast('success', label, {
        label: t('savedFoods.undoLabel'),
        onClick: async () => {
          try {
            await deleteEntry(entryId);
            queryClient.invalidateQueries({ queryKey: ['dashboard'] });
            queryClient.invalidateQueries({ queryKey: ['day-entries'] });
            queryClient.invalidateQueries({ queryKey: ['savedFoods'] });
          } catch (err) {
            addToast('error', err instanceof Error ? err.message : t('savedFoods.toastUndoFailed'));
          }
        },
        // Tracking several quick-adds in a row shows only the latest and its
        // Undo; the earlier ones are already logged.
      }, { replaceKey: 'saved-food-track', seq, account });
      onTracked?.();
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('savedFoods.toastTrackFailed'));
    }
    setTracking(null);
  };

  const renderChip = (group: string) => (food: SavedFood) => {
    const id = `${group}:${food.id}`;
    return (
      <Chip
        key={food.id}
        food={food}
        loading={tracking === food.id}
        quantityPickerOpen={quantityPickerId === id}
        onTrack={(qty) => handleTrack(food, qty)}
        onOpenQuantity={() => setQuantityPickerId(id)}
        onCloseQuantity={() => setQuantityPickerId(null)}
      />
    );
  };

  return (
    <section data-testid="saved-foods-row" aria-labelledby="saved-foods-row-title" className="flex flex-col gap-2">
      <div className="flex items-center justify-between gap-2">
        <h3 id="saved-foods-row-title" className="text-sm font-medium text-muted-foreground">{t('savedFoods.sectionTitle')}</h3>
        {onManage && (
          <Button type="button" size="sm" variant="ghost" onClick={onManage}>
            {t('savedFoods.manageButton')}
          </Button>
        )}
      </div>
      <div className="flex flex-wrap gap-2">
        {expanded ? (
          // One list once everything is shown: the two breakpoint lists below
          // only exist to cut at a different count per width, and rendering
          // both here would duplicate every chip in the DOM.
          mine.map(renderChip('all'))
        ) : (
          <>
            <div className="contents max-sm:hidden">
              {mine.slice(0, DESKTOP_CHIPS).map(renderChip('desktop'))}
            </div>
            <div className="contents sm:hidden">
              {mine.slice(0, MOBILE_CHIPS).map(renderChip('mobile'))}
            </div>
          </>
        )}
        {mine.length > MOBILE_CHIPS && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className={cn(
              'rounded-full border border-dashed text-muted-foreground',
              // Nothing is folded away on desktop until the desktop cut is
              // passed, so don't offer to unfold there.
              !expanded && mine.length <= DESKTOP_CHIPS && 'sm:hidden',
            )}
            aria-expanded={expanded}
            onClick={() => setExpanded((v) => !v)}
          >
            {expanded ? t('savedFoods.lessButton') : t('savedFoods.moreButton')}
          </Button>
        )}
      </div>

      {borrowed.length > 0 && (
        <div className="flex flex-col gap-2 pt-1" data-testid="saved-foods-shared">
          <p className="text-xs text-muted-foreground">{t('savedFoods.sharedHeading')}</p>
          <div className="flex flex-wrap gap-2">
            {(expanded ? borrowed : borrowed.slice(0, MOBILE_CHIPS)).map(renderChip('shared'))}
          </div>
        </div>
      )}
    </section>
  );
}

interface ChipProps {
  food: SavedFood;
  loading: boolean;
  quantityPickerOpen: boolean;
  onTrack: (quantity: number) => void;
  onOpenQuantity: () => void;
  onCloseQuantity: () => void;
}

function Chip({ food, loading, quantityPickerOpen, onTrack, onOpenQuantity, onCloseQuantity }: ChipProps) {
  const { t } = useTranslation('dashboard');
  const longPressTimerRef = useRef<number | null>(null);
  const longPressFiredRef = useRef(false);
  const chipRef = useRef<HTMLButtonElement | null>(null);
  const [pickerQty, setPickerQty] = useState(2);

  const parts: string[] = [];
  if (food.amount != null) parts.push(`${food.amount} kcal`);
  for (const [key, val] of Object.entries(food.macros)) {
    if (val != null) parts.push(`${val}g ${key}`);
  }
  // Whose food this is goes in the tooltip AND the accessible name, not just a
  // visual marker. A borrowed chip logs whatever its owner currently has it
  // set to — nothing is copied — so if they change "Coffee" from 5 to 500 kcal
  // the next tap logs 500. Being able to see whose item it is before tapping is
  // what makes that acceptable.
  const ownerSuffix = food.owner ? t('savedFoods.chipTooltipOwner', { owner: food.owner }) : '';
  const tooltip = `${t('savedFoods.chipTooltipBase', { name: food.name })}${parts.length > 0 ? t('savedFoods.chipTooltipDetails', { details: parts.join(' · ') }) : ''}${ownerSuffix}${t('savedFoods.chipTooltipHint')}`;

  // Each opening starts at 2, so consecutive uses don't carry over the
  // previous choice.
  const openQuantity = () => {
    setPickerQty(2);
    onOpenQuantity();
  };

  const clearLongPressTimer = () => {
    if (longPressTimerRef.current != null) {
      window.clearTimeout(longPressTimerRef.current);
      longPressTimerRef.current = null;
    }
  };

  const handlePointerDown = (e: React.PointerEvent) => {
    if (quantityPickerOpen) return;
    longPressFiredRef.current = false;
    // Pointer capture would prevent the popover children from receiving events.
    (e.target as Element).releasePointerCapture?.(e.pointerId);
    longPressTimerRef.current = window.setTimeout(() => {
      longPressFiredRef.current = true;
      openQuantity();
    }, LONG_PRESS_MS);
  };

  const handleClick = () => {
    if (longPressFiredRef.current) {
      longPressFiredRef.current = false;
      return;
    }
    onTrack(1);
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (quantityPickerOpen) return;
    // Shift+Enter / Shift+Space is the keyboard equivalent of long-press:
    // open the quantity picker instead of logging a single unit.
    if (e.shiftKey && (e.key === 'Enter' || e.key === ' ')) {
      e.preventDefault();
      openQuantity();
    }
  };

  const handleContextMenu = (e: React.MouseEvent) => {
    // Right-click is the desktop equivalent of long-press; open the picker.
    e.preventDefault();
    if (!quantityPickerOpen) openQuantity();
  };

  return (
    // Radix returns focus to the anchor's trigger on close and dismisses on an
    // outside press or Escape — only the popover, never the Add food dialog.
    <Popover open={quantityPickerOpen} onOpenChange={(open) => { if (!open) onCloseQuantity(); }}>
      <PopoverAnchor asChild>
        <button
          ref={chipRef}
          type="button"
          onClick={handleClick}
          onKeyDown={handleKeyDown}
          onPointerDown={handlePointerDown}
          onPointerUp={clearLongPressTimer}
          onPointerLeave={clearLongPressTimer}
          onPointerCancel={clearLongPressTimer}
          onContextMenu={handleContextMenu}
          disabled={loading}
          className={cn(
            'inline-flex min-h-11 items-center gap-1.5 rounded-full border bg-background px-4 text-sm lg:min-h-9',
            'cursor-pointer transition-colors outline-none hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50',
            'disabled:cursor-not-allowed disabled:opacity-50',
            'touch-none select-none', // no iOS text-selection callout on long-press
          )}
          title={tooltip}
          aria-label={food.owner ? t('savedFoods.chipSharedAriaLabel', { name: food.name, owner: food.owner }) : undefined}
        >
          {food.emoji && <span className="text-base leading-none">{food.emoji}</span>}
          <span className="font-medium">{food.name}</span>
          {/* The kcal a tap logs, visible like the apps' rows (review r1 #12); the name stays the chip's name. */}
          {food.amount != null && <span aria-hidden="true" data-testid="chip-kcal" className="text-xs tabular-nums text-muted-foreground">{t('savedFoods.chipKcal', { value: food.amount })}</span>}
          {food.owner && <span className="text-xs text-muted-foreground">{food.owner}</span>}
        </button>
      </PopoverAnchor>
      <PopoverContent
        side="top"
        className="flex w-auto flex-col items-center gap-3 p-3"
        aria-label={t('savedFoods.chooseQuantityAriaLabel', { name: food.name })}
        // The chip is an anchor, not a trigger, so hand focus back to it.
        onCloseAutoFocus={(e) => {
          e.preventDefault();
          if (chipRef.current?.isConnected) chipRef.current.focus();
        }}
      >
        <QuantityStepper value={pickerQty} onChange={setPickerQty} className="h-11 lg:h-9" />
        <div className="flex gap-2">
          <Button type="button" size="sm" variant="ghost" onClick={onCloseQuantity}>
            {t('savedFoods.cancelButton')}
          </Button>
          <LoadingButton
            type="button"
            size="sm"
            loading={loading}
            onClick={() => {
              onCloseQuantity();
              onTrack(pickerQty);
            }}
          >
            {t('savedFoods.logQuantityButton', { count: pickerQty })}
          </LoadingButton>
        </div>
      </PopoverContent>
    </Popover>
  );
}
