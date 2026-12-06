import { useState, useMemo, useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import * as Dialog from '@radix-ui/react-dialog';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { listSavedFoods, deleteSavedFood, createSavedFood, updateSavedFood } from '@/api/savedFoods';
import type { SavedFoodPayload } from '@/api/savedFoods';
import { nextToastSeq, useToastStore } from '@/stores/toastStore';
import { useAuthStore } from '@/stores/authStore';
import { Button } from '@/components/legacy/Button';
import { MacroPill, MacroPillEditing } from '@/components/legacy/MacroPill';
import { InlineEditInput } from '@/components/ui/InlineEditInput';
import { MACRO_LABELS, getEnabledMacros } from '@/lib/macros';
import { entryFieldErrorText, parseInlineEdit, type FieldError } from '@/lib/entryValidation';

const numOrNull = (v: string | undefined) => {
  const n = Number((v ?? '').trim());
  return (v ?? '').trim() === '' || !Number.isFinite(n) ? null : n;
};
import { cn } from '@/lib/utils';
import type { SavedFood } from '@/types';

interface Props {
  isOpen: boolean;
  onClose: () => void;
}

const inputClass = 'w-full rounded-md border border-input bg-muted/50 px-2 py-1.5 text-sm text-foreground outline-none focus:border-ring focus:ring-1 focus:ring-ring';

export default function SavedFoodsModal({ isOpen, onClose }: Props) {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const addToast = useToastStore((s) => s.addToast);
  const user = useAuthStore((s) => s.user);
  const enabledMacros = useMemo(
    () => getEnabledMacros(user?.macrosEnabled ?? {}) as string[],
    [user]
  );
  const caloriesEnabled = user?.macrosEnabled?.calories !== false;

  const [search, setSearch] = useState('');
  const [creating, setCreating] = useState(false);
  const [draftName, setDraftName] = useState('');
  // Calories and each macro, keyed the way the payload expects them.
  const [draftValues, setDraftValues] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  // The draft row reports a value it refused (it keeps showing the error);
  // bumping the tick asks it to put focus back on that field.
  const [draftInvalid, setDraftInvalid] = useState(false);
  const [draftFocusTick, setDraftFocusTick] = useState(0);
  const draftRef = useRef<HTMLInputElement>(null);

  const { data, isLoading } = useQuery({
    queryKey: ['savedFoods'],
    queryFn: listSavedFoods,
    enabled: isOpen,
  });

  useEffect(() => {
    if (!isOpen) {
      setSearch('');
      setCreating(false);
      setDraftName('');
      setDraftValues({});
    }
  }, [isOpen]);

  useEffect(() => {
    if (creating) draftRef.current?.focus();
  }, [creating]);

  const all = data?.savedFoods ?? [];
  const filtered = search
    ? all.filter((f) => f.name.toLowerCase().includes(search.toLowerCase()))
    : all;

  // Shaped like a saved food so the row renders it with no special cases.
  const draftFood: SavedFood = {
    id: 0,
    // A draft is always the caller's own, never borrowed.
    owner: null,
    name: draftName,
    emoji: draftValues.emoji || null,
    amount: numOrNull(draftValues.amount),
    macros: {
      protein: numOrNull(draftValues.protein_g),
      carbs: numOrNull(draftValues.carbs_g),
      fat: numOrNull(draftValues.fat_g),
      fiber: numOrNull(draftValues.fiber_g),
      sugar: numOrNull(draftValues.sugar_g),
    },
    use_count: 0,
    last_used_at: null,
  };

  // The row edits by field name; the payload wants amount / <macro>_g.
  const handleDraftField = (field: Exclude<EditField, null>, value: string) => {
    if (field === 'name') { setDraftName(value); return; }
    const key = field === 'amount' || field === 'emoji' ? field : `${field}_g`;
    setDraftValues((d) => ({ ...d, [key]: value }));
  };

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['savedFoods'] });
    queryClient.invalidateQueries({ queryKey: ['dashboard'] });
    queryClient.invalidateQueries({ queryKey: ['day-entries'] });
  };

  const cancelDraft = () => {
    setCreating(false);
    setDraftName('');
    setDraftValues({});
    setDraftInvalid(false);
  };

  const commitDraft = async () => {
    // Clicking Add blurs the field being edited; that save refuses an invalid
    // value and never hands it up, so without this the food was created
    // without it and the row — with its error — disappeared.
    if (draftInvalid) {
      setDraftFocusTick((n) => n + 1);
      return;
    }
    const name = draftName.trim();
    if (!name) {
      addToast('error', t('savedFoods.toastNameRequired'));
      draftRef.current?.focus();
      return;
    }
    const payload: SavedFoodPayload = { name };
    // Blank stays blank: a saved food may legitimately have no value for a
    // macro, and 0 is a different statement from "not tracked".
    for (const [key, raw] of Object.entries(draftValues)) {
      const trimmed = raw.trim();
      if (!trimmed) continue;
      if (key === 'emoji') { payload.emoji = trimmed; continue; }
      const n = Number(trimmed);
      if (!Number.isFinite(n) || n < 0) {
        addToast('error', t('savedFoods.toastInvalidValue'));
        return;
      }
      (payload as Record<string, unknown>)[key] = Math.round(n);
    }
    setSaving(true);
    try {
      await createSavedFood(payload);
      cancelDraft();
      invalidate();
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('savedFoods.toastSaveFailed'));
    }
    setSaving(false);
  };


  // Above the mobile add sheet (z-[200]): Quick add lives inside it, so Manage
  // is routinely opened from within the sheet and would otherwise render behind
  // it. data-modal-layer keeps the sheet from closing on this dialog's Escape.
  return (
    <Dialog.Root open={isOpen} onOpenChange={(open) => { if (!open) onClose(); }}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-[300] bg-background/80 backdrop-blur-sm" />
        <Dialog.Content data-modal-layer="saved-foods" className="fixed left-1/2 top-1/2 z-[300] w-[calc(100%-2rem)] max-w-2xl max-h-[90vh] -translate-x-1/2 -translate-y-1/2 flex flex-col rounded-xl border-2 border-border bg-card overflow-hidden focus:outline-none">
        <div className="flex items-center justify-between px-4 py-3 border-b border-white/[0.06]">
          <Dialog.Title className="text-base font-semibold">{t('savedFoods.modalTitle')}</Dialog.Title>
          <Dialog.Close
            aria-label={t('dashboard.closeAriaLabel')}
            className="text-muted-foreground hover:text-foreground bg-transparent border-0 text-2xl leading-none cursor-pointer"
          >
            &times;
          </Dialog.Close>
        </div>

        <div className="px-4 py-3 border-b border-border flex items-center gap-2">
          <input
            type="text"
            placeholder={t('savedFoods.searchPlaceholder')}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className={inputClass}
          />
          {!creating && (
            <Button size="sm" variant="default" onClick={() => setCreating(true)}>{t('savedFoods.newButton')}</Button>
          )}
        </div>

        <div className="flex-1 overflow-y-auto p-2">
          {creating && (
            <div className="mb-1.5" data-testid="saved-food-draft">
              <SavedFoodRow
                food={draftFood}
                enabledMacros={enabledMacros}
                caloriesEnabled={caloriesEnabled}
                onChange={invalidate}
                draft
                initialEditing="name"
                onDraftChange={handleDraftField}
                onDraftSubmit={commitDraft}
                onDraftCancel={cancelDraft}
                onDraftInvalid={setDraftInvalid}
                focusInvalidTick={draftFocusTick}
                saving={saving}
              />
            </div>
          )}

          {isLoading ? (
            <div className="flex items-center justify-center py-8">
              <div className="size-6 rounded-full border-2 border-primary border-t-transparent animate-spin" />
            </div>
          ) : filtered.length === 0 && !creating ? (
            <p className="text-center text-sm text-muted-foreground py-8">
              {search ? t('savedFoods.noMatches') : t('savedFoods.emptyState')}
            </p>
          ) : (
            <div className="flex flex-col gap-1.5">
              {filtered.map((food) => (
                <SavedFoodRow
                  key={food.id}
                  food={food}
                  enabledMacros={enabledMacros}
                  caloriesEnabled={caloriesEnabled}
                  onChange={invalidate}
                />
              ))}
            </div>
          )}
        </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

interface RowProps {
  food: SavedFood;
  enabledMacros: string[];
  caloriesEnabled: boolean;
  onChange: () => void;
  /**
   * Draft mode: the row is an unsaved food. It renders exactly like a saved one
   * — same frame, same pills — so adding looks like what you end up with, and
   * the pills are fillable before the food exists. Field edits are handed to
   * the parent instead of being written straight to the server.
   */
  draft?: boolean;
  initialEditing?: EditField;
  onDraftChange?: (field: Exclude<EditField, null>, value: string) => void;
  onDraftSubmit?: () => void;
  onDraftCancel?: () => void;
  /** Draft mode: told whether the row currently holds a refused value. */
  onDraftInvalid?: (invalid: boolean) => void;
  /** Draft mode: each change focuses the field holding a refused value. */
  focusInvalidTick?: number;
  saving?: boolean;
}

// One field is edited at a time; null means display mode. "name" and "emoji"
// edit text, "amount" edits calories, anything else is a macro key.
type EditField = 'name' | 'emoji' | 'amount' | 'protein' | 'carbs' | 'fat' | 'fiber' | 'sugar' | null;

function SavedFoodRow({
  food, enabledMacros, caloriesEnabled, onChange,
  draft = false, initialEditing = null, onDraftChange, onDraftSubmit, onDraftCancel, onDraftInvalid, focusInvalidTick = 0, saving = false,
}: RowProps) {
  const { t, i18n } = useTranslation('dashboard');
  const lang = i18n.resolvedLanguage || i18n.language || 'en';
  const addToast = useToastStore((s) => s.addToast);
  const [editing, setEditing] = useState<EditField>(initialEditing);
  const [editValue, setEditValue] = useState('');
  const [editError, setEditErrorState] = useState<FieldError | null>(null);
  const rowRef = useRef<HTMLDivElement>(null);
  const setEditError = (err: FieldError | null) => {
    setEditErrorState(err);
    if (draft) onDraftInvalid?.(err !== null);
  };

  useEffect(() => {
    if (focusInvalidTick > 0) rowRef.current?.querySelector<HTMLInputElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalidTick]);
  const editErrorId = `saved-food-${food.id}-edit-error`;
  const [busy, setBusy] = useState(false);

  const beginEdit = (field: EditField, current: string | number | null) => {
    if (field === null) return;
    setEditing(field);
    setEditValue(current == null ? '' : String(current));
    setEditError(null);
  };

  const handleEditChange = (v: string) => {
    setEditValue(v);
    setEditError(null);
  };

  const save = async (field: EditField, raw: string) => {
    if (field === null) return;
    // Numbers are evaluated here, in the active language, and sent as
    // integers. `Number(raw)` turned "abc" or German "12,5" into NaN, which
    // JSON serialises as null — silently clearing the stored value.
    if (field !== 'name' && field !== 'emoji') {
      const parsed = parseInlineEdit(field === 'amount' ? 'calories' : 'macro', raw, lang);
      if (!parsed.ok) {
        setEditError(parsed);
        return;
      }
      raw = parsed.value === null ? '' : String(parsed.value);
    }
    if (draft) {
      // Nothing to update yet — hand the value up and stay on screen.
      onDraftChange?.(field, raw);
      setEditing(null);
      return;
    }
    const payload: SavedFoodPayload = {};
    if (field === 'name') {
      const v = raw.trim();
      if (!v) {
        addToast('error', t('savedFoods.toastNameRequired'));
        setEditing(null);
        return;
      }
      payload.name = v;
    } else if (field === 'emoji') {
      payload.emoji = raw.trim() || null;
    } else if (field === 'amount') {
      payload.amount = raw === '' ? null : Number(raw);
    } else {
      (payload as Record<string, unknown>)[`${field}_g`] = raw === '' ? null : Number(raw);
    }
    try {
      await updateSavedFood(food.id, payload);
      onChange();
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('savedFoods.toastUpdateFailed'));
    }
    setEditing(null);
  };

  const handleSave = () => save(editing, editValue);

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter') handleSave();
    // Cancel the inline edit on Escape without letting the Dialog catch it and
    // close the whole modal.
    if (e.key === 'Escape') {
      e.stopPropagation();
      setEditing(null);
      setEditError(null);
    }
  };

  const handleDelete = async () => {
    const seq = nextToastSeq();
    setBusy(true);
    // Snapshot so Undo can re-create the row. use_count and last_used_at go
    // back too: they decide the chip's rank, so without them a restored food
    // dropped to the end of the row. Only the id is new (no soft delete).
    const snapshot = {
      name: food.name,
      emoji: food.emoji,
      amount: food.amount,
      protein_g: food.macros.protein,
      carbs_g: food.macros.carbs,
      fat_g: food.macros.fat,
      fiber_g: food.macros.fiber,
      sugar_g: food.macros.sugar,
      use_count: food.use_count,
      last_used_at: food.last_used_at,
    };
    try {
      await deleteSavedFood(food.id);
      onChange();
      addToast('success', t('savedFoods.toastDeleted', { name: food.name }), {
        label: t('savedFoods.undoLabel'),
        onClick: async () => {
          try {
            await createSavedFood(snapshot);
            onChange();
          } catch (err) {
            addToast('error', err instanceof Error ? err.message : t('savedFoods.toastRestoreFailed'));
          }
        },
        // One delete toast at a time, as for entries (EntryList).
      }, { replaceKey: 'saved-food-delete', seq });
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('savedFoods.toastDeleteFailed'));
    }
    setBusy(false);
  };


  const hasPills = caloriesEnabled || enabledMacros.length > 0;

  return (
    <div ref={rowRef} className={cn(
      'group rounded-[10px] border border-border bg-white/[0.015] transition-[border-color,background] duration-150 hover:bg-white/[0.04] hover:border-white/10',
      editing && 'border-[#0ea5e9]/40 ring-1 ring-primary/40',
    )}>
      {/* Row 1: emoji + name + badges + actions */}
      <div className="flex items-center gap-1.5 px-3 py-2">
        {/* Emoji slot — only rendered when an emoji is set. No gutter when empty. */}
        {editing === 'emoji' ? (
          <input
            className="bg-muted/50 border border-ring rounded-md px-1.5 py-0.5 text-base outline-none w-12 text-center"
            value={editValue}
            onChange={(e) => setEditValue(e.target.value)}
            onBlur={handleSave}
            onKeyDown={handleKeyDown}
            maxLength={4}
            autoFocus
          />
        ) : food.emoji ? (
          <button
            type="button"
            className="size-7 flex items-center justify-center rounded-md border border-transparent text-lg leading-none shrink-0 bg-transparent cursor-pointer hover:border-border hover:bg-white/[0.04]"
            onClick={() => beginEdit('emoji', food.emoji)}
            title={t('savedFoods.changeEmojiTitle')}
          >
            {food.emoji}
          </button>
        ) : null}

        {/* Name */}
        <span className="flex-1 min-w-0 truncate text-[15px] font-semibold">
          {editing === 'name' ? (
            <InlineEditInput
              className="px-2 py-0.5 w-full"
              value={editValue}
              onChange={(e) => setEditValue(e.target.value)}
              onBlur={handleSave}
              onKeyDown={handleKeyDown}
              maxLength={80}
              autoFocus
            />
          ) : (
            <button
              type="button"
              className={cn(
                'bg-transparent border border-transparent px-2 py-0.5 text-left truncate w-full rounded-md transition-colors cursor-pointer hover:text-[#0ea5e9]',
                food.name ? 'text-foreground' : 'text-muted-foreground/60 italic',
              )}
              onClick={() => beginEdit('name', food.name)}
            >
              {food.name || t('savedFoods.draftNamePlaceholder')}
            </button>
          )}
        </span>

        {!draft && food.use_count > 0 && (
          <span className="text-[10px] tabular-nums text-muted-foreground shrink-0">{food.use_count}×</span>
        )}

        {draft ? (
          <span className="flex items-center gap-1.5 shrink-0">
            <Button size="sm" variant="ghost" onClick={onDraftCancel}>{t('savedFoods.cancelButton')}</Button>
            <Button size="sm" variant="default" onClick={onDraftSubmit} loading={saving}>{t('savedFoods.addButton')}</Button>
          </span>
        ) : (
          <button
            type="button"
            className="size-7 flex items-center justify-center rounded-[10px] border border-destructive/30 bg-destructive/10 text-destructive hover:bg-destructive/20 transition-colors cursor-pointer shrink-0 disabled:opacity-40"
            onClick={handleDelete}
            disabled={busy}
            aria-label={t('savedFoods.deleteSavedFoodAriaLabel')}
            title={t('entries.deleteTitle')}
          >
            <svg aria-hidden="true" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
              <path d="M18 6L6 18" /><path d="M6 6l12 12" />
            </svg>
          </button>
        )}
      </div>

      {/* Row 2: macro pills */}
      {hasPills && (
        <div className="flex flex-wrap gap-1.5 px-3 pb-2.5">
          {caloriesEnabled && (
            editing === 'amount' ? (
              <MacroPillEditing
                macroKey="kcal"
                label={t('entries.caloriesLabel')}
                unit="kcal"
                editValue={editValue}
                onChange={handleEditChange}
                onSave={handleSave}
                onKeyDown={handleKeyDown}
                inputMode="tel"
                invalid={!!editError}
                describedBy={editErrorId}
              />
            ) : (
              <MacroPill
                macroKey="kcal"
                label={t('entries.caloriesLabel')}
                value={food.amount ?? null}
                unit="kcal"
                onClick={() => beginEdit('amount', food.amount)}
              />
            )
          )}
          {enabledMacros.map((k) => {
            const val = food.macros[k as keyof typeof food.macros];
            const label = MACRO_LABELS[k as keyof typeof MACRO_LABELS]?.label || k;
            return editing === k ? (
              <MacroPillEditing
                key={k}
                macroKey={k}
                label={label}
                unit="g"
                editValue={editValue}
                onChange={handleEditChange}
                onSave={handleSave}
                onKeyDown={handleKeyDown}
                invalid={!!editError}
                describedBy={editErrorId}
              />
            ) : (
              <MacroPill
                key={k}
                macroKey={k}
                label={label}
                value={val ?? null}
                unit="g"
                onClick={() => beginEdit(k as EditField, val ?? null)}
              />
            );
          })}
        </div>
      )}
      {editError && (
        <p id={editErrorId} className="px-3 pb-2.5 text-xs text-destructive">
          {entryFieldErrorText(t, editError)}
        </p>
      )}
    </div>
  );
}
