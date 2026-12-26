import { useState, useMemo, useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Bookmark, MoreHorizontal, Plus, Search, SlidersHorizontal, SmilePlus, Trash2 } from 'lucide-react';
import { listSavedFoods, deleteSavedFood, createSavedFood, updateSavedFood } from '@/api/savedFoods';
import type { SavedFoodPayload } from '@/api/savedFoods';
import { nextToastSeq, toastAccount, useToastStore } from '@/stores/toastStore';
import { useAuthStore } from '@/stores/authStore';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Skeleton } from '@/components/ui/skeleton';
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { InlineEditInput } from '@/components/ui/InlineEditInput';
import { EmptyState } from '@/components/app/EmptyState';
import { ErrorState } from '@/components/app/ErrorState';
import { LoadingButton } from '@/components/app/LoadingButton';
import { ResponsiveDialog } from '@/components/app/ResponsiveDialog';
import { MACRO_LABELS, getEnabledMacros } from '@/lib/macros';
import { entryFieldErrorText, parseInlineEdit, type FieldError } from '@/lib/entryValidation';
import { cn } from '@/lib/utils';
import type { SavedFood } from '@/types';

const numOrNull = (v: string | undefined) => {
  const n = Number((v ?? '').trim());
  return (v ?? '').trim() === '' || !Number.isFinite(n) ? null : n;
};

/**
 * Marks an in-place editor whose Escape only cancels the edit. The dialog
 * hosting the manager checks for it before treating Escape as "leave".
 */
export const ESCAPE_LOCAL_ATTR = 'data-escape-local';

export function isLocalEscape(e: KeyboardEvent): boolean {
  const el = (e.target as Element | null) ?? document.activeElement;
  return !!el?.closest?.(`[${ESCAPE_LOCAL_ATTR}]`);
}

interface ModalProps {
  isOpen: boolean;
  onClose: () => void;
}

/** Settings → saved foods: the manager in its own dialog. */
export default function SavedFoodsModal({ isOpen, onClose }: ModalProps) {
  const { t } = useTranslation('dashboard');
  return (
    <ResponsiveDialog
      open={isOpen}
      onOpenChange={(open) => { if (!open) onClose(); }}
      title={t('savedFoods.modalTitle')}
      // Escape in a value being edited cancels that edit, not the dialog.
      onEscapeKeyDown={(e) => { if (isLocalEscape(e)) e.preventDefault(); }}
      bodyProps={{ 'data-modal-layer': 'saved-foods' }}
      className="md:max-w-2xl"
    >
      <SavedFoodsManager />
    </ResponsiveDialog>
  );
}

/**
 * Search, create, edit and delete saved foods. Add food shows it as its
 * "Saved foods" view (its dialog header carries the Back control, so `onBack`
 * is only for a host that has none); Settings wraps it in SavedFoodsModal.
 */
export function SavedFoodsManager(_props: { onBack?: () => void }) {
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

  // Mounted only while it shows (the Add food view, the Settings dialog), so
  // its search and draft start over every time it is opened.
  const { data, isLoading, isError, error, refetch, isRefetching } = useQuery({
    queryKey: ['savedFoods'],
    queryFn: listSavedFoods,
  });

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


  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center gap-2">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
          <Input
            type="search"
            placeholder={t('savedFoods.searchPlaceholder')}
            aria-label={t('savedFoods.searchPlaceholder')}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="pl-9"
          />
        </div>
        {!creating && (
          <Button type="button" onClick={() => setCreating(true)}>
            <Plus aria-hidden="true" />
            {t('savedFoods.newButton')}
          </Button>
        )}
      </div>

      {creating && (
        <div data-testid="saved-food-draft">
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
        <div className="flex flex-col gap-2" aria-busy="true" aria-label={t('ui.loading', { ns: 'common' })}>
          {[0, 1, 2].map((i) => <Skeleton key={i} className="h-[4.5rem] w-full rounded-lg" />)}
        </div>
      ) : isError ? (
        <ErrorState error={error} onRetry={() => refetch()} retrying={isRefetching} />
      ) : filtered.length === 0 && !creating ? (
        search ? (
          <p className="py-8 text-center text-sm text-muted-foreground">{t('savedFoods.noMatches')}</p>
        ) : (
          <EmptyState icon={Bookmark} title={t('savedFoods.modalTitle')} body={t('savedFoods.emptyState')} />
        )
      ) : (
        <ul className="flex flex-col gap-2">
          {filtered.map((food) => (
            <li key={food.id}>
              <SavedFoodRow
                food={food}
                enabledMacros={enabledMacros}
                caloriesEnabled={caloriesEnabled}
                onChange={invalidate}
              />
            </li>
          ))}
        </ul>
      )}
    </div>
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
  // Display mode is one compact row with a summary line (review r1 #12, as in
  // the apps); the tap-to-edit value pills show once the row is expanded.
  const [expanded, setExpanded] = useState(false);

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
      // A saved food holds no negative values (the server refuses them), so the
      // range starts at 0 here, unlike an entry's calories (sweep WEB-23).
      const parsed = parseInlineEdit(field === 'amount' ? 'calories' : 'macro', raw, lang, { min: 0 });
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
    // Close only the field this save was for, not one opened since.
    setEditing((cur) => (cur === field ? null : cur));
  };

  const handleSave = () => save(editing, editValue);

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter') handleSave();
    // Cancel the inline edit on Escape. The hosting dialog sees the same key
    // and leaves itself open for an element marked ESCAPE_LOCAL_ATTR.
    if (e.key === 'Escape') {
      e.stopPropagation();
      setEditing(null);
      setEditError(null);
    }
  };

  const handleDelete = async () => {
    const seq = nextToastSeq();
    const account = toastAccount();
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
      }, { replaceKey: 'saved-food-delete', seq, account });
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('savedFoods.toastDeleteFailed'));
    }
    setBusy(false);
  };


  const hasPills = caloriesEnabled || enabledMacros.length > 0;
  const showPills = hasPills && (draft || expanded);
  const summary = [
    ...(caloriesEnabled && food.amount != null ? [`${food.amount} kcal`] : []),
    ...enabledMacros.flatMap((k) => {
      const v = food.macros[k as keyof typeof food.macros];
      return v != null ? [`${MACRO_LABELS[k as keyof typeof MACRO_LABELS]?.label || k} ${v} g`] : [];
    }),
  ].join(' · ');

  return (
    <div
      ref={rowRef}
      data-testid={draft ? undefined : 'saved-food-row'}
      data-expanded={showPills || undefined}
      className={cn('rounded-lg border bg-card transition-colors', editing ? 'border-foreground' : 'hover:bg-accent/50')}
      onBlur={(e) => {
        // Collapses again once focus leaves the row and nothing is being edited.
        if (!draft && !editing && !e.currentTarget.contains(e.relatedTarget as Node | null)) setExpanded(false);
      }}
    >
      {/* Line 1: emoji + name + use count + actions */}
      <div className="flex items-center gap-1.5 py-1.5 pr-1.5 pl-2">
        {editing === 'emoji' ? (
          <input
            {...{ [ESCAPE_LOCAL_ATTR]: '' }}
            className="w-12 rounded-md border border-ring bg-muted/50 px-1.5 py-0.5 text-center text-base outline-none"
            value={editValue}
            onChange={(e) => setEditValue(e.target.value)}
            onBlur={handleSave}
            onKeyDown={handleKeyDown}
            maxLength={4}
            aria-label={t('savedFoods.changeEmojiTitle')}
            autoFocus
          />
        ) : (
          // The emoji slot is always there, so names line up with or without one.
          <button
            type="button"
            data-testid="saved-food-emoji-slot"
            className="flex size-11 shrink-0 cursor-pointer items-center justify-center rounded-md border border-transparent bg-transparent text-lg leading-none hover:border-border hover:bg-accent lg:size-9"
            onClick={() => beginEdit('emoji', food.emoji)}
            title={t('savedFoods.changeEmojiTitle')}
            aria-label={t('savedFoods.changeEmojiTitle')}
          >
            {food.emoji || <SmilePlus className="size-4 text-muted-foreground/60" aria-hidden="true" />}
          </button>
        )}

        <span className="flex min-w-0 flex-1 flex-col">
        {/* Name: one wrapper carries the type for both modes (InlineEditInput). */}
        <span className="min-w-0 truncate text-base font-semibold">
          {editing === 'name' ? (
            <InlineEditInput
              {...{ [ESCAPE_LOCAL_ATTR]: '' }}
              // Same box as the name button below, so editing moves nothing.
              className="min-h-11 w-full px-2 py-0.5 lg:min-h-0"
              value={editValue}
              onChange={(e) => setEditValue(e.target.value)}
              onBlur={handleSave}
              onKeyDown={handleKeyDown}
              maxLength={80}
              aria-label={t('entries.nameFieldLabel')}
              // A new food opens straight into this field: without a hint it
              // was an unlabelled empty box.
              placeholder={draft ? t('savedFoods.draftNamePlaceholder') : undefined}
              autoFocus
            />
          ) : (
            <button
              type="button"
              className={cn(
                'min-h-11 w-full cursor-pointer truncate rounded-md border border-transparent bg-transparent px-2 py-0.5 text-left transition-colors hover:underline hover:underline-offset-2 lg:min-h-0',
                food.name ? 'text-foreground' : 'font-normal text-muted-foreground italic',
              )}
              onClick={() => beginEdit('name', food.name)}
            >
              {food.name || t('savedFoods.draftNamePlaceholder')}
            </button>
          )}
        </span>
        {hasPills && !showPills && (
          <button
            type="button"
            data-testid="saved-food-summary"
            aria-expanded={false}
            // The only way into a food's values: 44px tall below lg, 28px at
            // lg (24px clear of the name button it tucks under, WCAG 2.5.8).
            // The text stays right under the name (items-start); the target
            // grows downward, since an overlay reaching up would cover the name.
            className="-mt-1 flex min-h-11 w-full min-w-0 cursor-pointer items-start rounded-md px-2 pb-0.5 text-left text-xs tabular-nums text-muted-foreground hover:text-foreground lg:min-h-7"
            onClick={() => setExpanded(true)}
          >
            {/* The name says what the button does and still contains the
                visible values (an aria-label replacing them failed WCAG 2.5.3,
                label in name). */}
            <span className="sr-only">{t('savedFoods.editValuesAriaLabel', { name: food.name })}, </span>
            <span className="truncate">{summary || '—'}</span>
          </button>
        )}
        </span>

        {!draft && food.use_count > 0 && (
          <span className="shrink-0 text-xs tabular-nums text-muted-foreground">{food.use_count}×</span>
        )}

        {draft ? (
          <span className="flex shrink-0 items-center gap-1.5">
            <Button type="button" size="sm" variant="ghost" onClick={onDraftCancel}>{t('savedFoods.cancelButton')}</Button>
            <LoadingButton type="button" size="sm" onClick={onDraftSubmit} loading={saving}>{t('savedFoods.addButton')}</LoadingButton>
          </span>
        ) : (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button type="button" variant="ghost" size="icon-sm" aria-label={t('ui.moreActions', { ns: 'common' })} disabled={busy}>
                <MoreHorizontal aria-hidden="true" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              {/* No "Edit": tapping the name renames, the emoji slot changes the emoji. */}
              {hasPills && (
                <>
                  <DropdownMenuItem onSelect={() => setExpanded(true)}>
                    <SlidersHorizontal aria-hidden="true" />
                    {t('savedFoods.editValues')}
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                </>
              )}
              {/* Deletes at once; the toast's Undo restores it. */}
              <DropdownMenuItem variant="destructive" onSelect={handleDelete}>
                <Trash2 aria-hidden="true" />
                {t('savedFoods.deleteSavedFoodAriaLabel')}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        )}
      </div>

      {/* Line 2 (expanded): values, each tap-to-edit */}
      {showPills && (
        <div className="flex flex-wrap gap-1 px-2 pb-2">
          {caloriesEnabled && (
            editing === 'amount' ? (
              <ValuePillEditing
                label={t('entries.caloriesLabel')}
                unit="kcal"
                editValue={editValue}
                onChange={handleEditChange}
                onSave={handleSave}
                onKeyDown={handleKeyDown}
                invalid={!!editError}
                describedBy={editErrorId}
              />
            ) : (
              <ValuePill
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
              <ValuePillEditing
                key={k}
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
              <ValuePill
                key={k}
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

// A label/value/unit triplet that turns into an input when tapped. The
// editing box keeps the display box (padding, min-height, 1px border), so
// starting an edit only shows the border instead of moving the row.
function ValuePill({ label, value, unit, onClick }: { label: string; value: number | null; unit: string; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      onKeyDown={(e) => {
        // Enter that ended an edit keeps auto-repeating on this pill once focus
        // returns here, and each repeat would reopen the editor and save again.
        if (e.repeat && (e.key === 'Enter' || e.key === ' ')) e.preventDefault();
      }}
      className="inline-flex min-h-11 cursor-pointer items-center gap-1 rounded-md border border-transparent px-1.5 py-0.5 text-sm tabular-nums transition-colors outline-none hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50 lg:min-h-8"
    >
      <span className="text-xs text-muted-foreground">{label}</span>
      {/* An unset value reads as a quiet em dash (as in Plan's summaries), not a bold hyphen. */}
      {value != null
        ? <span className="font-semibold text-foreground">{value}</span>
        : <span className="text-muted-foreground">—</span>}
      {value != null && <span className="text-xs text-muted-foreground">{unit}</span>}
    </button>
  );
}

// inputMode "tel": the "numeric" keypad has no comma, dot or operators, so
// neither a decimal ("12,5") nor an expression could be typed.
function ValuePillEditing({ label, unit, editValue, onChange, onSave, onKeyDown, invalid, describedBy }: {
  label: string;
  unit: string;
  editValue: string;
  onChange: (v: string) => void;
  onSave: () => void;
  onKeyDown: (e: React.KeyboardEvent) => void;
  invalid: boolean;
  describedBy: string;
}) {
  return (
    <span className={cn('inline-flex min-h-11 items-center gap-1 rounded-md border px-1.5 py-0.5 text-sm tabular-nums lg:min-h-8', invalid ? 'border-destructive' : 'border-ring')}>
      <span className="text-xs text-muted-foreground">{label}</span>
      <input
        {...{ [ESCAPE_LOCAL_ATTR]: '' }}
        className="border-0 bg-transparent p-0 font-semibold text-foreground outline-none"
        style={{ width: `${Math.max(1, editValue.length + 0.5)}ch` }}
        value={editValue}
        onChange={(e) => onChange(e.target.value)}
        onBlur={onSave}
        onKeyDown={onKeyDown}
        autoFocus
        inputMode="tel"
        aria-label={label}
        aria-invalid={invalid || undefined}
        aria-describedby={invalid ? describedBy : undefined}
      />
      <span className="text-xs text-muted-foreground">{unit}</span>
    </span>
  );
}
