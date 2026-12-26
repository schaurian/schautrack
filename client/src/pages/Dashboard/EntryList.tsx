import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { Entry } from '@/types';
import { updateEntry, deleteEntry, createEntry } from '@/api/entries';
import { saveEntryAsFood } from '@/api/savedFoods';
import { ApiError } from '@/api/client';
import { useQueryClient } from '@tanstack/react-query';
import { MACRO_LABELS, computeCaloriesFromMacros } from '@/lib/macros';
import { entryFieldErrorText, parseInlineEdit, type FieldError } from '@/lib/entryValidation';
import { MACRO_TEXT } from '@/lib/status';
import { cn } from '@/lib/utils';
import { nextToastSeq, toastAccount, useToastStore } from '@/stores/toastStore';
import { Check, MoreHorizontal, Bookmark, Trash2 } from 'lucide-react';
import { InlineEditInput } from '@/components/ui/InlineEditInput';
import { Button } from '@/components/ui/button';
import { ABOVE_TOASTS } from '@/lib/toaster';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';

// Deleting an entry reflows the list, so the next row's delete button slides
// up under the pointer: a double-click or double-tap meant for one entry would
// remove two. A delete is dropped, whichever row it came from, if it arrives
// within this window of the previous delete OR of the row the user deleted
// actually leaving the list. The second clock matters: the reflow only happens
// once the delete and the refetch have both round-tripped (~370ms on a local
// stack), so a window counted from the first tap alone has mostly expired by
// the time the row moves. Rows that disappear for any other reason (an SSE
// refetch from another device, switching day) never arm the guard.
export const DELETE_REPEAT_GUARD_MS = 400;

interface Props {
  entries: Entry[];
  /** The day the list shows. A change means a different list, not a reflow. */
  date?: string;
  canEdit: boolean;
  enabledMacros: string[];
  caloriesEnabled: boolean;
  autoCalcCalories: boolean;
  /** id of the list's heading; focus lands there when the last entry is deleted. */
  headingId?: string;
}

export default function EntryList({ entries, date, canEdit, enabledMacros, caloriesEnabled, autoCalcCalories, headingId }: Props) {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const listRef = useRef<HTMLDivElement>(null);
  // Polite live region for inline-edit saves (rendered below).
  const [announcement, setAnnouncement] = useState('');
  const announceTimer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => () => clearTimeout(announceTimer.current), []);
  const announce = (msg: string) => {
    clearTimeout(announceTimer.current);
    setAnnouncement(msg);
    // Cleared again so that saving the same field twice is announced twice.
    announceTimer.current = setTimeout(() => setAnnouncement(''), SAVED_FEEDBACK_MS);
  };
  const lastDeleteAt = useRef(Number.NEGATIVE_INFINITY);
  const lastReflowAt = useRef(Number.NEGATIVE_INFINITY);
  // Ids this list's own delete buttons removed and that are still rendered.
  const pendingDeletes = useRef<Set<number>>(new Set());
  const shownDate = useRef(date);
  useLayoutEffect(() => {
    // Switching day swaps the whole list: a pending id vanishing then is not
    // the deleted row reflowing out from under the pointer.
    if (date !== shownDate.current) {
      shownDate.current = date;
      pendingDeletes.current.clear();
      return;
    }
    if (pendingDeletes.current.size === 0) return;
    const ids = new Set(entries.map((e) => e.id));
    for (const id of pendingDeletes.current) {
      if (!ids.has(id)) {
        pendingDeletes.current.delete(id);
        lastReflowAt.current = Date.now();
      }
    }
  }, [entries, date]);
  const claimDelete = (id: number) => {
    const now = Date.now();
    // Already being deleted: a second DELETE could only 404.
    if (pendingDeletes.current.has(id)) return false;
    if (now - lastDeleteAt.current < DELETE_REPEAT_GUARD_MS) return false;
    if (now - lastReflowAt.current < DELETE_REPEAT_GUARD_MS) return false;
    lastDeleteAt.current = now;
    pendingDeletes.current.add(id);
    return true;
  };
  // A failed delete leaves its row in place, so it must not arm the guard later.
  const forgetDelete = (id: number) => {
    pendingDeletes.current.delete(id);
  };

  // The deleted row's menu trigger is about to unmount, which would drop focus to
  // <body> and send keyboard and screen-reader users back to the top of the
  // page. Move it to the next row's actions menu, else the previous row,
  // else (the list is now empty) the list heading. Only when focus is still on
  // the row that was deleted — the request can take long enough for the user to
  // have moved on.
  const handleDeleted = (row: HTMLElement) => {
    const active = document.activeElement;
    // Still in the row's own menu (it is closing) counts as on the row.
    const inMenu = !!active?.closest('[data-slot="dropdown-menu-content"]');
    if (active && active !== document.body && !row.contains(active) && !inMenu) return;
    const buttons = Array.from(listRef.current?.querySelectorAll<HTMLElement>('[data-entry-actions]') ?? []);
    const i = buttons.findIndex((b) => row.contains(b));
    const target = buttons[i + 1] ?? buttons[i - 1] ?? (headingId ? document.getElementById(headingId) : null);
    target?.focus();
    // Focus lands on the next row's menu only when the request
    // returns. On a slow server that is long after the press, so the double
    // press guard below has expired by then: count the focus move as a reflow.
    if (target) lastReflowAt.current = Date.now();
  };

  return (
    <>
      {/* Always the first child of the same fragment, so React keeps this one
          node mounted when the list empties or fills: a live region that
          appears together with its text is often not announced at all. */}
      <p className="sr-only" aria-live="polite">{announcement}</p>
      {entries.length === 0 ? (
        <p className="py-4 text-center text-sm text-muted-foreground">{t('entries.emptyList')}</p>
      ) : (
        <div ref={listRef} className="flex flex-col divide-y">
          {entries.map((entry) => (
            <EntryRow
              key={entry.id}
              entry={entry}
              canEdit={canEdit}
              enabledMacros={enabledMacros}
              caloriesEnabled={caloriesEnabled}
              autoCalcCalories={autoCalcCalories}
              onUpdate={() => {
                // See Dashboard.tsx: the SSE echo only reaches this tab when the
                // write hit the instance holding its stream, so refresh locally too.
                queryClient.invalidateQueries({ queryKey: ['dashboard'] });
                queryClient.invalidateQueries({ queryKey: ['day-entries'] });
              }}
              claimDelete={claimDelete}
              forgetDelete={forgetDelete}
              onSaveAsFood={() => {
                queryClient.invalidateQueries({ queryKey: ['savedFoods'] });
              }}
              onDeleted={handleDeleted}
              onSaved={announce}
            />
          ))}
        </div>
      )}
    </>
  );
}

const SAVED_FEEDBACK_MS = 2000;

/** A macro on the entry row: a pill on `muted`, 44px high below lg (36px from lg). */
const MACRO_CHIP = 'inline-flex min-h-11 min-w-11 items-center justify-center gap-1.5 rounded-full bg-muted px-3 lg:min-h-9';

function EntryRow({ entry, canEdit, enabledMacros, caloriesEnabled, autoCalcCalories, claimDelete, forgetDelete, onUpdate, onSaveAsFood, onDeleted, onSaved }: {
  entry: Entry;
  claimDelete: (id: number) => boolean;
  forgetDelete: (id: number) => void;
  canEdit: boolean;
  enabledMacros: string[];
  caloriesEnabled: boolean;
  autoCalcCalories: boolean;
  onUpdate: () => void;
  onSaveAsFood: () => void;
  onDeleted: (row: HTMLElement) => void;
  onSaved: (announcement: string) => void;
}) {
  const { t, i18n } = useTranslation('dashboard');
  const lang = i18n.resolvedLanguage || i18n.language || 'en';
  const [editing, setEditing] = useState<string | null>(null);
  const [editValue, setEditValue] = useState('');
  const [editError, setEditError] = useState<FieldError | null>(null);
  const editErrorId = `entry-${entry.id}-edit-error`;
  const [savingFood, setSavingFood] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [justSaved, setJustSaved] = useState(false);
  // Delete picked from the menu: the row handles focus itself (handleDeleted),
  // so the menu must not hand it back to this row's trigger afterwards.
  const pendingDeleteFocus = useRef(false);
  const addToast = useToastStore((s) => s.addToast);
  const rowRef = useRef<HTMLDivElement>(null);
  const savedTimer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => () => clearTimeout(savedTimer.current), []);
  // Field whose display control should get focus back once its input is gone.
  // Set only when the edit is ended from the keyboard (Enter/Escape); a blur
  // means focus already went somewhere the user chose.
  const refocusField = useRef<string | null>(null);
  useEffect(() => {
    if (editing !== null || !refocusField.current) return;
    rowRef.current?.querySelector<HTMLElement>(`[data-edit-field="${refocusField.current}"]`)?.focus();
    refocusField.current = null;
  }, [editing]);

  const entryName = entry.name || t('entries.unnamedEntryFallback');
  const fieldLabel = (field: string) =>
    field === 'name' ? t('entries.nameFieldLabel')
      : field === 'amount' ? t('entries.caloriesLabel')
        : MACRO_LABELS[field as keyof typeof MACRO_LABELS]?.label || field;
  const editAriaLabel = (field: string) => t('entries.editFieldAriaLabel', { field: fieldLabel(field), name: entryName });

  const handleSaveAsFood = async () => {
    if (savingFood) return;
    setSavingFood(true);
    try {
      await saveEntryAsFood(entry.id);
      onSaveAsFood();
      addToast('success', t('entries.toastSavedAsQuickAdd', { name: entry.name || t('entries.unnamedEntryFallback') }));
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('entries.toastSaveFailed'));
    }
    setSavingFood(false);
  };

  const handleEdit = (field: string, currentValue: string | number | null) => {
    if (!canEdit) return;
    setEditing(field);
    setEditValue(String(currentValue ?? ''));
    setEditError(null);
  };

  const handleEditChange = (v: string) => {
    setEditValue(v);
    setEditError(null);
  };

  const handleSave = async () => {
    if (!editing) return;
    const field = editing;

    // A blur with nothing changed closes the editor and writes nothing: the
    // PATCH would overwrite a change made meanwhile on another device, and
    // "Saved" would announce a save that did not happen.
    const close = () => setEditing((cur) => (cur === field ? null : cur));

    const data: Record<string, unknown> = {};
    if (editing === 'name') {
      if (editValue.trim() === (entry.name ?? '').trim()) {
        close();
        return;
      }
      data.name = editValue;
    } else {
      // Evaluated here, with the active language's separators, and sent as a
      // number: the raw string reached the server's parser, which reads
      // English separators, so German "12,5" kcal was stored as 125.
      const parsed = parseInlineEdit(editing === 'amount' ? 'calories' : 'macro', editValue, lang);
      if (!parsed.ok) {
        setEditError(parsed);
        // The input stays open for a fix; a later blur-save must not pull
        // focus back to the pill the way a keyboard-ended edit does.
        refocusField.current = null;
        return;
      }
      // 0 clears the value, as an empty field does.
      const value = parsed.value === 0 ? null : parsed.value;
      const current = editing === 'amount' ? entry.amount : entry.macros?.[editing];
      if (value === (current || null)) {
        close();
        return;
      }
      // ...but not the last one: an entry with no calories and no macro is
      // what Add food refuses, and an inline edit used to store it (WEB-21).
      const after = { amount: entry.amount || null, ...Object.fromEntries(Object.entries(entry.macros ?? {}).map(([k, v]) => [k, v || null])) } as Record<string, number | null>;
      after[editing] = value;
      if (Object.values(after).every((v) => v == null)) {
        setEditError({ ok: false, error: 'empty', min: 0, max: 0 });
        refocusField.current = null;
        return;
      }
      data[editing === 'amount' ? 'amount' : `${editing}_g`] = value;
    }

    try {
      await updateEntry(entry.id, data);
      onUpdate();
      // Adding an entry confirms with a toast; an inline edit used to save in
      // silence. A brief check next to the time, plus a polite announcement.
      clearTimeout(savedTimer.current);
      setJustSaved(true);
      savedTimer.current = setTimeout(() => setJustSaved(false), SAVED_FEEDBACK_MS);
      onSaved(t('entries.savedAnnouncement', { field: fieldLabel(editing), name: entryName }));
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('entries.toastUpdateFailed'));
    }
    // Close only the field this save was for: the user may have moved on to
    // another pill while it was in flight, and that edit stays open.
    close();
  };

  const handleDelete = async () => {
    if (deleting || !claimDelete(entry.id)) return;
    setDeleting(true);
    // Taken at click time: the toast follows the delete clicked last, not the
    // one whose response happened to arrive last.
    const seq = nextToastSeq();
    const account = toastAccount();
    // Snapshot the entry so an accidental delete can be undone. The recreated
    // entry gets a new id (the server has no soft-delete) — an acceptable
    // trade-off, matching the saved-foods Undo pattern. The delete response's
    // `restore` body replaces this snapshot when present: it carries the
    // logged time and macros hidden from this list, which the snapshot lacks.
    let snapshot: Parameters<typeof createEntry>[0] = { entry_date: entry.date };
    if (entry.name) snapshot.entry_name = entry.name;
    if (entry.amount) snapshot.amount = entry.amount;
    if (entry.macros) {
      const m = entry.macros;
      if (m.protein != null) snapshot.protein_g = m.protein;
      if (m.carbs != null) snapshot.carbs_g = m.carbs;
      if (m.fat != null) snapshot.fat_g = m.fat;
      if (m.fiber != null) snapshot.fiber_g = m.fiber;
      if (m.sugar != null) snapshot.sugar_g = m.sugar;
    }

    try {
      const res = await deleteEntry(entry.id);
      if (res?.restore) snapshot = res.restore;
      if (rowRef.current) onDeleted(rowRef.current);
      onUpdate();
      addToast('success', t('entries.toastDeleted'), {
        label: t('entries.undoLabel'),
        onClick: async () => {
          try {
            await createEntry(snapshot);
            onUpdate();
          } catch (err) {
            addToast('error', err instanceof Error ? err.message : t('entries.toastRestoreFailed'));
          }
        },
      }, { replaceKey: 'entry-delete', seq, account });
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        // Already gone (deleted from another device, or an earlier request of
        // ours got there first): the outcome the user asked for, so refresh
        // instead of reporting a failure. No Undo — this tap deleted nothing.
        // The row is about to leave the list all the same, so move focus.
        if (rowRef.current) onDeleted(rowRef.current);
        onUpdate();
      } else {
        forgetDelete(entry.id);
        addToast('error', err instanceof Error ? err.message : t('entries.toastDeleteFailed'));
      }
    } finally {
      setDeleting(false);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter') {
      // An unchanged value closes the editor within this keydown and focus
      // lands on the pill; without this the same key press would then
      // activate the pill and reopen the editor.
      e.preventDefault();
      refocusField.current = editing;
      handleSave();
    }
    if (e.key === 'Escape') {
      refocusField.current = editing;
      setEditing(null);
      setEditError(null);
    }
  };


  const caloriesLabel = t('entries.caloriesLabel');
  // Under auto-calc the server computes the calories of an entry with protein,
  // carbs or fat and refuses a hand-set value; an entry without them keeps the
  // calories it was given, and those can be corrected (the server's
  // hasEnergyMacros: zeros count as none, fiber and sugar do not count).
  const kcalComputed = autoCalcCalories && computeCaloriesFromMacros(
    entry.macros?.protein ?? 0, entry.macros?.carbs ?? 0, entry.macros?.fat ?? 0,
  ) !== null;
  const kcalEditable = canEdit && !kcalComputed;
  // Every enabled macro, filled or not: an empty one is a faint "–" that is
  // itself the way to fill it in, so the row needs no separate Edit mode.
  const shownMacros = enabledMacros;
  const blockRepeat = (e: React.KeyboardEvent) => {
    // A held Enter that ended an edit keeps auto-repeating on the control focus
    // returns to, and each repeat would reopen the editor and save again.
    if (e.repeat && (e.key === 'Enter' || e.key === ' ')) e.preventDefault();
  };

  return (
    <div ref={rowRef} data-entry-row="" className="py-2.5">
      <div className="flex min-h-11 items-center gap-2 lg:min-h-9">
        {/* Typography lives on the wrapper so the edit input inherits it and the text doesn't jump. */}
        <span className="-ml-2 min-w-0 flex-1 text-base font-medium">
          {editing === 'name' ? (
            <InlineEditInput className="w-full px-2 py-0.5" value={editValue} onChange={(e) => setEditValue(e.target.value)} onBlur={handleSave} onKeyDown={handleKeyDown} aria-label={editAriaLabel('name')} autoFocus />
          ) : (
            <button
              type="button"
              className={cn(
                // 30px tall, the same box as the inline editor; the ::after
                // takes the hit area to 44px below lg. Truncation sits on the
                // inner span: overflow on the button would clip the ::after.
                'relative flex w-full min-w-0 rounded-md border border-transparent px-2 py-0.5 text-left outline-none after:absolute after:inset-x-0 after:-inset-y-2 focus-visible:ring-[3px] focus-visible:ring-ring/50 lg:after:hidden',
                canEdit ? 'cursor-pointer hover:bg-accent' : 'cursor-default',
                !entry.name && 'text-muted-foreground',
              )}
              onClick={() => handleEdit('name', entry.name)}
              onKeyDown={blockRepeat}
              disabled={!canEdit}
              data-edit-field="name"
            >
              <span className="truncate">{entry.name || t('entryRow.untitled')}</span>
            </button>
          )}
        </span>
        {justSaved && (
          // Visual only: the list's live region carries the announcement.
          <span className="inline-flex shrink-0 items-center gap-0.5 text-xs font-medium" aria-hidden="true" data-testid="entry-saved">
            <Check className="size-3" />
            {t('entries.savedLabel')}
          </span>
        )}
        <span data-testid="entry-time" className="shrink-0 text-sm text-muted-foreground tabular-nums">{entry.time}</span>
        {caloriesEnabled && (
          editing === 'amount' ? (
            // Same box as the button below (padding, 1px border, type), so the
            // value turns into an input without moving anything but the ring.
            <span
              data-kcal=""
              className={cn(
                'inline-flex shrink-0 items-baseline rounded-md border px-1.5 py-0.5 text-base font-semibold tabular-nums',
                editError ? 'border-destructive' : 'border-ring',
              )}
            >
              <input
                className="min-w-0 border-0 bg-transparent p-0 text-right outline-none [font:inherit] [letter-spacing:inherit]"
                style={{ width: `${Math.max(1, editValue.length)}ch` }}
                value={editValue}
                onChange={(e) => handleEditChange(e.target.value)}
                onBlur={handleSave}
                onKeyDown={handleKeyDown}
                inputMode="tel"
                autoFocus
                aria-invalid={editError ? true : undefined}
                aria-describedby={editError ? editErrorId : undefined}
                aria-label={editAriaLabel('amount')}
              />
              <span className="ml-1 text-xs font-normal text-muted-foreground">kcal</span>
            </span>
          ) : (
            <button
              type="button"
              data-testid="entry-kcal"
              data-kcal=""
              data-edit-field="amount"
              // A saved entry always counts what it holds: a macros-only entry
              // (auto-calc off) adds 0 kcal to the ring, so it says 0 here too,
              // not a "–" that reads as unsaved or still loading.
              aria-label={`${caloriesLabel} ${entry.amount ?? 0} kcal`}
              disabled={!kcalEditable}
              onClick={() => kcalEditable && handleEdit('amount', entry.amount)}
              onKeyDown={blockRepeat}
              className={cn(
                'relative inline-flex shrink-0 items-baseline rounded-md border border-transparent px-1.5 py-0.5 text-base font-semibold tabular-nums outline-none after:absolute after:inset-x-0 after:-inset-y-2 focus-visible:ring-[3px] focus-visible:ring-ring/50 lg:after:hidden',
                kcalEditable ? 'cursor-pointer hover:bg-accent' : 'cursor-default',
              )}
            >
              <span data-value="">{entry.amount ?? 0}</span>{' '}
              <span className="ml-1 text-xs font-normal text-muted-foreground">kcal</span>
            </button>
          )
        )}
        {canEdit && (
          <DropdownMenu modal={false}>
            <DropdownMenuTrigger asChild>
              <Button
                variant="ghost"
                size="icon"
                className="-mr-2 shrink-0"
                aria-label={t('entryRow.actions')}
                data-entry-actions=""
                onKeyDown={blockRepeat}
              >
                <MoreHorizontal />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent
              align="end"
              // Above the toaster: an "Entry tracked" or Undo toast sits low on
              // a phone, right where this menu's Delete lands. The open menu is
              // what the user is acting on, so it covers the toast until it
              // closes; the toast (and its Undo) is still there afterwards.
              className={ABOVE_TOASTS}
              onCloseAutoFocus={(e) => {
                if (pendingDeleteFocus.current) {
                  pendingDeleteFocus.current = false;
                  e.preventDefault();
                  // Unless the delete already moved focus on, stay on this row's trigger.
                  const active = document.activeElement;
                  if (!active || active === document.body || active.closest('[data-slot="dropdown-menu-content"]')) {
                    rowRef.current?.querySelector<HTMLElement>('[data-entry-actions]')?.focus();
                  }
                }
              }}
            >
              {entry.name && (
                <DropdownMenuItem className="min-h-11 lg:min-h-8" disabled={savingFood} onSelect={handleSaveAsFood}>
                  <Bookmark aria-hidden="true" />
                  {t('entries.saveAsQuickAddLabel')}
                </DropdownMenuItem>
              )}
              {/* Nothing to separate Delete from on a nameless entry. */}
              {entry.name && <DropdownMenuSeparator />}
              <DropdownMenuItem
                variant="destructive"
                className="min-h-11 lg:min-h-8"
                disabled={deleting}
                onSelect={() => {
                  pendingDeleteFocus.current = true;
                  void handleDelete();
                }}
                data-entry-delete=""
              >
                <Trash2 aria-hidden="true" />
                {t('entries.deleteEntryAriaLabel')}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        )}
      </div>

      {shownMacros.length > 0 && (
        // Body-size chips (text-base, as the name), each its own 44px target below
        // lg. Wider than the row, they wrap whole; nothing is truncated.
        <div data-entry-macros="" className="mt-1 flex flex-wrap items-center gap-1.5 text-base tabular-nums">
          {shownMacros.map((key) => {
            const val = entry.macros?.[key] ?? null;
            const label = MACRO_LABELS[key as keyof typeof MACRO_LABELS]?.label || key;
            const short = MACRO_LABELS[key as keyof typeof MACRO_LABELS]?.short || key;
            const letter = <span aria-hidden="true" className={cn('font-semibold', MACRO_TEXT[key])}>{short}</span>;
            const value = val != null
              ? <span className="text-foreground">{val}</span>
              : <span className="text-muted-foreground" data-empty="">–</span>;
            if (editing === key) {
              return (
                <span key={key} className={cn(MACRO_CHIP, 'pr-1.5')}>
                  {letter}
                  <InlineEditInput
                    className="w-[6ch] bg-background px-1 py-0 aria-invalid:border-destructive"
                    value={editValue}
                    onChange={(e) => handleEditChange(e.target.value)}
                    onBlur={handleSave}
                    onKeyDown={handleKeyDown}
                    inputMode="tel"
                    autoFocus
                    aria-invalid={editError ? true : undefined}
                    aria-describedby={editError ? editErrorId : undefined}
                    aria-label={editAriaLabel(key)}
                  />
                </span>
              );
            }
            if (!canEdit) {
              // A linked account's row: read-only, so not a control at all.
              return (
                <span key={key} data-testid={`entry-row-macro-${key}`} className={MACRO_CHIP}>
                  {letter}
                  <span className="sr-only">{label}</span>
                  {' '}{value}
                </span>
              );
            }
            return (
              <button
                key={key}
                type="button"
                data-testid={`entry-row-macro-${key}`}
                data-edit-field={key}
                onClick={() => handleEdit(key, val)}
                onKeyDown={blockRepeat}
                className={cn(MACRO_CHIP, 'cursor-pointer outline-none hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50')}
              >
                {letter}
                {/* The name comes from the content, not an aria-label (which axe's
                    label-content-name-mismatch flags): an empty macro reads "Add
                    Carbs", its dash hidden; a filled one "Protein 30". */}
                {val == null ? (
                  <>
                    <span className="sr-only">{t('entries.addMacroAriaLabel', { macro: label })}</span>
                    <span aria-hidden="true" className="text-muted-foreground" data-empty="">–</span>
                  </>
                ) : (
                  <>
                    <span className="sr-only">{label}</span>
                    {' '}{value}
                  </>
                )}
              </button>
            );
          })}
        </div>
      )}
      {editError && (
        <p id={editErrorId} className="pt-1 text-xs text-destructive">
          {entryFieldErrorText(t, editError)}
        </p>
      )}
    </div>
  );
}
