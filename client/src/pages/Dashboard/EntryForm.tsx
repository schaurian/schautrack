import { useState, useCallback, useEffect, useImperativeHandle, useRef, type Ref } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import { Bookmark } from 'lucide-react';
import { createEntry } from '@/api/entries';
import { createSavedFood } from '@/api/savedFoods';
import { MACRO_LABELS, computeCaloriesFromMacros } from '@/lib/macros';
import { MAX_ENTRY_CALORIES, entryFieldErrorText, expressionPreview, validateEntryField, type FieldError } from '@/lib/entryValidation';
import { ApiError } from '@/api/client';
import { DateInput } from '@/components/app/DateInput';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { LoadingButton } from '@/components/app/LoadingButton';
import { QuantityStepper } from '@/components/ui/QuantityStepper';
import { useToastStore } from '@/stores/toastStore';
import { cn } from '@/lib/utils';

/** What a barcode lookup or an AI estimate hands to the form. */
export type ScanResult = { calories: number; name: string; macros?: Record<string, number> };

export interface EntryFormHandle {
  /** Fills the fields from a scan or photo result (name, calories, enabled macros). */
  applyResult: (result: Partial<ScanResult>) => void;
}

interface Props {
  selectedDate: string;
  caloriesEnabled: boolean;
  autoCalcCalories: boolean;
  enabledMacros: string[];
  onSubmit: () => void;
  /** The latest day the Date field offers (the account's today): no logging ahead. */
  maxDate?: string;
  /** Told the form's day whenever it changes, so Add food's saved-food chips log to it too. */
  onDateChange?: (date: string) => void;
  /** Add food fills the form from its scan and photo views through this. */
  ref?: Ref<EntryFormHandle>;
}

// A server rejection names the field and its bounds only in its message
// (internal/handler/entries_crud.go). Parsed so a mismatch with the client-side
// rules still lands on the fields that are actually out of the server's range;
// anything else stays a toast.
const SERVER_RANGE = /^(Calories|Macro values) must be between (-?\d+) and (-?\d+)/;
const SERVER_COMPUTED = /^Calories computed from macros exceed the maximum of (\d+)/;

// `computed`: the auto-calculated calories (from protein/carbs/fat) are over
// the limit — the field is read-only, so the message says why, not what to type.
type FormError = FieldError & { computed?: boolean };

const emptyError: FormError = { ok: false, error: 'empty', min: 0, max: MAX_ENTRY_CALORIES };

/** Calories or any macro that is not 0: something to log. */
export function hasContent(totals: Record<string, number>): boolean {
  return Object.values(totals).some((v) => v !== 0);
}
type FormErrors = Record<string, FormError>;

export default function EntryForm({ selectedDate, caloriesEnabled, autoCalcCalories, enabledMacros, onSubmit, maxDate, onDateChange, ref }: Props) {
  const { t, i18n } = useTranslation('dashboard');
  const [name, setName] = useState('');
  const [amount, setAmount] = useState('');
  const [macros, setMacros] = useState<Record<string, string>>({});
  const [quantity, setQuantity] = useState(1);
  const [loading, setLoading] = useState(false);
  const [date, setDate] = useState(selectedDate);
  const [savingFood, setSavingFood] = useState(false);
  const [errors, setErrors] = useState<FormErrors>({});
  const fieldRefs = useRef<Record<string, HTMLInputElement | null>>({});
  const queryClient = useQueryClient();
  const addToast = useToastStore((s) => s.addToast);

  // Follow the dashboard's day (a dot click, the midnight rollover) until the
  // user picks a date in this form themselves — after that their choice wins,
  // so a rollover while the sheet is open cannot silently re-date the entry.
  const dateTouched = useRef(false);
  useEffect(() => {
    if (!dateTouched.current) setDate(selectedDate);
  }, [selectedDate]);
  // The day this form logs to: never past maxDate. The field itself is pulled
  // back on blur, not while typing — a native date field passes through
  // in-between days as it is typed, and clamping one of those would rewrite it.
  const entryDate = maxDate && date > maxDate ? maxDate : date;
  useEffect(() => {
    onDateChange?.(entryDate);
  }, [entryDate, onDateChange]);

  const lang = i18n.resolvedLanguage || i18n.language || 'en';
  const qty = Math.max(1, Math.trunc(quantity));

  // Same evaluation the submit uses, so "2*15" protein feeds 30 g into the
  // auto-calculated calories rather than parseInt's 2.
  const safeParseMacro = (val: string | undefined): number => {
    const r = validateEntryField('macro', val, { lang });
    return r.ok && r.total !== null ? r.total : 0;
  };

  const computedCalories = autoCalcCalories
    ? computeCaloriesFromMacros(
        safeParseMacro(macros.protein),
        safeParseMacro(macros.carbs),
        safeParseMacro(macros.fat)
      )
    : null;

  const clearError = useCallback((field: string) => {
    setErrors((prev) => {
      if (!(field in prev)) return prev;
      const next = { ...prev };
      delete next[field];
      return next;
    });
  }, []);

  const handleMacroChange = useCallback((key: string, value: string) => {
    setMacros((prev) => ({ ...prev, [key]: value }));
    clearError(key);
    // A computed-calories error is about these macros, so editing one clears
    // it; an error on typed calories is left for the calories field.
    setErrors((prev) => {
      if (!prev.calories?.computed) return prev;
      const next = { ...prev };
      delete next.calories;
      return next;
    });
  }, [clearError]);

  // Field order matches the DOM, so the first entry is the field to focus.
  const fieldOrder = [...(caloriesEnabled ? ['calories'] : []), ...enabledMacros];

  // Validates every field for quantity `q` and returns the errors plus the
  // totals that would be sent (value × q, rounded).
  const validateAll = (q: number) => {
    const found: FormErrors = {};
    const totals: Record<string, number> = {};
    if (amount && !autoCalcCalories) {
      const r = validateEntryField('calories', amount, { qty: q, lang });
      if (!r.ok) found.calories = r;
      else if (r.total !== null) totals.calories = r.total;
    }
    for (const key of enabledMacros) {
      const r = validateEntryField('macro', macros[key], { qty: q, lang });
      if (!r.ok) found[key] = r;
      else if (r.total !== null) totals[key] = r.total;
    }
    // The server computes calories from the macros it receives and rejects
    // the entry when that exceeds the calorie limit; check the same sum.
    if (autoCalcCalories && Object.keys(found).length === 0) {
      const c = computeCaloriesFromMacros(totals.protein ?? 0, totals.carbs ?? 0, totals.fat ?? 0);
      if (c !== null && c > MAX_ENTRY_CALORIES) {
        found.calories = { ok: false, error: 'range', min: -MAX_ENTRY_CALORIES, max: MAX_ENTRY_CALORIES, computed: true };
      }
    }
    return { found, totals };
  };

  const showErrors = (next: FormErrors) => {
    setErrors(next);
    const first = fieldOrder.find((f) => f in next);
    if (first) fieldRefs.current[first]?.focus();
  };

  // A quantity change moves every total, so a range error shown for the old
  // quantity may no longer hold (or may now hold for a different reason).
  // Re-check only the fields already marked; new errors wait for a submit.
  //
  // Each field is re-checked against the bounds its own error carries, so an
  // error set from a server rejection's tighter bounds is not judged by the
  // looser client defaults and silently dropped.
  const recheck = (key: string, err: FormError, q: number): FormError | null => {
    if (err.computed) {
      const { totals } = validateAll(q);
      const c = computeCaloriesFromMacros(totals.protein ?? 0, totals.carbs ?? 0, totals.fat ?? 0);
      return c !== null && c > err.max ? { ...err } : null;
    }
    const r = key === 'calories'
      ? validateEntryField('calories', amount, { qty: q, lang, min: err.min, max: err.max })
      : validateEntryField('macro', macros[key], { qty: q, lang, min: err.min, max: err.max });
    return r.ok ? null : r;
  };

  const handleQuantityChange = (next: number) => {
    setQuantity(next);
    const q = Math.max(1, Math.trunc(next));
    setErrors((prev) => {
      if (Object.keys(prev).length === 0) return prev;
      const kept: FormErrors = {};
      for (const [k, err] of Object.entries(prev)) {
        const r = recheck(k, err, q);
        if (r) kept[k] = r;
      }
      return kept;
    });
  };

  // Maps a server rejection onto the fields it is about, using the bounds the
  // message names. Null when no field can be blamed — the caller toasts.
  const fieldErrorsFromServer = (msg: string): FormErrors | null => {
    const computed = SERVER_COMPUTED.exec(msg);
    if (computed) {
      if (!caloriesEnabled) return null;
      const max = Number(computed[1]);
      return { calories: { ok: false, error: 'range', min: -max, max, computed: true } };
    }
    const range = SERVER_RANGE.exec(msg);
    if (!range) return null;
    const min = Number(range[2]);
    const max = Number(range[3]);
    const found: FormErrors = {};
    if (range[1] === 'Calories') {
      if (caloriesEnabled && !autoCalcCalories) {
        const r = validateEntryField('calories', amount, { qty, lang, min, max });
        if (!r.ok) found.calories = r;
      }
    } else {
      for (const key of enabledMacros) {
        const r = validateEntryField('macro', macros[key], { qty, lang, min, max });
        if (!r.ok) found[key] = r;
      }
    }
    return Object.keys(found).length > 0 ? found : null;
  };

  const errorText = (err: FormError) => entryFieldErrorText(t, err, qty);

  // The "= 300" preview and the inline error, both wired to the input via
  // aria-describedby so a screen reader reads them with the field. The
  // preview sits inside the input's right edge rather than on a line below,
  // so it appearing and disappearing while typing moves nothing.
  const fieldProps = (field: string, inputId: string, raw: string | undefined, unit: string) => {
    const err = errors[field];
    const preview = err ? null : expressionPreview(raw, lang, qty);
    const errorId = `${inputId}-error`;
    const previewId = `${inputId}-preview`;
    // The unit always sits at the input's right edge (kcal / g, as in Settings
    // and the apps); a live "= n" preview takes its place and carries it.
    const suffix = preview !== null ? `= ${preview} ${unit}` : unit;
    return {
      inputProps: {
        id: inputId,
        'data-testid': inputId,
        ref: (el: HTMLInputElement | null) => { fieldRefs.current[field] = el; },
        'aria-invalid': err ? true : undefined,
        'aria-describedby': err ? errorId : preview !== null ? previewId : undefined,
        // Room for the suffix so typed text never runs under it.
        style: { paddingRight: `calc(1rem + ${suffix.length + 1}ch)` },
      },
      preview: (
        <span
          id={preview !== null ? previewId : undefined}
          data-testid={preview !== null ? previewId : `${inputId}-unit`}
          aria-hidden={preview === null ? true : undefined}
          className="pointer-events-none absolute inset-y-0 right-3 flex items-center text-xs tabular-nums text-muted-foreground"
        >
          {suffix}
        </span>
      ),
      error: err && (
        <p id={errorId} className="text-xs text-destructive">
          {errorText(err)}
        </p>
      ),
    };
  };

  const handleSubmit = async (e: React.SubmitEvent) => {
    e.preventDefault();

    const data: Parameters<typeof createEntry>[0] = { entry_date: entryDate };
    if (name.trim()) data.entry_name = name.trim();
    const { found, totals } = validateAll(qty);
    if (Object.keys(found).length > 0) {
      showErrors(found);
      return;
    }
    // One rule for create and inline edit: an entry needs calories or a macro
    // that is not 0 (the server refuses the rest with "Invalid entry data").
    if (!hasContent(totals)) {
      showErrors({ [fieldOrder[0] ?? 'calories']: emptyError });
      return;
    }
    if (totals.calories !== undefined) data.amount = totals.calories;
    for (const key of enabledMacros) {
      if (totals[key] !== undefined) (data as Record<string, unknown>)[`${key}_g`] = totals[key];
    }
    setErrors({});
    setLoading(true);

    try {
      await createEntry(data);
      setName('');
      setAmount('');
      setMacros({});
      setQuantity(1);
      onSubmit();
      addToast('success', t('entries.toastTracked'));
    } catch (err) {
      const mapped = err instanceof ApiError ? fieldErrorsFromServer(err.message) : null;
      if (mapped) showErrors(mapped);
      else addToast('error', err instanceof Error ? err.message : t('entries.toastTrackFailed'));
    }
    setLoading(false);
  };

  useImperativeHandle(ref, () => ({
    // A scan or photo describes one food, so it replaces the form whole. The
    // old truthy checks kept the previous food's calories under a 0 kcal
    // product (Coca-Cola Zero after Nutella logged 539 kcal, sweep WEB-3).
    applyResult: (result) => {
      setName(result.name ?? '');
      setAmount(result.calories != null ? String(result.calories) : '');
      const newMacros: Record<string, string> = {};
      for (const [key, val] of Object.entries(result.macros ?? {})) {
        if (enabledMacros.includes(key) && val != null) {
          newMacros[key] = String(val);
        }
      }
      setMacros(newMacros);
      setErrors({});
    },
  }), [enabledMacros]);

  // Whitespace is not input: "  " in kcal enabled Track and earned a generic server error.
  const hasInput = !!(amount.trim() || computedCalories || Object.values(macros).some((v) => v?.trim()));
  const canSaveAsFood = !!(name.trim() && hasInput);
  const showQtyPreview = quantity > 1 && enabledMacros.some((k) => macros[k]);

  const handleSaveAsFood = async () => {
    if (!canSaveAsFood || savingFood) return;
    // The same checks as Track, per one serving: an invalid value used to be
    // dropped from the payload and the food saved without it (sweep WEB-22).
    const { found, totals } = validateAll(1);
    if (totals.calories !== undefined && totals.calories < 0) {
      found.calories = { ok: false, error: 'range', min: 0, max: MAX_ENTRY_CALORIES };
    }
    if (Object.keys(found).length > 0) {
      showErrors(found);
      return;
    }
    setSavingFood(true);
    try {
      const payload: Parameters<typeof createSavedFood>[0] = { name: name.trim() };
      if (totals.calories !== undefined) {
        payload.amount = totals.calories;
      } else if (computedCalories) {
        payload.amount = computedCalories;
      }
      for (const key of enabledMacros) {
        if (totals[key] !== undefined) {
          (payload as Record<string, unknown>)[`${key}_g`] = totals[key];
        }
      }
      await createSavedFood(payload);
      queryClient.invalidateQueries({ queryKey: ['savedFoods'] });
      addToast('success', t('entries.toastSavedFood', { name: name.trim() }));
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('entries.toastSaveFoodFailed'));
    }
    setSavingFood(false);
  };

  // Up to three macros share one row; four or five wrap onto a second.
  const macroCols = enabledMacros.length <= 1 ? 'grid-cols-1' : enabledMacros.length === 2 ? 'grid-cols-2' : 'grid-cols-3';

  return (
    // display: contents, so the form draws no box of its own: the sticky Track
    // row's containing block is then Add food's whole form view, not the form.
    // A sticky box cannot leave its containing block, so with the form as that
    // block the Saved and Recent rows above it pushed Track below the fold.
    <form onSubmit={handleSubmit} className="contents" noValidate>
      <div className="flex flex-col gap-4">
        {/* Name + quantity */}
        <div className="flex items-end gap-3">
          <div className="flex min-w-0 flex-1 flex-col gap-1.5">
            <Label htmlFor="entry-name">{t('entries.nameFieldLabel')}</Label>
            <Input
              id="entry-name"
              type="text"
              aria-label={t('entries.foodNameAriaLabel')}
              data-autofocus
              autoComplete="off"
              placeholder={t('entries.foodNamePlaceholder')}
              value={name}
              onChange={(e) => setName(e.target.value)}
              onBlur={() => setName((n) => n.trim())}
              maxLength={120}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <span className="text-sm font-medium" aria-hidden="true">{t('entries.qtyLabel')}</span>
            <QuantityStepper value={quantity} onChange={handleQuantityChange} className="h-11 lg:h-9" />
          </div>
        </div>

        {/* Calories */}
        {caloriesEnabled && (() => {
          const f = fieldProps('calories', 'entry-calories', autoCalcCalories ? undefined : amount, 'kcal');
          return (
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="entry-calories">{t('entries.caloriesLabel')}</Label>
              <div className="relative">
                <Input
                  {...f.inputProps}
                  className={cn('tabular-nums', autoCalcCalories && 'cursor-not-allowed bg-muted text-muted-foreground')}
                  type="text"
                  inputMode="tel"
                  value={autoCalcCalories ? (computedCalories ?? '') : amount}
                  onChange={(e) => { setAmount(e.target.value); clearError('calories'); }}
                  readOnly={autoCalcCalories}
                />
                {f.preview}
              </div>
              {f.error}
            </div>
          );
        })()}

        {/* Macros */}
        {enabledMacros.length > 0 && (
          <div className={cn('grid gap-3', macroCols)}>
            {enabledMacros.map((key) => {
              const f = fieldProps(key, `entry-macro-${key}`, macros[key], 'g');
              return (
                <div key={key} className="flex min-w-0 flex-col gap-1.5">
                  <Label htmlFor={`entry-macro-${key}`}>
                    {MACRO_LABELS[key as keyof typeof MACRO_LABELS]?.label || key}
                  </Label>
                  <div className="relative">
                    <Input
                      {...f.inputProps}
                      className="tabular-nums"
                      type="text"
                      // "tel", like calories: the "numeric" keypad has no
                      // * + . or , so neither an expression nor a decimal
                      // could be typed on a phone.
                      inputMode="tel"
                      value={macros[key] || ''}
                      onChange={(e) => handleMacroChange(key, e.target.value)}
                    />
                    {f.preview}
                  </div>
                  {f.error}
                </div>
              );
            })}
          </div>
        )}

        {showQtyPreview && (
          <p className="-mt-2 text-xs tabular-nums text-muted-foreground">
            {t('entries.qtyMacrosPreview', { count: quantity })}
          </p>
        )}

        {/* Date + save as quick-add. The date stays a native input, always
            shown: typed dates are filled directly (entries, entry-form specs). */}
        <div className="flex flex-wrap items-end gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="entry-date">{t('addFood.date')}</Label>
            <DateInput
              id="entry-date"
              aria-label={t('entries.entryDateAriaLabel')}
              className="w-auto"
              value={date}
              max={maxDate}
              onChange={(e) => {
                dateTouched.current = true;
                setDate(e.target.value);
              }}
              // `max` limits the picker; a typed day past it is pulled back here.
              onBlur={() => setDate(entryDate)}
            />
          </div>
          <LoadingButton
            type="button"
            variant="outline"
            className="ml-auto"
            onClick={handleSaveAsFood}
            loading={savingFood}
            disabled={!canSaveAsFood}
            title={canSaveAsFood ? t('entries.saveAsTemplateTitle') : t('entries.addNameAndValuesFirstTitle')}
          >
            {!savingFood && <Bookmark aria-hidden="true" />}
            {t('entries.saveAsQuickAddLabel')}
          </LoadingButton>
        </div>
      </div>

      {/* Sticky Track row. Inside the form (not the dialog's footer slot) so
          it stays the form's own submit button and hides with the form when
          another view of Add food is showing. It sticks within the parent's
          flex column (see the form's display: contents above), so it stays on
          screen however tall the chip rows grow. Sticks at -1rem: a sticky box
          stops at the scroll container's padding, and the dialog body's 1rem
          bottom padding would otherwise let fields show through below it.
          mt-1 + the parent's gap-5 keep the old 1.5rem above it. */}
      <div className="sticky -bottom-4 z-10 -mx-4 -mb-4 mt-1 flex flex-col gap-2 border-t bg-background px-4 pt-3 pb-[calc(0.75rem+env(safe-area-inset-bottom))] md:-mx-6 md:px-6 md:pb-4">
        <LoadingButton
          type="submit"
          size="lg"
          className="w-full"
          loading={loading}
          disabled={!hasInput}
          aria-describedby={hasInput ? undefined : 'entry-track-hint'}
        >
          {t('entries.trackButton')}
        </LoadingButton>
        {!hasInput && (
          <p id="entry-track-hint" className="text-center text-sm text-muted-foreground">
            {t('addFood.trackHint')}
          </p>
        )}
      </div>
    </form>
  );
}
