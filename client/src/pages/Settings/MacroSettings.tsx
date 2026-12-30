import { useState, useCallback, useMemo, useId } from 'react';
import { useTranslation } from 'react-i18next';
import type { User } from '@/types';
import { saveMacros } from '@/api/settings';
import { MACRO_LABELS, resolveGoalMode } from '@/lib/macros';
import { cn } from '@/lib/utils';
import { useAutosave } from '@/hooks/useAutosave';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Separator } from '@/components/ui/separator';
import { Switch } from '@/components/ui/switch';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { SettingsCard } from './SettingsSection';

const MACRO_KEYS = ['protein', 'carbs', 'fat', 'fiber', 'sugar'];

// The server keeps a goal only when it is a whole number >= 0, and treats
// anything else as "no goal" (and clamps the threshold to 0..99) while still
// answering 200, so the client is the only place a typo can be caught before
// it silently deletes a goal. The upper bounds match what an entry may hold.
export const GOAL_MAX = { calories: 9999, macro: 999 } as const;
export const THRESHOLD_MAX = 99;

/** '' (no goal) or a whole number in 0..max. A bad typed value arrives as '' with badInput set. */
export function isValidWholeNumber(value: string, max: number): boolean {
  const v = value.trim();
  if (v === '') return true;
  if (!/^\d+$/.test(v)) return false;
  return Number(v) <= max;
}

interface Props {
  user: User;
  onSave: () => void;
}

/** A number input with its unit printed inside the right edge. */
function UnitInput({ unit, className, ...props }: React.ComponentProps<typeof Input> & { unit: string }) {
  return (
    <span className={cn('relative flex items-center', className)}>
      <Input type="number" inputMode="decimal" className="w-28 pr-11 tabular-nums" {...props} />
      <span aria-hidden="true" className="pointer-events-none absolute right-3 text-sm text-muted-foreground">{unit}</span>
    </span>
  );
}

/**
 * A goal of 0 means "no goal" everywhere (ring, week squares, the dashboard's
 * goal prompt), and an empty field is saved as 0. Show it as the empty field it
 * was, not as a "0 kcal" goal the user never set.
 */
function goalText(v: unknown): string {
  return v == null || Number(v) === 0 ? '' : String(v);
}

/** The form's values as the server last reported them. */
function formFromUser(user: User) {
  const macrosEnabled = user.macrosEnabled || {};
  const macroGoals = user.macroGoals || {};
  return {
    enabled: {
      calories: macrosEnabled.calories !== false,
      ...Object.fromEntries(MACRO_KEYS.map((k) => [k, macrosEnabled[k] === true])),
      auto_calc_calories: macrosEnabled.auto_calc_calories === true,
    } as Record<string, boolean>,
    goals: {
      calories: goalText(macroGoals.calories),
      ...Object.fromEntries(MACRO_KEYS.map((k) => [k, goalText(macroGoals[k])])),
    } as Record<string, string>,
    // The server's resolved mode (macroModes) first, then the raw stored one,
    // then the metric's default: a mode never saved shows, and saves, as its
    // default (protein and fiber targets) instead of an empty toggle.
    modes: Object.fromEntries(
      ['calories', ...MACRO_KEYS].map((k) => [k, resolveGoalMode(k, user.macroModes?.[k], macroGoals[`${k}_mode`])]),
    ) as Record<string, string>,
    threshold: String(user.goalThreshold ?? 10),
  };
}

/**
 * Takes a newer server value for every field the user has not changed here
 * (its local value still equals the old server value), and keeps every edit.
 * Returns `local` itself when nothing changes, so the refetch after the
 * form's own save does not look like an edit and autosave again.
 */
function rebaseFields<T>(local: Record<string, T>, oldBase: Record<string, T>, newBase: Record<string, T>): Record<string, T> {
  let out = local;
  for (const k of Object.keys(newBase)) {
    if (local[k] === oldBase[k] && local[k] !== newBase[k]) {
      if (out === local) out = { ...local };
      out[k] = newBase[k];
    }
  }
  return out;
}

export default function MacroSettings({ user, onSave }: Props) {
  const { t } = useTranslation('settings');
  const idBase = useId();

  const serverForm = formFromUser(user);
  const [enabled, setEnabled] = useState(serverForm.enabled);
  const [goals, setGoals] = useState(serverForm.goals);
  const [modes, setModes] = useState(serverForm.modes);
  const [threshold, setThreshold] = useState(serverForm.threshold);

  // The form is seeded once, but the server's values can change under it:
  // the Plan's "Apply as my calorie goal", or Settings mounted from a stale
  // cache that then refetches. The next autosave posts every field, so a
  // seed kept forever wrote the old goal back over the new one. Untouched
  // fields follow the server; edits in progress are kept.
  const [base, setBase] = useState(serverForm);
  if (JSON.stringify(base) !== JSON.stringify(serverForm)) {
    setBase(serverForm);
    setEnabled((prev) => rebaseFields(prev, base.enabled, serverForm.enabled));
    setGoals((prev) => rebaseFields(prev, base.goals, serverForm.goals));
    setModes((prev) => rebaseFields(prev, base.modes, serverForm.modes));
    setThreshold((prev) => (prev === base.threshold ? serverForm.threshold : prev));
  }
  // A number input reports text it cannot parse ("72,5" in an English UI, "1e")
  // as value '' plus validity.badInput, which would otherwise read as "cleared".
  const [badInput, setBadInput] = useState<Record<string, boolean>>({});

  const goalMax = (key: string) => (key === 'calories' ? GOAL_MAX.calories : GOAL_MAX.macro);
  const invalid: Record<string, boolean> = Object.fromEntries(
    ['calories', ...MACRO_KEYS].map((k) => [k, !!badInput[k] || !isValidWholeNumber(goals[k] ?? '', goalMax(k))]),
  );
  const thresholdInvalid = !!badInput.threshold || threshold.trim() === '' || !isValidWholeNumber(threshold, THRESHOLD_MAX);
  const allValid = !thresholdInvalid && !Object.values(invalid).some(Boolean);

  const canAutoCalc = enabled.calories && enabled.protein && enabled.carbs && enabled.fat;

  const data = useMemo(() => ({ enabled, goals, modes, threshold, canAutoCalc }), [enabled, goals, modes, threshold, canAutoCalc]);

  const saveFn = useCallback(async (d: typeof data) => {
    const payload: Record<string, string | boolean | number> = {
      calorie_goal: d.goals.calories || '0',
      calories_enabled: d.enabled.calories ? 'on' : '',
      calories_mode: d.modes.calories,
      auto_calc_calories: d.enabled.auto_calc_calories && d.canAutoCalc ? 'on' : '',
      goal_threshold: d.threshold,
    };
    for (const key of MACRO_KEYS) {
      payload[`${key}_enabled`] = d.enabled[key] ? 'on' : '';
      payload[`${key}_goal`] = d.goals[key] || '0';
      if (d.modes[key]) payload[`${key}_mode`] = d.modes[key];
    }
    await saveMacros(payload);
    onSave();
  }, [onSave]);

  // Nothing is saved while a field holds a value the server would drop or clamp.
  useAutosave(data, saveFn, { delay: 1000, enabled: allValid });

  const allKeys = ['calories', ...MACRO_KEYS];
  const helpId = `${idBase}-threshold-help`;

  return (
    <SettingsCard title={t('macro.heading')} data-testid="macro-settings-card">
      <div className="flex flex-col divide-y">
        {allKeys.map((key) => {
          const label = key === 'calories' ? t('macro.calories') : (MACRO_LABELS[key as keyof typeof MACRO_LABELS]?.label || key);
          const unit = key === 'calories' ? t('macro.unitKcal') : t('macro.unitGram');
          const isOn = enabled[key] || false;
          const switchId = `${idBase}-${key}`;

          return (
            <div key={key} data-testid={`macro-row-${key}`} className="flex flex-wrap items-center gap-x-3 gap-y-2 py-2 first:pt-0">
              <div className="flex min-h-11 flex-1 items-center gap-3">
                <Switch
                  id={switchId}
                  checked={isOn}
                  onCheckedChange={(v) => setEnabled({ ...enabled, [key]: v })}
                  aria-label={label}
                />
                <Label htmlFor={switchId} className={cn('min-h-11 flex-1 cursor-pointer text-base lg:text-sm', !isOn && 'text-muted-foreground')}>
                  {label}
                </Label>
              </div>
              <div className={cn('flex items-center gap-2', !isOn && 'opacity-50')}>
                <UnitInput
                  unit={unit}
                  min="0"
                  max={goalMax(key)}
                  step="1"
                  value={goals[key]}
                  onChange={(e) => {
                    setBadInput({ ...badInput, [key]: e.target.validity?.badInput ?? false });
                    setGoals({ ...goals, [key]: e.target.value });
                  }}
                  placeholder={t('macro.goalPlaceholder')}
                  aria-label={`${label} — ${t('macro.goalPlaceholder')}`}
                  aria-invalid={invalid[key] || undefined}
                  aria-describedby={invalid[key] ? `${idBase}-${key}-error` : undefined}
                  disabled={!isOn}
                />
                <ToggleGroup
                  type="single"
                  variant="outline"
                  value={modes[key]}
                  // Radix emits '' when the pressed item is pressed again; a mode, once set, stays set.
                  onValueChange={(v) => v && setModes({ ...modes, [key]: v })}
                  disabled={!isOn}
                  aria-label={label}
                  data-testid={`segmented-macro-mode-${key}`}
                >
                  <ToggleGroupItem value="limit" className="h-11 px-3 lg:h-9">{t('macro.modeLimit')}</ToggleGroupItem>
                  <ToggleGroupItem value="target" className="h-11 px-3 lg:h-9">{t('macro.modeTarget')}</ToggleGroupItem>
                </ToggleGroup>
              </div>
              {invalid[key] && (
                <p id={`${idBase}-${key}-error`} className="w-full text-sm text-destructive">
                  {t('macro.goalInvalid', { max: goalMax(key) })}
                </p>
              )}
            </div>
          );
        })}
      </div>

      {canAutoCalc && (
        <>
          <Separator />
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
            <Label htmlFor={`${idBase}-autocalc`} className="flex min-h-11 flex-1 cursor-pointer items-center gap-3 text-base lg:text-sm">
              <Switch
                id={`${idBase}-autocalc`}
                checked={enabled.auto_calc_calories}
                onCheckedChange={(v) => setEnabled({ ...enabled, auto_calc_calories: v })}
                aria-label={t('macro.autoCalculate')}
              />
              {t('macro.autoCalculate')}
            </Label>
            <span className="font-mono text-sm text-muted-foreground">{t('macro.autoCalcFormula')}</span>
          </div>
        </>
      )}

      <Separator />
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Label htmlFor={`${idBase}-threshold`} className="min-h-11 text-base lg:text-sm">{t('macro.threshold')}</Label>
          <UnitInput
            id={`${idBase}-threshold`}
            unit="%"
            min="0"
            max="99"
            step="1"
            value={threshold}
            onChange={(e) => {
              setBadInput({ ...badInput, threshold: e.target.validity?.badInput ?? false });
              setThreshold(e.target.value);
            }}
            aria-invalid={thresholdInvalid || undefined}
            aria-describedby={thresholdInvalid ? `${helpId} ${idBase}-threshold-error` : helpId}
          />
        </div>
        {thresholdInvalid && (
          <p id={`${idBase}-threshold-error`} className="text-sm text-destructive">
            {t('macro.thresholdInvalid', { max: THRESHOLD_MAX })}
          </p>
        )}
        <p id={helpId} className="text-sm text-muted-foreground">{t('macro.thresholdHelp')}</p>
      </div>
    </SettingsCard>
  );
}
