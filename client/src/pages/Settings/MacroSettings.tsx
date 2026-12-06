import { useState, useCallback, useMemo, useId } from 'react';
import { useTranslation } from 'react-i18next';
import type { User } from '@/types';
import { saveMacros } from '@/api/settings';
import { MACRO_LABELS } from '@/lib/macros';
import { cn } from '@/lib/utils';
import { useAutosave } from '@/hooks/useAutosave';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Separator } from '@/components/ui/separator';
import { Switch } from '@/components/ui/switch';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { SettingsCard } from './SettingsSection';

const MACRO_KEYS = ['protein', 'carbs', 'fat', 'fiber', 'sugar'];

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

export default function MacroSettings({ user, onSave }: Props) {
  const { t } = useTranslation('settings');
  const macrosEnabled = user.macrosEnabled || {};
  const macroGoals = user.macroGoals || {};
  const idBase = useId();

  const [enabled, setEnabled] = useState<Record<string, boolean>>({
    calories: macrosEnabled.calories !== false,
    ...Object.fromEntries(MACRO_KEYS.map((k) => [k, macrosEnabled[k] === true])),
    auto_calc_calories: macrosEnabled.auto_calc_calories === true,
  });
  const [goals, setGoals] = useState<Record<string, string>>({
    calories: macroGoals.calories != null ? String(macroGoals.calories) : '',
    ...Object.fromEntries(MACRO_KEYS.map((k) => [k, macroGoals[k] != null ? String(macroGoals[k]) : ''])),
  });
  const [modes, setModes] = useState<Record<string, string>>({
    calories: String(macroGoals.calories_mode || 'limit'),
    ...Object.fromEntries(MACRO_KEYS.map((k) => [k, macroGoals[`${k}_mode`] || ''])),
  });
  const [threshold, setThreshold] = useState(String(user.goalThreshold ?? 10));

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

  useAutosave(data, saveFn, { delay: 1000 });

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
                  value={goals[key]}
                  onChange={(e) => setGoals({ ...goals, [key]: e.target.value })}
                  placeholder={t('macro.goalPlaceholder')}
                  aria-label={`${label} — ${t('macro.goalPlaceholder')}`}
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
            value={threshold}
            onChange={(e) => setThreshold(e.target.value)}
            aria-describedby={helpId}
          />
        </div>
        <p id={helpId} className="text-sm text-muted-foreground">{t('macro.thresholdHelp')}</p>
      </div>
    </SettingsCard>
  );
}
