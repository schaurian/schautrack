import { useState, useMemo, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import type { PlanMetrics } from '@/types';
import { updateMetrics, clearMetrics } from '@/api/plan';
import { useToastStore } from '@/stores/toastStore';
import { Card } from '@/components/legacy/Card';
import { Button } from '@/components/legacy/Button';
import { useAutosave } from '@/hooks/useAutosave';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';

/** Radix Select disallows an item with value="" — map this sentinel back to ''. */
const NONE = '__none__';

const inputClass = 'w-full rounded-md border border-input bg-muted/50 px-2.5 py-2 text-sm text-foreground outline-none transition-colors focus:border-ring focus:ring-1 focus:ring-ring';

const ACTIVITY_LEVELS: { value: string; labelKey: string }[] = [
  { value: 'sedentary', labelKey: 'sedentary' },
  { value: 'light', labelKey: 'light' },
  { value: 'moderate', labelKey: 'moderate' },
  { value: 'active', labelKey: 'active' },
  { value: 'very_active', labelKey: 'veryActive' },
];

interface Props {
  metrics: PlanMetrics;
}

export default function MetricsForm({ metrics }: Props) {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const addToast = useToastStore((s) => s.addToast);
  const [open, setOpen] = useState(!metrics.complete);
  const [height, setHeight] = useState(metrics.heightCm != null ? String(metrics.heightCm) : '');
  const [birthYear, setBirthYear] = useState(metrics.birthYear != null ? String(metrics.birthYear) : '');
  const [sex, setSex] = useState(metrics.sex || '');
  const [activityLevel, setActivityLevel] = useState(metrics.activityLevel || '');
  const [saving, setSaving] = useState(false);

  // Autosaves like the goal below it and every settings card. Fields are
  // independent, so there is nothing to complete before a save is meaningful —
  // any value is stored on its own and the others stay untouched.
  const data = useMemo(
    () => ({ height, birthYear, sex, activityLevel }),
    [height, birthYear, sex, activityLevel],
  );

  const saveFn = useCallback(async (d: typeof data) => {
    await updateMetrics({
      height_cm: d.height ? Number(d.height) : null,
      birth_year: d.birthYear ? Number(d.birthYear) : null,
      sex: (d.sex || null) as 'male' | 'female' | 'other' | null,
      activity_level: d.activityLevel || null,
    });
    queryClient.invalidateQueries({ queryKey: ['plan'] });
  }, [queryClient]);

  useAutosave(data, saveFn, { delay: 1000 });

  // Consent-withdrawal path: saves preserve omitted fields, so this dedicated
  // action is the only way to actually erase body metrics short of account
  // deletion (promised in the privacy policy — keep it working).
  const handleClear = async () => {
    setSaving(true);
    try {
      await clearMetrics();
      setHeight('');
      setBirthYear('');
      setSex('');
      setActivityLevel('');
      queryClient.invalidateQueries({ queryKey: ['plan'] });
      addToast('success', t('plan.metricsForm.toastCleared'));
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('plan.metricsForm.toastClearFailed'));
    }
    setSaving(false);
  };

  return (
    <Card>
      <button type="button" className="flex w-full items-center justify-between cursor-pointer" onClick={() => setOpen(!open)}>
        <h3 className="text-sm font-semibold">{t('plan.metricsForm.title')}</h3>
        <span className="text-xs text-muted-foreground">
          {metrics.complete ? (open ? t('plan.metricsForm.hideLabel') : t('plan.metricsForm.editLabel')) : t('plan.metricsForm.completeProfileLabel')}
        </span>
      </button>
      {open && (
        <div className="mt-4 flex flex-col gap-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <label htmlFor="metrics-height" className="text-xs font-medium text-muted-foreground uppercase tracking-wider">{t('plan.metricsForm.heightLabel')}</label>
              <input id="metrics-height" className={inputClass} type="number" min="0" max="300" value={height} onChange={(e) => setHeight(e.target.value)} placeholder={t('plan.metricsForm.heightPlaceholder')} />
            </div>
            <div className="flex flex-col gap-1.5">
              <label htmlFor="metrics-birth-year" className="text-xs font-medium text-muted-foreground uppercase tracking-wider">{t('plan.metricsForm.birthYearLabel')}</label>
              <input id="metrics-birth-year" className={inputClass} type="number" min="1900" max={new Date().getFullYear() - 10} value={birthYear} onChange={(e) => setBirthYear(e.target.value)} placeholder={t('plan.metricsForm.birthYearPlaceholder')} />
            </div>
            <div className="flex flex-col gap-1.5">
              <label htmlFor="metrics-sex" className="text-xs font-medium text-muted-foreground uppercase tracking-wider">{t('plan.metricsForm.sexLabel')}</label>
              <Select value={sex || NONE} onValueChange={(v) => setSex(v === NONE ? '' : v)}>
                <SelectTrigger id="metrics-sex" data-testid="metrics-sex"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value={NONE}>{t('plan.metricsForm.selectPlaceholder')}</SelectItem>
                  <SelectItem value="male">{t('plan.metricsForm.sexMale')}</SelectItem>
                  <SelectItem value="female">{t('plan.metricsForm.sexFemale')}</SelectItem>
                  <SelectItem value="other">{t('plan.metricsForm.sexOther')}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <label htmlFor="metrics-activity" className="text-xs font-medium text-muted-foreground uppercase tracking-wider">{t('plan.metricsForm.activityLevelLabel')}</label>
              <Select value={activityLevel || NONE} onValueChange={(v) => setActivityLevel(v === NONE ? '' : v)}>
                <SelectTrigger id="metrics-activity" data-testid="metrics-activity"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value={NONE}>{t('plan.metricsForm.selectPlaceholder')}</SelectItem>
                  {ACTIVITY_LEVELS.map(({ value, labelKey }) => (
                    <SelectItem key={value} value={value}>{t(`plan.metricsForm.activity.${labelKey}`)}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          <p className="text-xs text-muted-foreground">
            {t('plan.metricsForm.consentNotice')}
          </p>
          {/* Clear stays: it is the consent-withdrawal path, not a save. */}
          <div className="flex justify-start">
            <Button onClick={handleClear} loading={saving} size="sm" variant="ghost" disabled={metrics.heightCm == null && metrics.birthYear == null && metrics.sex == null && metrics.activityLevel == null}>{t('plan.metricsForm.clearButton')}</Button>
          </div>
        </div>
      )}
    </Card>
  );
}
