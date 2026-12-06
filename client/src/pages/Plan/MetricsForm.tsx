import { useState, useMemo, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import type { PlanMetrics } from '@/types';
import { updateMetrics, clearMetrics } from '@/api/plan';
import { useToastStore } from '@/stores/toastStore';
import { ChevronDown } from 'lucide-react';
import { LoadingButton } from '@/components/app/LoadingButton';
import { Card } from '@/components/ui/card';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useAutosave } from '@/hooks/useAutosave';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';

/** Radix Select disallows an item with value="" — map this sentinel back to ''. */
const NONE = '__none__';

const ACTIVITY_LEVELS: { value: string; labelKey: string }[] = [
  { value: 'sedentary', labelKey: 'sedentary' },
  { value: 'light', labelKey: 'light' },
  { value: 'moderate', labelKey: 'moderate' },
  { value: 'active', labelKey: 'active' },
  { value: 'very_active', labelKey: 'veryActive' },
];

interface Props {
  metrics: PlanMetrics;
  /** The page is in setup: show the fields open, with no collapse toggle. */
  setup?: boolean;
}

export default function MetricsForm({ metrics, setup = false }: Props) {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const addToast = useToastStore((s) => s.addToast);
  const [open, setOpen] = useState(false);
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

  // In setup the details are the first thing to fill, so they stay open with
  // no toggle; afterwards they fold away under the goal and budget.
  const expanded = setup || open;

  return (
    <Card className="gap-0 py-4 lg:py-6" data-testid="plan-details">
      <Collapsible open={expanded} onOpenChange={setOpen}>
        {setup ? (
          <h2 className="px-4 text-base font-semibold lg:px-6">{t('plan.metricsForm.title')}</h2>
        ) : (
          <h2 className="px-2 lg:px-4">
            <CollapsibleTrigger className="group flex min-h-11 w-full items-center justify-between gap-3 rounded-md px-2 text-left outline-none hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50 lg:min-h-9">
              <span className="text-base font-semibold">{t('plan.metricsForm.title')}</span>
              <span className="flex items-center gap-1 text-sm font-normal text-muted-foreground">
                {open ? t('plan.metricsForm.hideLabel') : t('plan.metricsForm.editLabel')}
                <ChevronDown className="size-4 transition-transform group-data-[state=open]:rotate-180" aria-hidden="true" />
              </span>
            </CollapsibleTrigger>
          </h2>
        )}
        <CollapsibleContent className="flex flex-col gap-4 px-4 pt-4 lg:px-6">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="flex flex-col gap-2">
              <Label htmlFor="metrics-height">{t('plan.metricsForm.heightLabel')}</Label>
              <Input id="metrics-height" type="number" inputMode="numeric" min="0" max="300" value={height} onChange={(e) => setHeight(e.target.value)} placeholder={t('plan.metricsForm.heightPlaceholder')} />
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="metrics-birth-year">{t('plan.metricsForm.birthYearLabel')}</Label>
              <Input id="metrics-birth-year" type="number" inputMode="numeric" min="1900" max={new Date().getFullYear() - 10} value={birthYear} onChange={(e) => setBirthYear(e.target.value)} placeholder={t('plan.metricsForm.birthYearPlaceholder')} />
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="metrics-sex">{t('plan.metricsForm.sexLabel')}</Label>
              <Select value={sex || NONE} onValueChange={(v) => setSex(v === NONE ? '' : v)}>
                <SelectTrigger id="metrics-sex" data-testid="metrics-sex" className="w-full"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value={NONE}>{t('plan.metricsForm.selectPlaceholder')}</SelectItem>
                  <SelectItem value="male">{t('plan.metricsForm.sexMale')}</SelectItem>
                  <SelectItem value="female">{t('plan.metricsForm.sexFemale')}</SelectItem>
                  <SelectItem value="other">{t('plan.metricsForm.sexOther')}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="metrics-activity">{t('plan.metricsForm.activityLevelLabel')}</Label>
              <Select value={activityLevel || NONE} onValueChange={(v) => setActivityLevel(v === NONE ? '' : v)}>
                <SelectTrigger id="metrics-activity" data-testid="metrics-activity" className="w-full"><SelectValue /></SelectTrigger>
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
            <LoadingButton onClick={handleClear} loading={saving} size="sm" variant="outline" disabled={metrics.heightCm == null && metrics.birthYear == null && metrics.sex == null && metrics.activityLevel == null}>{t('plan.metricsForm.clearButton')}</LoadingButton>
          </div>
        </CollapsibleContent>
      </Collapsible>
    </Card>
  );
}
