import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import { Pencil } from 'lucide-react';
import type { PlanMetrics } from '@/types';
import { updateMetrics, clearMetrics } from '@/api/plan';
import { useToastStore } from '@/stores/toastStore';
import i18n from '@/i18n';
import { LoadingButton } from '@/components/app/LoadingButton';
import { ResponsiveDialog } from '@/components/app/ResponsiveDialog';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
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
const SEX_KEYS: Record<string, string> = { male: 'sexMale', female: 'sexFemale', other: 'sexOther' };

interface Props {
  metrics: PlanMetrics;
  /** The page is in setup: Edit is the primary action and the consent notice shows. */
  setup?: boolean;
}

/**
 * "Your Details": a read-only summary with Edit and Clear, editing in a sheet
 * (a dialog on desktop) with an explicit Save. One pattern on web, Android and
 * iOS — the apps' MetricsCard + MetricsSheet.
 */
export default function MetricsForm({ metrics, setup = false }: Props) {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const addToast = useToastStore((s) => s.addToast);
  const [editing, setEditing] = useState(false);
  const [clearing, setClearing] = useState(false);

  const activityKey = ACTIVITY_LEVELS.find((a) => a.value === metrics.activityLevel)?.labelKey;
  const rows: Array<[string, string | null]> = [
    [t('plan.metricsForm.heightLabel'), metrics.heightCm != null ? String(metrics.heightCm) : null],
    [t('plan.metricsForm.birthYearLabel'), metrics.birthYear != null ? String(metrics.birthYear) : null],
    [t('plan.metricsForm.sexLabel'), metrics.sex ? t(`plan.metricsForm.${SEX_KEYS[metrics.sex] ?? 'sexOther'}`) : null],
    [t('plan.metricsForm.activityLevelLabel'), activityKey ? t(`plan.metricsForm.activity.${activityKey}`) : null],
  ];
  const hasAny = metrics.heightCm != null || metrics.birthYear != null || metrics.sex != null || metrics.activityLevel != null;

  // Consent-withdrawal path: saves preserve omitted fields, so this dedicated
  // action is the only way to actually erase body metrics short of account
  // deletion (promised in the privacy policy — keep it working).
  const handleClear = async () => {
    setClearing(true);
    try {
      await clearMetrics();
      queryClient.invalidateQueries({ queryKey: ['plan'] });
      addToast('success', t('plan.metricsForm.toastCleared'));
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('plan.metricsForm.toastClearFailed'));
    }
    setClearing(false);
  };

  return (
    <Card className="gap-4 py-4 lg:py-6" data-testid="plan-details">
      <CardHeader className="px-4 lg:px-6">
        <h2 className="text-base font-semibold">{t('plan.metricsForm.title')}</h2>
      </CardHeader>
      <CardContent className="flex flex-col gap-4 px-4 lg:px-6">
        <dl className="flex flex-col gap-2 text-sm sm:grid sm:grid-cols-2 sm:gap-x-6">
          {rows.map(([label, value]) => (
            <div key={label} className="flex items-baseline justify-between gap-3">
              <dt className="text-muted-foreground">{label}</dt>
              <dd className={value ? 'text-right font-medium text-foreground' : 'text-muted-foreground'}>{value ?? '—'}</dd>
            </div>
          ))}
        </dl>
        {setup && <p className="text-xs text-muted-foreground">{t('plan.metricsForm.consentNotice')}</p>}
        <div className="flex flex-wrap gap-2">
          <Button variant={setup ? 'default' : 'outline'} onClick={() => setEditing(true)} data-testid="plan-details-edit">
            <Pencil aria-hidden="true" />
            {t('plan.metricsForm.editLabel')}
          </Button>
          {/* Clear stays: it is the consent-withdrawal path, not a save. */}
          <LoadingButton variant="outline" onClick={handleClear} loading={clearing} disabled={!hasAny} data-testid="plan-details-clear">
            {t('plan.metricsForm.clearButton')}
          </LoadingButton>
        </div>
      </CardContent>
      {editing && <MetricsDialog metrics={metrics} onClose={() => setEditing(false)} />}
    </Card>
  );
}

function MetricsDialog({ metrics, onClose }: { metrics: PlanMetrics; onClose: () => void }) {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const addToast = useToastStore((s) => s.addToast);
  const [height, setHeight] = useState(metrics.heightCm != null ? String(metrics.heightCm) : '');
  const [birthYear, setBirthYear] = useState(metrics.birthYear != null ? String(metrics.birthYear) : '');
  const [sex, setSex] = useState(metrics.sex || '');
  const [activityLevel, setActivityLevel] = useState(metrics.activityLevel || '');
  const [saving, setSaving] = useState(false);

  const handleSave = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setSaving(true);
    try {
      await updateMetrics({
        height_cm: height ? Number(height) : null,
        birth_year: birthYear ? Number(birthYear) : null,
        sex: (sex || null) as 'male' | 'female' | 'other' | null,
        activity_level: activityLevel || null,
      });
      queryClient.invalidateQueries({ queryKey: ['plan'] });
      addToast('success', i18n.t('status.saved', { ns: 'settings' }));
      onClose();
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : i18n.t('errors.failedToSave', { ns: 'common' }));
    }
    setSaving(false);
  };

  return (
    <ResponsiveDialog
      open
      onOpenChange={(o) => { if (!o) onClose(); }}
      title={t('plan.metricsForm.title')}
      data-testid="plan-details-sheet"
      footer={
        <LoadingButton type="submit" form="plan-details-form" loading={saving} className="w-full sm:w-auto" data-testid="plan-details-save">
          {t('ui.save', { ns: 'common' })}
        </LoadingButton>
      }
    >
      <form id="plan-details-form" onSubmit={handleSave} className="flex flex-col gap-4">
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
        <p className="text-xs text-muted-foreground">{t('plan.metricsForm.consentNotice')}</p>
      </form>
    </ResponsiveDialog>
  );
}
