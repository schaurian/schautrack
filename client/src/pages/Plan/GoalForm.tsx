import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import type { WeightGoal, PlanComputed, PlanWarning } from '@/types';
import { abandonGoal, upsertGoal } from '@/api/plan';
import { Pencil, TriangleAlert } from 'lucide-react';
import i18n from '@/i18n';
import { useToastStore } from '@/stores/toastStore';
import { LoadingButton } from '@/components/app/LoadingButton';
import { ResponsiveDialog } from '@/components/app/ResponsiveDialog';
import { Alert, AlertDescription } from '@/components/ui/alert';
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import { DateInput } from '@/components/app/DateInput';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { formatDay, formatDecimal } from '@/lib/format';

interface Props {
  goal: WeightGoal | null;
  computed: PlanComputed | null;
  warnings: PlanWarning[];
  weightUnit: string;
  metricsComplete: boolean;
}

/**
 * "Goal Setup": the goal as a summary (target, pace, budget and ETA) with
 * Set / Edit / Abandon, editing in a sheet (a dialog on desktop) with an
 * explicit Save. One pattern on web, Android and iOS — the apps' GoalCard + GoalSheet.
 */
export default function GoalForm({ goal, computed, warnings, weightUnit, metricsComplete }: Props) {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const addToast = useToastStore((s) => s.addToast);
  const [editing, setEditing] = useState(false);
  const [confirmAbandon, setConfirmAbandon] = useState(false);
  const [abandoning, setAbandoning] = useState(false);

  const handleAbandon = async () => {
    setAbandoning(true);
    try {
      await abandonGoal();
      queryClient.invalidateQueries({ queryKey: ['plan'] });
      setConfirmAbandon(false);
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : i18n.t('errors.failedToSave', { ns: 'common' }));
    }
    setAbandoning(false);
  };

  const pace = goal
    ? goal.pace_mode === 'date'
      ? `${t('plan.goalForm.byDateButton')} · ${goal.target_date ? formatDay(goal.target_date) : ''}`
      : `${goal.rate_per_week != null ? formatDecimal(goal.rate_per_week) : ''} ${t('plan.goalForm.rateUnitLabel', { unit: weightUnit })}`
    : null;

  return (
    <Card className="gap-4 py-4 lg:py-6" data-testid="plan-goal">
      <CardHeader className="px-4 lg:px-6">
        <h2 className="text-base font-semibold">{t('plan.goalForm.title')}</h2>
      </CardHeader>
      <CardContent className="flex flex-col gap-4 px-4 lg:px-6">
        {goal && (
          <dl className="grid grid-cols-2 gap-4">
            <div className="flex min-w-0 flex-col gap-1">
              <dt className="text-sm text-muted-foreground">{t('plan.goalForm.targetWeightLabel')}</dt>
              <dd className="text-2xl font-semibold tabular-nums" data-testid="plan-goal-target">
                {formatDecimal(goal.target_weight)}
                <span className="ml-1 text-sm font-normal text-muted-foreground">{weightUnit}</span>
              </dd>
            </div>
            <div className="flex min-w-0 flex-col gap-1">
              <dt className="text-sm text-muted-foreground">{t('plan.goalForm.paceLabel')}</dt>
              <dd className="text-base tabular-nums">{pace}</dd>
            </div>
          </dl>
        )}

        {!metricsComplete && (
          <p className="text-sm text-muted-foreground">{t('plan.goalForm.completeDetailsHint')}</p>
        )}

        {warnings.map((w, i) => (
          <Alert key={`${w.code}-${i}`} data-status="warning">
            <TriangleAlert aria-hidden="true" />
            {/* Named by the stable `code`; the server's English `message`
                covers a code this client does not know yet. */}
            <AlertDescription className="text-foreground">{t(`plan.warnings.${w.code}`, { defaultValue: w.message })}</AlertDescription>
          </Alert>
        ))}

        {computed && (
          <dl className="grid grid-cols-2 gap-3 rounded-lg bg-muted px-4 py-3 text-sm">
            <div className="flex flex-col gap-0.5">
              <dt className="text-muted-foreground">{t('plan.goalForm.budgetLabel').trim()}</dt>
              <dd className="font-semibold tabular-nums">{Math.round(computed.budgetKcal)} {t('plan.kcalPerDayUnit')}</dd>
            </div>
            <div className="flex flex-col gap-0.5">
              <dt className="text-muted-foreground">{t('plan.goalForm.etaLabel').trim()}</dt>
              <dd className="flex flex-wrap items-baseline gap-x-2">
                {computed.etaDate && <span className="font-semibold">{formatDay(computed.etaDate)}</span>}
                <span className="tabular-nums text-muted-foreground">
                  ~{Math.round(computed.etaWeeks)}{t('plan.goalForm.weeksLabel', { count: Math.round(computed.etaWeeks) })}
                </span>
              </dd>
            </div>
          </dl>
        )}

        <div className="flex flex-wrap gap-2">
          <Button variant={goal ? 'outline' : 'default'} onClick={() => setEditing(true)} data-testid="plan-goal-edit">
            {goal && <Pencil aria-hidden="true" />}
            {goal ? t('plan.goalForm.editGoal') : t('plan.goalForm.setGoal')}
          </Button>
          {goal && (
            <Button variant="outline" onClick={() => setConfirmAbandon(true)} data-testid="plan-goal-abandon">
              {t('plan.goalForm.abandonGoal')}
            </Button>
          )}
        </div>
      </CardContent>

      {editing && (
        <GoalDialog goal={goal} weightUnit={weightUnit} metricsComplete={metricsComplete} onClose={() => setEditing(false)} />
      )}

      <AlertDialog open={confirmAbandon} onOpenChange={setConfirmAbandon}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('plan.goalForm.abandonTitle')}</AlertDialogTitle>
            <AlertDialogDescription>{t('plan.goalForm.abandonBody')}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('ui.cancel', { ns: 'common' })}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={abandoning}
              onClick={(e) => { e.preventDefault(); void handleAbandon(); }}
            >
              {t('plan.goalForm.abandonGoal')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}

function GoalDialog({ goal, weightUnit, metricsComplete, onClose }: {
  goal: WeightGoal | null; weightUnit: string; metricsComplete: boolean; onClose: () => void;
}) {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const addToast = useToastStore((s) => s.addToast);
  const [targetWeight, setTargetWeight] = useState(goal ? String(goal.target_weight) : '');
  const [paceMode, setPaceMode] = useState<'rate' | 'date'>(goal?.pace_mode || 'rate');
  const [rate, setRate] = useState(goal?.rate_per_week != null ? String(goal.rate_per_week) : '');
  const [targetDate, setTargetDate] = useState(goal?.target_date || '');
  const [saving, setSaving] = useState(false);

  // A goal is only writable with a target weight and a pace.
  const complete = Number(targetWeight) > 0 && (paceMode === 'rate' ? Number(rate) > 0 : !!targetDate);

  const handleSave = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (!complete) return;
    setSaving(true);
    try {
      await upsertGoal({
        target_weight: parseFloat(targetWeight),
        pace_mode: paceMode,
        ...(paceMode === 'rate' ? { rate_per_week: parseFloat(rate) } : { target_date: targetDate }),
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
      title={t('plan.goalForm.title')}
      data-testid="plan-goal-sheet"
      footer={
        <LoadingButton type="submit" form="plan-goal-form" loading={saving} disabled={!complete} className="w-full sm:w-auto" data-testid="plan-goal-save">
          {t('ui.save', { ns: 'common' })}
        </LoadingButton>
      }
    >
      <form id="plan-goal-form" onSubmit={handleSave} className="flex flex-col gap-4">
        <div className="flex flex-col gap-2">
          <Label htmlFor="goal-target-weight">{t('plan.goalForm.targetWeightLabel')}</Label>
          <span className="relative flex items-center">
            <Input id="goal-target-weight" className="pr-12" type="number" inputMode="decimal" step="0.1" min="0" value={targetWeight} onChange={(e) => setTargetWeight(e.target.value)} placeholder="0.0" />
            <span className="pointer-events-none absolute right-3 text-sm text-muted-foreground">{weightUnit}</span>
          </span>
        </div>

        <div className="flex flex-col gap-2">
          <Label id="goal-pace-label">{t('plan.goalForm.paceLabel')}</Label>
          <ToggleGroup
            type="single"
            variant="outline"
            value={paceMode}
            // A single ToggleGroup can be toggled off; pace always has a mode.
            onValueChange={(v) => { if (v === 'rate' || v === 'date') setPaceMode(v); }}
            aria-labelledby="goal-pace-label"
            className="w-full"
          >
            <ToggleGroupItem value="rate" className="h-11 flex-1 data-[state=on]:bg-primary data-[state=on]:text-primary-foreground lg:h-9">{t('plan.goalForm.byRateButton')}</ToggleGroupItem>
            <ToggleGroupItem value="date" className="h-11 flex-1 data-[state=on]:bg-primary data-[state=on]:text-primary-foreground lg:h-9">{t('plan.goalForm.byDateButton')}</ToggleGroupItem>
          </ToggleGroup>
        </div>

        {paceMode === 'rate' ? (
          <div className="flex flex-col gap-2">
            <Label htmlFor="goal-rate">{t('plan.goalForm.rateUnitLabel', { unit: weightUnit })}</Label>
            <Input id="goal-rate" type="number" inputMode="decimal" step="0.05" min="0" value={rate} onChange={(e) => setRate(e.target.value)} placeholder={t('plan.goalForm.ratePlaceholder')} />
          </div>
        ) : (
          <div className="flex flex-col gap-2">
            <Label htmlFor="goal-target-date">{t('plan.goalForm.targetDateLabel')}</Label>
            <DateInput id="goal-target-date" value={targetDate} onChange={(e) => setTargetDate(e.target.value)} />
          </div>
        )}

        {!metricsComplete && (
          <p className="text-sm text-muted-foreground">{t('plan.goalForm.completeDetailsHint')}</p>
        )}
      </form>
    </ResponsiveDialog>
  );
}
