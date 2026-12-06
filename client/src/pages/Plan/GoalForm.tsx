import { useState, useMemo, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import type { WeightGoal, PlanComputed, PlanWarning } from '@/types';
import { upsertGoal } from '@/api/plan';
import { TriangleAlert } from 'lucide-react';
import { useAutosave } from '@/hooks/useAutosave';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { formatDay } from '@/lib/format';

interface Props {
  goal: WeightGoal | null;
  computed: PlanComputed | null;
  warnings: PlanWarning[];
  weightUnit: string;
  metricsComplete: boolean;
}

export default function GoalForm({ goal, computed, warnings, weightUnit, metricsComplete }: Props) {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const [targetWeight, setTargetWeight] = useState(goal ? String(goal.target_weight) : '');
  const [paceMode, setPaceMode] = useState<'rate' | 'date'>(goal?.pace_mode || 'rate');
  const [rate, setRate] = useState(goal?.rate_per_week != null ? String(goal.rate_per_week) : '');
  const [targetDate, setTargetDate] = useState(goal?.target_date || '');

  // Autosaves like every other form. A goal is only writable once it has a
  // target weight and a pace, so an incomplete form simply doesn't save —
  // quieter than toasting a validation error on every keystroke.
  const complete = Number(targetWeight) > 0 && (paceMode === 'rate' ? !!rate : !!targetDate);
  const data = useMemo(
    () => ({ targetWeight, paceMode, rate, targetDate }),
    [targetWeight, paceMode, rate, targetDate],
  );

  const saveFn = useCallback(async (d: typeof data) => {
    await upsertGoal({
      target_weight: parseFloat(d.targetWeight),
      pace_mode: d.paceMode,
      ...(d.paceMode === 'rate'
        ? { rate_per_week: parseFloat(d.rate) }
        : { target_date: d.targetDate }),
    });
    queryClient.invalidateQueries({ queryKey: ['plan'] });
  }, [queryClient]);

  useAutosave(data, saveFn, { delay: 1000, enabled: complete });

  return (
    <Card className="gap-4 py-4 lg:py-6" data-testid="plan-goal">
      <CardHeader className="px-4 lg:px-6">
        <h2 className="text-base font-semibold">{t('plan.goalForm.title')}</h2>
      </CardHeader>
      <CardContent className="flex flex-col gap-4 px-4 lg:px-6">
        <div className="grid gap-4 sm:grid-cols-2">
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
              <Input id="goal-target-date" type="date" value={targetDate} onChange={(e) => setTargetDate(e.target.value)} />
            </div>
          )}
        </div>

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
              <dt className="text-muted-foreground">{t('plan.goalForm.budgetLabel')}</dt>
              <dd className="font-semibold tabular-nums">{Math.round(computed.budgetKcal)} {t('plan.kcalPerDayUnit')}</dd>
            </div>
            <div className="flex flex-col gap-0.5">
              <dt className="text-muted-foreground">{t('plan.goalForm.etaLabel')}</dt>
              <dd className="flex flex-wrap items-baseline gap-x-2">
                {computed.etaDate && <span className="font-semibold">{formatDay(computed.etaDate)}</span>}
                <span className="tabular-nums text-muted-foreground">
                  ~{Math.round(computed.etaWeeks)}{t('plan.goalForm.weeksLabel', { count: Math.round(computed.etaWeeks) })}
                </span>
              </dd>
            </div>
          </dl>
        )}
      </CardContent>
    </Card>
  );
}
