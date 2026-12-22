import { Fragment, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertCircle, ArrowRight, Check, Minus, TriangleAlert } from 'lucide-react';
import { useRequireAuth } from '@/hooks/useAuth';
import { getPlan, applyBudget } from '@/api/plan';
import { useToastStore } from '@/stores/toastStore';
import { cn } from '@/lib/utils';
import { STATUS_BADGE, type Status } from '@/lib/status';
import { formatDay, formatDecimal } from '@/lib/format';
import { PageHeader } from '@/components/app/PageHeader';
import { ErrorState } from '@/components/app/ErrorState';
import { LoadingButton } from '@/components/app/LoadingButton';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import { Progress } from '@/components/ui/progress';
import { Skeleton } from '@/components/ui/skeleton';
import MetricsForm from './MetricsForm';
import GoalForm from './GoalForm';
import PlanChart from './PlanChart';
import PlanSetupCard from './PlanSetupCard';

/** The no-hue status encoding shared with the dashboard (plan, decided question 6). */

const BMI_STATUS: Record<string, Status> = {
  underweight: 'warning',
  normal: 'success',
  overweight: 'warning',
  obese: 'danger',
};

// Body-fat bands read like BMI's: the two healthy middles are fine, the two
// edges are cautionary. "essential" is a warning rather than a success: it is
// the floor the body needs to function, not a target.
const BODY_FAT_STATUS: Record<string, Status> = {
  essential: 'warning',
  athletic: 'success',
  fitness: 'success',
  average: 'warning',
  obese: 'danger',
};

const TREND_STATUS: Record<string, Status> = {
  ahead: 'success',
  on_track: 'success',
  behind: 'warning',
  stalled: 'warning',
  // Amber, not red: moving away from a goal is a nudge, not an alarm (design review r1 #9).
  wrong_direction: 'warning',
  insufficient_data: 'none',
};

/** Status as colour, icon and text: green on track, amber off pace or the wrong way. */
function StatusBadge({ status, children }: { status: Status; children: ReactNode }) {
  const Icon = status === 'success' ? Check : status === 'warning' ? TriangleAlert : status === 'danger' ? AlertCircle : Minus;
  return (
    <Badge
      data-status={status}
      variant="outline"
      className={STATUS_BADGE[status]}
    >
      <Icon aria-hidden="true" />
      {children}
    </Badge>
  );
}

function Stat({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd className="flex flex-col gap-1">{children}</dd>
    </div>
  );
}

function PlanSkeleton() {
  const { t } = useTranslation('common');
  return (
    <div role="status" aria-busy="true" className="flex flex-col gap-4 lg:gap-6">
      <span className="sr-only">{t('ui.loading')}</span>
      <div className="flex flex-col gap-4 rounded-xl border p-4 lg:p-6">
        <Skeleton className="h-5 w-24" />
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="flex flex-col gap-2">
              <Skeleton className="h-4 w-20" />
              <Skeleton className="h-7 w-16" />
            </div>
          ))}
        </div>
        <Skeleton className="h-2 w-full" />
      </div>
      <div className="flex flex-col gap-3 rounded-xl border p-4 lg:p-6">
        <Skeleton className="h-5 w-32" />
        <Skeleton className="h-52 w-full sm:h-64" />
      </div>
      <div className="flex flex-col gap-3 rounded-xl border p-4 lg:p-6">
        <Skeleton className="h-5 w-28" />
        <Skeleton className="h-11 w-full max-w-xs lg:h-9" />
        <Skeleton className="h-11 w-48 lg:h-9" />
      </div>
    </div>
  );
}

export default function Plan() {
  const { t } = useTranslation('dashboard');
  const { user, isLoading: authLoading } = useRequireAuth();
  const queryClient = useQueryClient();
  const addToast = useToastStore((s) => s.addToast);
  const [applying, setApplying] = useState(false);

  const BMI_CATEGORY_LABELS: Record<string, string> = {
    underweight: t('plan.bmiCategory.underweight'),
    normal: t('plan.bmiCategory.normal'),
    overweight: t('plan.bmiCategory.overweight'),
    obese: t('plan.bmiCategory.obese'),
  };

  const BODY_FAT_CATEGORY_LABELS: Record<string, string> = {
    essential: t('plan.bodyFatCategory.essential'),
    athletic: t('plan.bodyFatCategory.athletic'),
    fitness: t('plan.bodyFatCategory.fitness'),
    average: t('plan.bodyFatCategory.average'),
    obese: t('plan.bodyFatCategory.obese'),
  };

  const TREND_LABELS: Record<string, string> = {
    ahead: t('plan.trend.ahead'),
    on_track: t('plan.trend.onTrack'),
    behind: t('plan.trend.behind'),
    stalled: t('plan.trend.stalled'),
    wrong_direction: t('plan.trend.wrongDirection'),
    insufficient_data: t('plan.trend.insufficientData'),
  };

  const { data, isLoading, isError, error, refetch, isRefetching } = useQuery({
    queryKey: ['plan'],
    queryFn: getPlan,
    enabled: !!user,
  });

  const header = <PageHeader title={t('nav.plan', { ns: 'common' })} />;

  if (isError && !data) {
    return (
      <div className="flex w-full flex-col">
        {header}
        <ErrorState error={error} onRetry={() => void refetch()} retrying={isRefetching} />
      </div>
    );
  }

  if (authLoading || isLoading || !data) {
    return (
      <div className="flex w-full flex-col gap-4 lg:gap-0">
        {header}
        <PlanSkeleton />
      </div>
    );
  }

  // The unit the plan's numbers are actually in, taken from the payload (#410).
  // The server converts the whole payload and stamps the unit it left them in;
  // a stale auth context once labelled real pounds as "kg". Falling back to the
  // context only while `unit` is absent keeps older servers working.
  const weightUnit = data.unit || user?.weightUnit || 'kg';

  const handleApplyBudget = async () => {
    setApplying(true);
    try {
      await applyBudget();
      queryClient.invalidateQueries({ queryKey: ['plan'] });
      queryClient.invalidateQueries({ queryKey: ['weight'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      // The calorie goal is a setting: a cached Settings form must not
      // reappear with (and autosave) the old one.
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      addToast('success', t('plan.toastBudgetApplied'));
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('plan.toastBudgetApplyFailed'));
    }
    setApplying(false);
  };

  const composition = data.composition;
  const hasWeight = data.currentWeight != null;
  // Lead with setup while any input to the budget is missing: the chart and
  // progress have nothing honest to show until height, weight and a goal exist.
  // Status stays (last), since what is known (BMI, body fat) is still useful.
  const needsSetup = !data.metrics.complete || !hasWeight || !data.goal;

  // Percent toward goal; works for loss and gain goals since the sign of
  // (target - start) matches the sign of (current - start) when on track.
  let progressPct: number | null = null;
  if (data.goal && data.currentWeight != null) {
    const span = data.goal.target_weight - data.goal.start_weight;
    if (span !== 0) {
      progressPct = Math.min(Math.max(((data.currentWeight - data.goal.start_weight) / span) * 100, 0), 100);
    }
  }
  const trendStatus = data.trend?.status;

  let budgetHelpText: string;
  if (!data.goal && !data.metrics.complete) budgetHelpText = t('plan.budgetHelp.needGoalAndMetrics');
  else if (!data.goal) budgetHelpText = t('plan.budgetHelp.needGoal');
  else if (!data.metrics.complete) budgetHelpText = t('plan.budgetHelp.needMetrics');
  else budgetHelpText = t('plan.budgetHelp.unavailable');

  const unitSuffix = (unit: string) => <span className="ml-1 text-sm font-normal text-muted-foreground">{unit}</span>;

  const status = (
    <Card className="gap-4 py-4 lg:py-6">
      <CardHeader className="px-4 lg:px-6">
        <h2 className="text-base font-semibold">{t('plan.status.title')}</h2>
      </CardHeader>
      <CardContent className="flex flex-col gap-5 px-4 lg:px-6">
        <dl className={cn('grid grid-cols-2 gap-x-4 gap-y-5', composition ? 'sm:grid-cols-4' : 'sm:grid-cols-3')}>
          <Stat label={t('plan.status.currentWeightLabel')}>
            <span className="text-2xl font-semibold tabular-nums">
              {data.currentWeight != null ? formatDecimal(data.currentWeight) : '—'}
              {unitSuffix(weightUnit)}
            </span>
          </Stat>
          <Stat label={t('plan.status.bmiLabel')}>
            {data.bmi != null ? (
              <>
                <span className="text-2xl font-semibold tabular-nums">{formatDecimal(data.bmi)}</span>
                {data.bmiCategory && (
                  <StatusBadge status={BMI_STATUS[data.bmiCategory] ?? 'none'}>
                    {BMI_CATEGORY_LABELS[data.bmiCategory] || data.bmiCategory}
                  </StatusBadge>
                )}
              </>
            ) : (
              <span className="text-sm text-muted-foreground">{t('plan.status.addHeightWeight')}</span>
            )}
          </Stat>
          {composition && (
            <Stat label={t('plan.status.bodyFatLabel')}>
              <span className="text-2xl font-semibold tabular-nums">
                {formatDecimal(composition.bodyFatPct)}
                <span className="ml-0.5 text-sm font-normal text-muted-foreground">%</span>
              </span>
              {composition.category && (
                <StatusBadge status={BODY_FAT_STATUS[composition.category] ?? 'none'}>
                  {BODY_FAT_CATEGORY_LABELS[composition.category] || composition.category}
                </StatusBadge>
              )}
              <span className="text-xs text-muted-foreground">
                {t('plan.status.leanFatSplit', {
                  lean: formatDecimal(composition.leanMass),
                  fat: formatDecimal(composition.fatMass),
                  unit: weightUnit,
                })}
              </span>
              {/* Say how old the reading is: the percentage is carried forward
                  onto today's weight, so an undated number would present a
                  months-old measurement as current. */}
              <span
                data-status={composition.stale ? 'warning' : 'none'}
                className={cn('flex items-start gap-1 text-xs', composition.stale ? 'text-foreground' : 'text-muted-foreground')}
              >
                {composition.stale && <TriangleAlert className="mt-px size-3.5 shrink-0" aria-hidden="true" />}
                <span>
                  {t('plan.status.bodyFatMeasured', { date: formatDay(composition.date) })}
                  {/* stale implies ageDays > the server's window, so the plural
                      wording in this string is always the right one. */}
                  {composition.stale && <> · {t('plan.status.bodyFatStale', { days: composition.ageDays })}</>}
                </span>
              </span>
            </Stat>
          )}
          <Stat label={t('plan.status.healthyRangeLabel')}>
            {data.healthyRange ? (
              <span className="text-2xl font-semibold tabular-nums">
                {formatDecimal(data.healthyRange.min)}&ndash;{formatDecimal(data.healthyRange.max)}
                {unitSuffix(weightUnit)}
              </span>
            ) : (
              <span className="text-sm text-muted-foreground">&mdash;</span>
            )}
          </Stat>
        </dl>

        {data.goal && (
          <div className="flex flex-col gap-2 border-t pt-4" data-testid="plan-progress">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-medium">{t('plan.progress.title')}</h3>
              {trendStatus && TREND_LABELS[trendStatus] && (
                <StatusBadge status={TREND_STATUS[trendStatus] ?? 'none'}>{TREND_LABELS[trendStatus]}</StatusBadge>
              )}
            </div>
            {progressPct != null && (
              <>
                <Progress value={progressPct} aria-label={t('plan.percentToGoal', { percent: progressPct.toFixed(0) })} className="bg-muted" />
                <span className="text-sm tabular-nums text-muted-foreground">{t('plan.percentToGoal', { percent: progressPct.toFixed(0) })}</span>
              </>
            )}
            {data.trend?.projectedDate && (
              <span className="text-sm text-muted-foreground">{t('plan.progress.projectedLabel', { date: formatDay(data.trend.projectedDate) })}</span>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );

  const budget = (
    <Card className="gap-4 py-4 lg:py-6">
      <CardHeader className="px-4 lg:px-6">
        <h2 className="text-base font-semibold">{t('plan.recommendedBudget.title')}</h2>
      </CardHeader>
      <CardContent className="flex flex-col gap-4 px-4 lg:px-6">
        {data.computed ? (
          <>
            <div className="flex flex-col gap-1">
              <div className="text-4xl font-semibold tracking-tight tabular-nums">
                {Math.round(data.computed.budgetKcal)} <span className="text-base font-normal text-muted-foreground">{t('plan.kcalPerDayUnit')}</span>
              </div>
              {/* Two numbers, one line of why: the goal is what Today measures,
                  the budget what this plan needs (design review r1 #20). */}
              {data.currentCalorieGoal != null && data.currentCalorieGoal !== Math.round(data.computed.budgetKcal) && (
                <p className="text-sm text-muted-foreground" data-testid="plan-current-goal">{t('plan.recommendedBudget.currentGoalLabel', { value: data.currentCalorieGoal })}</p>
              )}
              {data.computed.budgetClamped && (
                <p data-status="warning" className="flex items-center gap-1 text-sm">
                  <TriangleAlert className="size-4 shrink-0" aria-hidden="true" />
                  {t('plan.recommendedBudget.clampedNotice')}
                </p>
              )}
              {/* Name the estimator: switching to Katch-McArdle is the payoff
                  for logging body fat. When a reading exists but is too old,
                  say that too, or the fallback looks like the app ignoring it. */}
              <p className="text-xs text-muted-foreground">
                {data.computed.bmrFormula === 'katch_mcardle' && composition
                  ? t('plan.recommendedBudget.formulaKatch', { lean: formatDecimal(composition.leanMass), unit: weightUnit })
                  : composition?.stale
                    ? t('plan.recommendedBudget.formulaMifflinStale', { days: composition.ageDays })
                    : t('plan.recommendedBudget.formulaMifflin')}
              </p>
            </div>
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
              <LoadingButton onClick={handleApplyBudget} loading={applying} className="w-full sm:w-auto">
                {t('plan.recommendedBudget.applyButton')}
              </LoadingButton>
              <Button asChild variant="ghost" className="w-full sm:w-auto">
                <Link to="/settings#goals">
                  {t('planSetup.goalsLink')}
                  <ArrowRight aria-hidden="true" />
                </Link>
              </Button>
            </div>
          </>
        ) : (
          <>
            <p className="text-sm text-muted-foreground">{budgetHelpText}</p>
            <Button asChild variant="ghost" className="w-full self-start sm:w-auto">
              <Link to="/settings#goals">
                {t('planSetup.goalsLink')}
                <ArrowRight aria-hidden="true" />
              </Link>
            </Button>
          </>
        )}
      </CardContent>
    </Card>
  );

  const chart = (
    <PlanChart
      variant="full"
      series={data.series}
      planCurve={data.computed?.planCurve ?? []}
      targetWeight={data.goal?.target_weight ?? null}
      showBodyFat
      healthyRange={data.healthyRange}
      weightUnit={weightUnit}
      timeZone={user?.timezone}
    />
  );

  const goal = (
    <GoalForm
      goal={data.goal}
      computed={data.computed}
      warnings={data.warnings}
      weightUnit={weightUnit}
      metricsComplete={data.metrics.complete}
    />
  );

  const metrics = <MetricsForm metrics={data.metrics} setup={needsSetup} />;

  // Keyed sections reorder rather than remount when the page leaves setup
  // (the goal or details save that completes it): a remount would drop a
  // half-typed field and its pending autosave.
  const sections: Array<[string, ReactNode]> = needsSetup
    ? [
        ['setup', <PlanSetupCard hasDetails={data.metrics.complete} hasWeight={hasWeight} hasGoal={!!data.goal} />],
        ['metrics', metrics],
        ['goal', goal],
        ['status', status],
      ]
    : [
        ['status', status],
        ['chart', chart],
        ['goal', goal],
        ['budget', budget],
        ['metrics', metrics],
      ];

  return (
    <div className="flex w-full flex-col">
      {header}
      <div className="flex flex-col gap-4 pt-4 lg:gap-6 lg:pt-0">
        {sections.map(([key, node]) => (
          <Fragment key={key}>{node}</Fragment>
        ))}
        {/* The server still sends its fixed English `disclaimer` (API contract);
            the page shows the catalog copy so it follows the UI language. */}
        <p className="text-center text-xs text-muted-foreground">{t('plan.disclaimer')}</p>
      </div>
    </div>
  );
}
