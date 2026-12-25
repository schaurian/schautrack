import { Suspense } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router';
import { useTranslation } from 'react-i18next';
import { getPlan } from '@/api/plan';
import { ChevronRight } from 'lucide-react';
import { formatDecimal } from '@/lib/format';
import { Badge } from '@/components/ui/badge';
import { STATUS_BADGE, type Status } from '@/lib/status';
import { lazyRoute } from '@/lib/lazyRoute';

// The spark is the only thing on the dashboard that needs recharts (~125 KB
// gzipped, the biggest chunk in the app). Loading it lazily keeps it off the
// dashboard's critical path: accounts without an active goal never fetch it,
// and the rest render the card first and the curve a moment later.
// `npm run size` (client/scripts/check-bundle-size.mjs) fails the build if
// recharts lands in the dashboard's initial JS again.
const PlanChart = lazyRoute(() => import('../Plan/PlanChart'));

interface Props {
  weightUnit: string;
}

export default function PlanCard({ weightUnit: contextUnit }: Props) {
  const { t } = useTranslation('dashboard');
  const { data } = useQuery({ queryKey: ['plan'], queryFn: getPlan });

  // Label from the plan payload, not from the dashboard's copy of the account
  // setting (#410). The server already converted these numbers and said which
  // unit they are in; the prop is only a fallback for a server that predates
  // the field.
  const weightUnit = data?.unit || contextUnit;

  // Trend labels mirror Plan.tsx (not exported there), in the status colours:
  // green on track, amber off pace or the wrong way (red is for limits only).
  const TREND_STATUS: Record<string, { label: string; status: Status }> = {
    ahead: { label: t('plan.card.trend.ahead'), status: 'success' },
    on_track: { label: t('plan.card.trend.onTrack'), status: 'success' },
    behind: { label: t('plan.card.trend.behind'), status: 'warning' },
    stalled: { label: t('plan.card.trend.stalled'), status: 'warning' },
    wrong_direction: { label: t('plan.card.trend.wrongDirection'), status: 'warning' },
    insufficient_data: { label: t('plan.card.trend.insufficientData'), status: 'none' },
  };

  if (data?.goal?.status !== 'active') return null;

  const { goal } = data;

  // Same formula as Plan.tsx: percent covered of (start -> target), clamped.
  let progressPct: number | null = null;
  if (data.currentWeight != null) {
    const span = goal.target_weight - goal.start_weight;
    if (span !== 0) {
      progressPct = Math.min(Math.max(((data.currentWeight - goal.start_weight) / span) * 100, 0), 100);
    }
  }

  const trend = data.trend?.status ? TREND_STATUS[data.trend.status] : null;

  return (
    <Link
      to="/plan"
      className="block rounded-xl border bg-card p-4 text-card-foreground no-underline outline-none transition-colors hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50 lg:p-6"
    >
      <section aria-labelledby="plan-card-heading" className="flex flex-col gap-3">
        <div className="flex items-center justify-between gap-2">
          <h2 id="plan-card-heading" className="text-base font-semibold">{t('plan.card.title')}</h2>
          <div className="flex items-center gap-1">
            {trend && <Badge variant="outline" data-status={trend.status} className={STATUS_BADGE[trend.status]}>{trend.label}</Badge>}
            <ChevronRight className="size-4 text-muted-foreground" aria-hidden="true" />
          </div>
        </div>
        <div className="text-2xl font-semibold tabular-nums">
          {data.currentWeight != null ? formatDecimal(data.currentWeight) : '—'}
          <span className="text-sm font-normal text-muted-foreground"> {weightUnit}</span>
          <span className="mx-1.5 font-normal text-muted-foreground">&rarr;</span>
          {formatDecimal(goal.target_weight)}
          <span className="text-sm font-normal text-muted-foreground"> {weightUnit}</span>
        </div>

        {progressPct != null && (
          <div>
            <div className="mb-1 text-sm text-muted-foreground">
              {t('plan.percentToGoal', { percent: progressPct.toFixed(0) })}
            </div>
            <div className="h-2 overflow-hidden rounded-full bg-muted">
              <div className="h-full rounded-full bg-foreground transition-[width] duration-300" style={{ width: `${progressPct}%` }} />
            </div>
          </div>
        )}

        {/* Same height as the spark (h-16), so the card does not jump. */}
        <Suspense fallback={<div className="h-16 w-full" aria-hidden="true" />}>
        <PlanChart
          variant="spark"
          series={data.series}
          planCurve={[]}
          targetWeight={goal.target_weight}
          healthyRange={data.healthyRange}
          weightUnit={weightUnit}
        />
        </Suspense>
      </section>
    </Link>
  );
}
