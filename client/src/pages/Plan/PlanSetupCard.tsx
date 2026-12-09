import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { ArrowRight, CheckCircle2, Circle, ClipboardList } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader } from '@/components/ui/card';
import { cn } from '@/lib/utils';

/**
 * Leads the Plan page while any input to the daily budget is missing. Lists
 * the three inputs with their state; weight is logged on Today, so its step
 * links there instead of duplicating the weigh-in form.
 */
export default function PlanSetupCard({ hasDetails, hasWeight, hasGoal }: {
  hasDetails: boolean;
  hasWeight: boolean;
  hasGoal: boolean;
}) {
  const { t } = useTranslation('dashboard');
  const steps = [
    { key: 'details', done: hasDetails, label: t('plan.metricsForm.title') },
    { key: 'weight', done: hasWeight, label: t('plan.status.currentWeightLabel') },
    { key: 'goal', done: hasGoal, label: t('plan.goalForm.title') },
  ];

  return (
    <Card data-testid="plan-setup-card" className="gap-4 py-4 lg:py-6">
      <CardHeader className="grid-cols-[auto_1fr] items-start gap-x-3 gap-y-1 px-4 lg:px-6">
        <div className="row-span-2 grid size-10 place-items-center rounded-full border bg-muted">
          <ClipboardList className="size-5 text-muted-foreground" aria-hidden="true" />
        </div>
        <h2 className="text-base font-semibold">{t('planSetup.title')}</h2>
        <CardDescription>{t('planSetup.body')}</CardDescription>
      </CardHeader>
      <CardContent className="px-4 lg:px-6">
        <ol className="flex flex-col divide-y rounded-lg border">
          {steps.map((step) => {
            const Icon = step.done ? CheckCircle2 : Circle;
            return (
              <li key={step.key} data-step={step.key} data-done={step.done} className="flex min-h-12 items-center gap-3 px-3 py-2">
                <Icon className={cn('size-5 shrink-0', step.done ? 'text-foreground' : 'text-muted-foreground')} aria-hidden="true" />
                {/* Muted beside its check, never struck through: that read as deleted (design review r1 #20). */}
                <span className={cn('flex-1 text-sm', step.done && 'text-muted-foreground')}>{step.label}</span>
                {step.key === 'weight' && !step.done && (
                  <Button asChild variant="outline" size="sm">
                    <Link to="/dashboard">
                      {t('nav.today', { ns: 'common' })}
                      <ArrowRight aria-hidden="true" />
                    </Link>
                  </Button>
                )}
              </li>
            );
          })}
        </ol>
      </CardContent>
    </Card>
  );
}
