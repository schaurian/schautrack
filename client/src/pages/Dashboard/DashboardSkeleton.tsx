import { useTranslation } from 'react-i18next';
import { Skeleton } from '@/components/ui/skeleton';

const card = 'rounded-xl border bg-card p-4 lg:p-6';

/** Loading placeholder with the dashboard's own blocks: header, summary, entries, then the day cards. */
export default function DashboardSkeleton() {
  const { t } = useTranslation('common');
  return (
    <div role="status" aria-busy="true" data-testid="dashboard-skeleton" className="flex flex-col gap-4 lg:gap-6">
      <span className="sr-only">{t('ui.loading')}</span>
      <div className="flex items-center justify-between gap-3 pt-3 lg:pt-8">
        <Skeleton className="h-8 w-24" />
        <div className="flex items-center gap-2">
          <Skeleton className="size-11 lg:size-9" />
          <Skeleton className="h-11 w-24 lg:h-9" />
          <Skeleton className="size-11 lg:size-9" />
        </div>
      </div>
      <div className="grid gap-4 lg:grid-cols-12 lg:gap-6">
        <div className="flex flex-col gap-4 lg:col-span-7 lg:gap-6">
          <div className={`flex items-center gap-5 ${card}`}>
            <Skeleton className="size-28 shrink-0 rounded-full" />
            <div className="flex flex-1 flex-col gap-4">
              {[0, 1, 2].map((i) => (
                <div key={i} className="flex flex-col gap-1.5">
                  <Skeleton className="h-4 w-1/2" />
                  <Skeleton className="h-2 w-full" />
                </div>
              ))}
            </div>
          </div>
          <div className={`flex flex-col gap-4 ${card}`}>
            <Skeleton className="h-5 w-20" />
            {[0, 1, 2].map((i) => (
              <div key={i} className="flex flex-col gap-1.5">
                <div className="flex items-center gap-3">
                  <Skeleton className="h-5 flex-1" />
                  <Skeleton className="h-5 w-16" />
                </div>
                <Skeleton className="h-3 w-32" />
              </div>
            ))}
          </div>
        </div>
        <div className="flex flex-col gap-4 lg:col-span-5 lg:gap-6">
          <div className={`flex flex-col gap-3 ${card}`}>
            <Skeleton className="h-5 w-20" />
            <Skeleton className="h-6 w-full" />
            <Skeleton className="h-6 w-4/5" />
          </div>
          <div className={`flex items-center justify-between ${card}`}>
            <Skeleton className="h-10 w-32" />
            <Skeleton className="h-11 w-28 lg:h-8" />
          </div>
          <div className={card}>
            <Skeleton className="h-5 w-24" />
          </div>
        </div>
      </div>
    </div>
  );
}
