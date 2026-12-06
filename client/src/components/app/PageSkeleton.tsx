import { useTranslation } from 'react-i18next';
import { Skeleton } from '@/components/ui/skeleton';

/** Loading placeholder shaped like the page that is coming. */
export function PageSkeleton({ variant }: { variant: 'dashboard' | 'list' | 'form' }) {
  const { t } = useTranslation('common');
  return (
    <div role="status" aria-busy="true" className="flex flex-col gap-4 py-4 lg:gap-6 lg:py-8">
      <span className="sr-only">{t('ui.loading')}</span>
      <Skeleton className="h-8 w-40" />
      {variant === 'dashboard' && (
        <div className="grid gap-4 lg:grid-cols-[1fr_20rem] lg:gap-6">
          <div className="flex flex-col gap-4">
            <div className="flex items-center gap-5 rounded-xl border p-4 lg:p-6">
              <Skeleton className="size-28 rounded-full" />
              <div className="flex flex-1 flex-col gap-3">
                <Skeleton className="h-3 w-full" />
                <Skeleton className="h-3 w-4/5" />
                <Skeleton className="h-3 w-3/5" />
              </div>
            </div>
            {[0, 1, 2].map((i) => (
              <Skeleton key={i} className="h-14 w-full rounded-xl" />
            ))}
          </div>
          <div className="flex flex-col gap-4">
            <Skeleton className="h-32 w-full rounded-xl" />
            <Skeleton className="h-24 w-full rounded-xl" />
          </div>
        </div>
      )}
      {variant === 'list' &&
        [0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-16 w-full rounded-xl" />)}
      {variant === 'form' && (
        <div className="flex max-w-3xl flex-col gap-4 rounded-xl border p-4 lg:p-6">
          {[0, 1, 2].map((i) => (
            <div key={i} className="flex flex-col gap-2">
              <Skeleton className="h-4 w-24" />
              <Skeleton className="h-11 w-full lg:h-9" />
            </div>
          ))}
          <Skeleton className="h-11 w-32 lg:h-9" />
        </div>
      )}
    </div>
  );
}

export default PageSkeleton;
