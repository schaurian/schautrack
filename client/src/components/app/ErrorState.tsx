import { useSyncExternalStore } from 'react';
import { AlertCircle, ChevronDown } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Card } from '@/components/ui/card';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { LoadingButton } from './LoadingButton';

function subscribe(cb: () => void) {
  window.addEventListener('online', cb);
  window.addEventListener('offline', cb);
  return () => {
    window.removeEventListener('online', cb);
    window.removeEventListener('offline', cb);
  };
}

/**
 * A query that failed to load: what happened, a primary "Try again", and the
 * raw message tucked under "Details". Offline gets its own hint. Replaces
 * legacy QueryError.
 */
export function ErrorState({ error, onRetry, retrying }: { error: unknown; onRetry: () => void; retrying?: boolean }) {
  const { t } = useTranslation('common');
  const online = useSyncExternalStore(subscribe, () => navigator.onLine, () => true);
  const detail = error instanceof Error && error.message ? error.message : typeof error === 'string' ? error : '';

  return (
    <Card role="alert" className="mx-auto my-8 flex max-w-md flex-col items-center gap-4 p-6 text-center">
      <AlertCircle className="size-8 text-muted-foreground" aria-hidden="true" />
      <div className="flex flex-col gap-1">
        <h2 className="text-base font-semibold">{t('ui.errorState.title')}</h2>
        <p className="text-sm text-muted-foreground">{online ? t('ui.errorState.body') : t('queryError.offline')}</p>
      </div>
      <LoadingButton onClick={onRetry} loading={retrying}>
        {t('ui.errorState.retry')}
      </LoadingButton>
      {detail && (
        <Collapsible className="w-full">
          <CollapsibleTrigger className="group mx-auto flex min-h-11 items-center gap-1 text-sm text-muted-foreground hover:text-foreground lg:min-h-8">
            {t('ui.errorState.details')}
            <ChevronDown className="size-4 transition-transform group-data-[state=open]:rotate-180" aria-hidden="true" />
          </CollapsibleTrigger>
          <CollapsibleContent>
            <pre className="mt-2 overflow-x-auto rounded-md bg-muted p-3 text-left font-mono text-xs whitespace-pre-wrap text-muted-foreground">
              {detail}
            </pre>
          </CollapsibleContent>
        </Collapsible>
      )}
    </Card>
  );
}

export default ErrorState;
