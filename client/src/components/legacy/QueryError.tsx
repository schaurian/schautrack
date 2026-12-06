import { ErrorState } from '@/components/app/ErrorState';

interface QueryErrorProps {
  /** The error thrown by the failed query (shown under "Details"). */
  error?: unknown;
  /** Re-run the failed query. */
  onRetry: () => void;
  /** Whether a retry is currently in flight (drives the button spinner). */
  retrying?: boolean;
}

/**
 * Legacy bridge: the pages that still import QueryError get the redesign's
 * ErrorState (title, body, "Try again", raw message under "Details") instead of
 * a red box with the raw message. Lanes switch to ErrorState directly; Final
 * deletes this file.
 */
export function QueryError({ error, onRetry, retrying }: QueryErrorProps) {
  return <ErrorState error={error} onRetry={onRetry} retrying={retrying} />;
}

export default QueryError;
