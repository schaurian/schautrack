import type * as React from 'react';
import { Loader2 } from 'lucide-react';
import { Button } from '@/components/ui/button';

/** A Button that shows a spinner, is disabled and marks itself busy while `loading`. */
export function LoadingButton({ loading, disabled, children, ...props }: React.ComponentProps<typeof Button> & { loading?: boolean }) {
  return (
    <Button disabled={disabled || loading} aria-busy={loading || undefined} {...props}>
      {loading && <Loader2 className="animate-spin" aria-hidden="true" />}
      {children}
    </Button>
  );
}

export default LoadingButton;
