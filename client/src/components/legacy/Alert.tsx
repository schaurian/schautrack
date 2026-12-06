import * as React from 'react';
import { cn } from '@/lib/utils';

interface AlertProps extends React.HTMLAttributes<HTMLDivElement> {
  type?: 'success' | 'error' | 'warning';
  message?: string;
}

const Alert = React.forwardRef<HTMLDivElement, AlertProps>(
  ({ className, type = 'error', message, children, ...props }, ref) => (
    <div
      ref={ref}
      role="alert"
      className={cn(
        'relative w-full rounded-md border px-4 py-3 text-sm',
        {
          'border-border bg-card text-card-foreground': type === 'success' || type === 'warning',
          'border-destructive/50 bg-card text-destructive': type === 'error',
        },
        className
      )}
      {...props}
    >
      {message || children}
    </div>
  )
);
Alert.displayName = 'Alert';

export { Alert };
export default Alert;
