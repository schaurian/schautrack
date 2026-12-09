import type { ComponentProps } from 'react';
import { Input } from '@/components/ui/input';
import { formatDay } from '@/lib/format';
import { cn } from '@/lib/utils';

/**
 * A native date input that reads like the rest of the app: at rest it shows
 * the day in the UI language ("Dec 9, 2026", as the apps do) instead of the
 * browser's "12/09/2026", and a click opens the browser's calendar. While it
 * has focus the native fields show, so typing a date still works. The value
 * stays "YYYY-MM-DD" (design review r1 P3).
 */
export function DateInput({ value, className, onClick, wrapperClassName, ...props }: Omit<ComponentProps<'input'>, 'type' | 'value'> & {
  value: string;
  wrapperClassName?: string;
}) {
  const label = value ? formatDay(value) : '';
  return (
    <div className={cn('relative', wrapperClassName)}>
      <Input
        {...props}
        type="date"
        value={value}
        className={cn('peer', label && 'text-transparent focus:text-foreground', className)}
        onClick={(e) => {
          // A click anywhere in the field opens the calendar, not only the icon.
          try {
            e.currentTarget.showPicker?.();
          } catch {
            // Not allowed here (cross-origin frame, readonly): the field still types.
          }
          onClick?.(e);
        }}
      />
      {label && (
        <span
          aria-hidden="true"
          data-testid="date-input-label"
          className="pointer-events-none absolute inset-y-0 left-3 flex items-center text-base whitespace-nowrap tabular-nums peer-focus:hidden lg:text-sm"
        >
          {label}
        </span>
      )}
    </div>
  );
}
