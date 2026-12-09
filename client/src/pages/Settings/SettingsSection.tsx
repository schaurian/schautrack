import type * as React from 'react';
import { useId } from 'react';
import { Card } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { cn } from '@/lib/utils';

/**
 * One titled group on the Settings or Account page. The id is the anchor the
 * section nav and deep links (/settings#goals) scroll to; scroll-mt keeps the
 * title clear of the sticky mobile app bar.
 */
export function SettingsSection({ id, title, description, children, className }: {
  id?: string;
  title: string;
  description?: string;
  children: React.ReactNode;
  className?: string;
}) {
  const headingId = useId();
  return (
    <section id={id} aria-labelledby={headingId} className={cn('flex scroll-mt-36 flex-col gap-3 lg:scroll-mt-8', className)}>
      {/* Flush with the cards below: the old px-1 set every heading off the card edge (review r1 P3). */}
      <div className="flex flex-col gap-0.5" data-testid="settings-section-header">
        <h2 id={headingId} className="text-lg font-semibold tracking-tight">{title}</h2>
        {description && <p className="text-sm text-muted-foreground">{description}</p>}
      </div>
      {children}
    </section>
  );
}

/** A bordered group of rows or a form, with the plan's card padding. */
export function SettingsCard({ title, description, action, children, className, ...props }: {
  title?: string;
  description?: React.ReactNode;
  action?: React.ReactNode;
  children?: React.ReactNode;
  className?: string;
} & Omit<React.HTMLAttributes<HTMLDivElement>, 'title'>) {
  return (
    <Card className={cn('gap-4 p-4 shadow-none lg:p-6', className)} {...props}>
      {(title || action) && (
        <div className="flex items-start justify-between gap-3">
          <div className="flex min-w-0 flex-col gap-1">
            {title && <h3 className="text-base font-semibold">{title}</h3>}
            {description && <div className="text-sm text-muted-foreground">{description}</div>}
          </div>
          {action}
        </div>
      )}
      {children}
    </Card>
  );
}

/**
 * A label + description with a Switch on the right. The whole label is the
 * hit area, so the row is a 44px target even though the switch itself is small.
 */
export function SwitchRow({ label, description, checked, onCheckedChange, disabled, className, ...props }: {
  label: string;
  description?: string;
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
  disabled?: boolean;
  className?: string;
} & Omit<React.HTMLAttributes<HTMLDivElement>, 'onChange'>) {
  const id = useId();
  const descId = useId();
  return (
    <div className={cn('flex items-center justify-between gap-4', className)} {...props}>
      <Label htmlFor={id} className="flex min-h-11 flex-1 cursor-pointer flex-col items-start justify-center gap-1 py-1">
        <span className="text-base font-medium lg:text-sm">{label}</span>
        {description && <span id={descId} className="text-sm font-normal leading-snug text-muted-foreground">{description}</span>}
      </Label>
      <Switch
        id={id}
        checked={checked}
        onCheckedChange={onCheckedChange}
        disabled={disabled}
        aria-label={label}
        aria-describedby={description ? descId : undefined}
      />
    </div>
  );
}
