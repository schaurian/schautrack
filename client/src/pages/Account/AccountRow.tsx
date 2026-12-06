import type * as React from 'react';
import { useId } from 'react';
import { Link } from 'react-router';
import { ChevronRight, Loader2 } from 'lucide-react';
import { cn } from '@/lib/utils';

interface BaseProps {
  label: string;
  /** Current state on the right ("On", "2 passkeys", an email). */
  value?: React.ReactNode;
  description?: string;
  icon?: React.ComponentType<{ className?: string }>;
  loading?: boolean;
  'data-testid'?: string;
}

type Props = BaseProps & ({ onClick: () => void; to?: never } | { to: string; onClick?: never } | { onClick?: never; to?: never });

const rowClass = 'relative flex min-h-14 w-full items-center gap-3 px-4 py-2 text-left lg:px-6';
const interactiveRowClass = 'transition-colors hover:bg-accent/60 has-[:focus-visible]:bg-accent/60';
// The control's ::before covers the whole row, so the row is one big target
// while the accessible name stays the label alone (value and description
// describe it). Keeping them outside the control is what lets the visible
// label and the name match.
const hitClass =
  'text-left font-medium outline-none before:absolute before:inset-0 before:content-[""] focus-visible:before:ring-[3px] focus-visible:before:ring-ring/50 focus-visible:before:ring-inset';

/**
 * One line in an Account group. Its accessible name is the label alone, so
 * "Export JSON" or "Two-Factor Authentication" stay stable names; the value
 * and description describe it. A row with neither onClick nor to is static
 * (e.g. the email of an SSO-only account).
 */
export function AccountRow({ label, value, description, icon: Icon, loading, onClick, to, 'data-testid': testId }: Props) {
  const descId = useId();
  const valueId = useId();
  const describedBy = [value !== undefined ? valueId : '', description ? descId : ''].filter(Boolean).join(' ') || undefined;
  const interactive = !!onClick || !!to;

  let control: React.ReactNode;
  if (to) {
    control = <Link to={to} className={hitClass} aria-describedby={describedBy} data-testid={testId}>{label}</Link>;
  } else if (onClick) {
    control = (
      <button
        type="button"
        onClick={onClick}
        disabled={loading}
        aria-busy={loading || undefined}
        aria-describedby={describedBy}
        className={cn(hitClass, 'disabled:cursor-progress')}
        data-testid={testId}
      >
        {label}
      </button>
    );
  } else {
    control = <span className="font-medium" data-testid={testId}>{label}</span>;
  }

  return (
    <div className={cn(rowClass, interactive && interactiveRowClass)}>
      {Icon && <Icon className="relative size-5 shrink-0 text-muted-foreground pointer-events-none" aria-hidden="true" />}
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        {control}
        {description && <span id={descId} className="relative text-sm text-muted-foreground pointer-events-none">{description}</span>}
      </div>
      {value !== undefined && (
        <span id={valueId} className="relative max-w-[45%] truncate text-sm text-muted-foreground pointer-events-none">{value}</span>
      )}
      {loading ? (
        <Loader2 className="relative size-4 shrink-0 animate-spin text-muted-foreground" aria-hidden="true" />
      ) : (
        interactive && <ChevronRight className="relative size-4 shrink-0 text-muted-foreground pointer-events-none" aria-hidden="true" />
      )}
    </div>
  );
}

/** A bordered, divided group of AccountRows. */
export function RowGroup({ children }: { children: React.ReactNode }) {
  return <div className="flex flex-col divide-y overflow-hidden rounded-xl border bg-card text-card-foreground">{children}</div>;
}
