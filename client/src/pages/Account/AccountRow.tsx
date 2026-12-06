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

const rowClass =
  'flex min-h-14 w-full items-center gap-3 px-4 py-2 text-left outline-none transition-colors focus-visible:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:ring-inset lg:px-6';

/**
 * One line in an Account group. Its accessible name is the label alone, so
 * "Export JSON" or "Two-Factor Authentication" stay stable names; the value and
 * description spans describe it. A row with neither onClick nor to
 * is static (e.g. the email of an SSO-only account).
 */
export function AccountRow({ label, value, description, icon: Icon, loading, onClick, to, 'data-testid': testId }: Props) {
  const labelId = useId();
  const descId = useId();
  const valueId = useId();
  const interactive = !!onClick || !!to;
  const describedBy = [value !== undefined ? valueId : '', description ? descId : ''].filter(Boolean).join(' ') || undefined;

  const inner = (
    <>
      {Icon && <Icon className="size-5 shrink-0 text-muted-foreground" aria-hidden="true" />}
      <span className="flex min-w-0 flex-1 flex-col gap-0.5">
        <span id={labelId} className="font-medium">{label}</span>
        {description && <span id={descId} className="text-sm text-muted-foreground">{description}</span>}
      </span>
      {value !== undefined && <span id={valueId} className="max-w-[45%] truncate text-sm text-muted-foreground">{value}</span>}
      {loading ? (
        <Loader2 className="size-4 shrink-0 animate-spin text-muted-foreground" aria-hidden="true" />
      ) : (
        interactive && <ChevronRight className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
      )}
    </>
  );

  const a11y = { 'aria-labelledby': labelId, 'aria-describedby': describedBy };

  if (to) {
    return (
      <Link to={to} className={cn(rowClass, 'hover:bg-accent')} data-testid={testId} {...a11y}>
        {inner}
      </Link>
    );
  }
  if (onClick) {
    return (
      <button type="button" onClick={onClick} disabled={loading} aria-busy={loading || undefined} className={cn(rowClass, 'hover:bg-accent disabled:opacity-100')} data-testid={testId} {...a11y}>
        {inner}
      </button>
    );
  }
  return (
    <div className={rowClass} data-testid={testId}>
      {inner}
    </div>
  );
}

/** A bordered, divided group of AccountRows. */
export function RowGroup({ children }: { children: React.ReactNode }) {
  return <div className="flex flex-col divide-y overflow-hidden rounded-xl border bg-card text-card-foreground">{children}</div>;
}
