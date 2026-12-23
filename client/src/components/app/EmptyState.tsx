import type * as React from 'react';
import type { LucideIcon } from 'lucide-react';

/**
 * Centred icon, title, optional body and one action, for a list or page with
 * nothing in it yet. The title is an h2 under a page's h1; a page that is
 * nothing but this state (Not found) makes it the h1 with `titleAs`, at the
 * same size.
 */
export function EmptyState({ icon: Icon, title, titleAs: Title = 'h2', body, action }: {
  icon: LucideIcon;
  title: string;
  titleAs?: 'h1' | 'h2';
  body?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center gap-3 px-4 py-12 text-center">
      <div className="grid size-12 place-items-center rounded-full border bg-muted">
        <Icon className="size-6 text-muted-foreground" aria-hidden="true" />
      </div>
      <div className="flex max-w-sm flex-col gap-1">
        <Title className="text-base font-semibold">{title}</Title>
        {body && <p className="text-sm text-muted-foreground">{body}</p>}
      </div>
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export default EmptyState;
