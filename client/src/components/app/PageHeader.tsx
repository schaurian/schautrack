import type * as React from 'react';
import { cn } from '@/lib/utils';

/**
 * The page title. Below lg it is the sticky top app bar; at lg a static header
 * row. `children` renders under the title row (e.g. the dashboard's view
 * switcher), `actions` to its right.
 */
export function PageHeader({ title, titleClassName, description, actions, children }: {
  title: string;
  titleClassName?: string;
  description?: string;
  actions?: React.ReactNode;
  children?: React.ReactNode;
}) {
  return (
    <header className="sticky top-0 z-30 -mx-4 border-b bg-background/95 px-4 pt-[calc(0.75rem+env(safe-area-inset-top))] pb-3 backdrop-blur lg:static lg:mx-0 lg:border-b-0 lg:bg-transparent lg:px-0 lg:pt-8 lg:pb-6 lg:backdrop-blur-none">
      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0">
          <h1 className={cn('truncate text-2xl font-semibold tracking-tight', titleClassName)}>{title}</h1>
          {description && <p className="mt-0.5 text-sm text-muted-foreground">{description}</p>}
        </div>
        {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
      </div>
      {children && <div className="mt-3">{children}</div>}
    </header>
  );
}

export default PageHeader;
