import type * as React from 'react';

/**
 * Long-form legal text: max-w-3xl, h1 in the page-title scale, h2 as section
 * heads, 16px body at a relaxed measure. Children style through the prose
 * selectors below, so the pages stay plain markup.
 */
export function LegalPage({ title, lastUpdated, children }: {
  title: string;
  lastUpdated?: string;
  children: React.ReactNode;
}) {
  return (
    <article className="mx-auto w-full max-w-3xl py-8 lg:py-12">
      <header className="mb-8 flex flex-col gap-2 border-b pb-6">
        <h1 className="text-2xl font-semibold tracking-tight lg:text-3xl">{title}</h1>
        {lastUpdated && <p className="text-sm text-muted-foreground">{lastUpdated}</p>}
      </header>
      <div
        className={[
          'flex flex-col gap-4 text-base leading-7',
          '[&_h2]:mt-6 [&_h2]:text-lg [&_h2]:font-semibold [&_h2]:tracking-tight',
          '[&_ul]:flex [&_ul]:list-disc [&_ul]:flex-col [&_ul]:gap-2 [&_ul]:pl-6',
          '[&_a]:font-medium [&_a]:underline [&_a]:underline-offset-4',
          '[&_code]:rounded [&_code]:bg-muted [&_code]:px-1 [&_code]:py-0.5 [&_code]:text-sm',
        ].join(' ')}
      >
        {children}
      </div>
    </article>
  );
}
