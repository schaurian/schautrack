import { cn } from '@/lib/utils';

/**
 * The Schautrack mark: a plate with a crossed fork and spoon on the purple
 * brand tile, as on the app icon. The tile and the mark come from the --brand
 * tokens, which match public/logo.svg (favicons, store images) in both themes.
 * The tile's edge is --brand-border: the fill itself on light, a lighter purple
 * on dark so the tile still separates from the grey surface at 3:1.
 */
export function Logo({ className, title }: { className?: string; title?: string }) {
  return (
    <svg
      viewBox="0 0 32 32"
      className={cn('size-8', className)}
      role={title ? 'img' : undefined}
      aria-hidden={title ? undefined : true}
      aria-label={title}
    >
      <rect
        x="0.5"
        y="0.5"
        width="31"
        height="31"
        rx="6.5"
        fill="var(--brand)"
        stroke="var(--brand-border)"
        strokeWidth={1}
      />
      <g
        transform="translate(5 5) scale(0.6875)"
        fill="none"
        stroke="var(--brand-foreground)"
        strokeWidth={2.4}
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        <circle cx="16" cy="16" r="14" />
        <path d="M13.8 13.8 22 22" />
        <ellipse cx="11.5" cy="11.5" rx="3.6" ry="2.3" transform="rotate(45 11.5 11.5)" />
        <path d="M18.5 13.5 10 22" />
        <path d="M17.1 12.1 19.9 14.9" />
        <path d="M17.1 12.1 20.3 8.9 M18.5 13.5 21.7 10.3 M19.9 14.9 23.1 11.7" strokeWidth={1.5} />
      </g>
    </svg>
  );
}

export default Logo;
