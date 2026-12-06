import { cn } from '@/lib/utils';

/**
 * The Schautrack mark: a plate (circle outline) with a crossed fork and spoon.
 * Monochrome, drawn in currentColor; public/logo.svg is the same mark white on
 * black for favicons and the store/OG images.
 */
export function Logo({ className, title }: { className?: string; title?: string }) {
  return (
    <svg
      viewBox="0 0 32 32"
      className={cn('size-8', className)}
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      role={title ? 'img' : undefined}
      aria-hidden={title ? undefined : true}
      aria-label={title}
    >
      <circle cx="16" cy="16" r="14" />
      <path d="M13.8 13.8 22 22" />
      <ellipse cx="11.5" cy="11.5" rx="3.6" ry="2.3" transform="rotate(45 11.5 11.5)" />
      <path d="M18.5 13.5 10 22" />
      <path d="M17.1 12.1 19.9 14.9" />
      <path d="M17.1 12.1 20.3 8.9 M18.5 13.5 21.7 10.3 M19.9 14.9 23.1 11.7" strokeWidth={1.25} />
    </svg>
  );
}

export default Logo;
