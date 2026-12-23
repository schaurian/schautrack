import * as React from "react"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "@/lib/utils"
import { Slot } from "radix-ui"

/**
 * Disabled is a solid, neutral state — not the brand colour at half opacity,
 * which reads as muddy on the dark base. Filled buttons turn muted grey with
 * muted text; outline, ghost and link keep their surface and mute the text.
 * A loading button (LoadingButton sets aria-busy) is disabled too but keeps
 * its colours: it is working, not unavailable.
 */
const DISABLED_FILL = "not-aria-busy:disabled:bg-muted not-aria-busy:disabled:text-muted-foreground"
const DISABLED_TEXT = "not-aria-busy:disabled:text-muted-foreground"

const buttonVariants = cva(
  "inline-flex shrink-0 items-center justify-center gap-2 rounded-md text-sm font-medium whitespace-nowrap transition-all outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:pointer-events-none disabled:shadow-none aria-invalid:border-destructive aria-invalid:ring-destructive/20 dark:aria-invalid:ring-destructive/40 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
  {
    variants: {
      variant: {
        default: `bg-primary text-primary-foreground hover:bg-primary/90 ${DISABLED_FILL}`,
        destructive:
          `bg-destructive text-white hover:bg-destructive/90 focus-visible:ring-destructive/20 dark:bg-destructive/60 dark:focus-visible:ring-destructive/40 ${DISABLED_FILL}`,
        outline:
          `border bg-background shadow-xs hover:bg-accent hover:text-accent-foreground dark:border-input dark:bg-input/30 dark:hover:bg-input/50 ${DISABLED_TEXT}`,
        secondary:
          `bg-secondary text-secondary-foreground hover:bg-secondary/80 ${DISABLED_FILL}`,
        ghost:
          `hover:bg-accent hover:text-accent-foreground dark:hover:bg-accent/50 ${DISABLED_TEXT}`,
        link: `text-primary underline-offset-4 hover:underline ${DISABLED_TEXT}`,
      },
      size: {
        default: "h-11 px-4 py-2 has-[>svg]:px-3 lg:h-9",
        sm: "h-11 rounded-md gap-1.5 px-3 lg:h-8",
        lg: "h-12 rounded-md px-6 lg:h-10",
        icon: "size-11 lg:size-9",
        "icon-sm": "size-11 lg:size-8",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  }
)

function Button({
  className,
  variant = "default",
  size = "default",
  asChild = false,
  ...props
}: React.ComponentProps<"button"> &
  VariantProps<typeof buttonVariants> & {
    asChild?: boolean
  }) {
  const Comp = asChild ? Slot.Root : "button"

  return (
    <Comp
      data-slot="button"
      data-variant={variant}
      data-size={size}
      className={cn(buttonVariants({ variant, size, className }))}
      {...props}
    />
  )
}

export { Button, buttonVariants }
