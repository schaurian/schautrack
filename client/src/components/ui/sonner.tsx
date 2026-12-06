import {
  CircleCheckIcon,
  InfoIcon,
  Loader2Icon,
  OctagonXIcon,
  TriangleAlertIcon,
} from "lucide-react"
import { Toaster as Sonner, type ToasterProps } from "sonner"
import { useThemePref } from "@/lib/theme"

// Rewired from next-themes to lib/theme: sonner gets the stored preference and
// resolves 'system' itself. Neutral surface, destructive text for errors.
const Toaster = ({ ...props }: ToasterProps) => {
  const [theme] = useThemePref()

  // Radix dismisses an open dialog on a pointerdown that reaches the document
  // from outside it, and the toaster lives outside every dialog: tapping Undo
  // on a toast over the Manage saved foods modal closed the modal (and the add
  // sheet under it). Stopping the event at the toaster keeps it from reaching
  // that document listener; sonner's own swipe handlers sit below and still
  // run. Covered by e2e/saved-food-undo.spec.ts.
  return (
    <div className="contents" onPointerDown={(e) => e.stopPropagation()}>
    <Sonner
      theme={theme}
      className="toaster group"
      icons={{
        success: <CircleCheckIcon className="size-4" />,
        info: <InfoIcon className="size-4" />,
        warning: <TriangleAlertIcon className="size-4" />,
        error: <OctagonXIcon className="size-4" />,
        loading: <Loader2Icon className="size-4 animate-spin" />,
      }}
      style={
        {
          "--normal-bg": "var(--popover)",
          "--normal-text": "var(--popover-foreground)",
          "--normal-border": "var(--border)",
          "--border-radius": "var(--radius)",
        } as React.CSSProperties
      }
      {...props}
    />
    </div>
  )
}

export { Toaster }
