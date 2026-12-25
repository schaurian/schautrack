import { createContext, useContext, useEffect } from 'react';

/**
 * What the confirm says when someone tries to close a dialog that still shows
 * a one-time secret (a new API token, fresh 2FA backup codes).
 */
export interface CloseGuard {
  title: string;
  description: string;
  /** The destructive action's label, e.g. "Close without saving". */
  confirm: string;
}

export const DialogCloseGuardContext = createContext<((guard: CloseGuard | null) => void) | null>(null);

/**
 * While `guard` is set, every way of closing the enclosing ResponsiveDialog
 * (X, Escape, a press outside, a drawer drag, phone Back) asks first instead
 * of silently discarding what is on screen. Pass null once the secret is
 * dismissed with the component's own "Done". Outside a ResponsiveDialog it
 * does nothing.
 */
export function useDialogCloseGuard(guard: CloseGuard | null): void {
  const set = useContext(DialogCloseGuardContext);
  const title = guard?.title;
  const description = guard?.description;
  const confirm = guard?.confirm;
  useEffect(() => {
    if (!set) return;
    set(title !== undefined && description !== undefined && confirm !== undefined ? { title, description, confirm } : null);
    return () => set(null);
  }, [set, title, description, confirm]);
}
