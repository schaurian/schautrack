import { create } from 'zustand';
import { toast } from 'sonner';

export interface ToastAction {
  label: string;
  onClick: () => void;
}

type ToastType = 'success' | 'error' | 'info';

/** A toast currently on screen. sonner renders it; the store keeps this record. */
export interface Toast {
  id: string | number;
  type: ToastType;
  message: string;
  action?: ToastAction;
  duration: number;
  /** Toasts sharing a replace key hold one slot: a newer one takes it over. */
  replaceKey?: string;
}

export interface ToastOptions {
  /**
   * One toast per key: a new toast with the same key replaces the visible one
   * (content swapped, timer restarted) instead of stacking under it.
   */
  replaceKey?: string;
  /**
   * Click-time order from nextToastSeq(). A keyed toast whose seq is older than
   * the one already shown for its key is dropped, so a slow response to an
   * earlier click cannot take the slot from a later click's toast.
   */
  seq?: number;
}

interface ToastState {
  /** What is on screen now (sonner owns rendering, timers and hover pause). */
  toasts: Toast[];
  addToast: (type: ToastType, message: string, action?: ToastAction, options?: ToastOptions) => void;
  removeToast: (id: string | number) => void;
  /**
   * Dismiss every toast. Called when the signed-in account changes: an Undo
   * left on screen would otherwise run its write in the next account.
   */
  clearToasts: () => void;
}

const DEFAULT_DURATION = 5000;
// Errors and toasts carrying an action (e.g. Undo) linger longer so users with
// motor or cognitive impairments have time to read and act on them.
const LONG_DURATION = 10000;

// Highest seq shown so far per replace key.
const shownSeq = new Map<string, number>();

let seqCounter = 0;

/** Take a sequence number at click time; pass it as ToastOptions.seq. */
export const nextToastSeq = () => ++seqCounter;

export const useToastStore = create<ToastState>((set) => {
  const forget = (id: string | number) =>
    set((state) => ({ toasts: state.toasts.filter((t) => t.id !== id) }));

  return {
    toasts: [],
    addToast: (type, message, action, options) => {
      const replaceKey = options?.replaceKey;
      if (replaceKey !== undefined && options?.seq !== undefined) {
        const shown = shownSeq.get(replaceKey);
        if (shown !== undefined && options.seq < shown) return; // a slow earlier click never takes a newer slot
        shownSeq.set(replaceKey, options.seq);
      }
      const duration = type === 'error' || action ? LONG_DURATION : DEFAULT_DURATION;
      // A keyed toast reuses its key's slot: deleting entries in a row shows
      // only the latest delete and its Undo. Identical plain notices share one
      // slot too (autosave fires one "Saved" per change). Toasts with an action
      // and no key each get their own: each Undo is for a different write.
      const fixedId = replaceKey !== undefined ? `k:${replaceKey}` : action ? undefined : `m:${type}:${message}`;
      const show = type === 'error' ? toast.error : type === 'success' ? toast.success : toast.info;
      const id = show(message, {
        id: fixedId,
        duration,
        action: action && { label: action.label, onClick: action.onClick },
        onDismiss: (t) => forget(t.id),
        onAutoClose: (t) => forget(t.id),
      });
      const record: Toast = { id, type, message, action, duration, replaceKey };
      set((state) => ({ toasts: [...state.toasts.filter((t) => t.id !== id), record] }));
    },
    removeToast: (id) => {
      toast.dismiss(id);
      forget(id);
    },
    clearToasts: () => {
      toast.dismiss();
      shownSeq.clear();
      set({ toasts: [] });
    },
  };
});
