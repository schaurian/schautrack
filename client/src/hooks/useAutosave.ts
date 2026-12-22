import { useEffect, useRef, useCallback, useState } from 'react';
import { useToastStore } from '@/stores/toastStore';
import i18n from '@/i18n';

/**
 * Auto-save hook. Calls `saveFn` after `delay`ms of no changes.
 * Returns `status`: 'idle' | 'saving' | 'saved' | 'error'.
 */
export function useAutosave<T>(
  data: T,
  saveFn: (data: T) => Promise<void>,
  opts: { delay?: number; enabled?: boolean } = {}
) {
  const { delay = 800, enabled = true } = opts;
  const addToast = useToastStore((s) => s.addToast);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const savedTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const initialRef = useRef(true);
  const savingRef = useRef(false);
  const pendingRef = useRef(false);
  const latestDataRef = useRef(data);
  latestDataRef.current = data;
  const [status, setStatus] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle');

  const save = useCallback(async () => {
    if (savingRef.current) {
      // A save is in flight — remember that newer data arrived and save
      // again once it completes, instead of silently dropping the change.
      pendingRef.current = true;
      return;
    }
    savingRef.current = true;
    setStatus('saving');
    try {
      await saveFn(latestDataRef.current);
      setStatus('saved');
      // Confirmation belongs in the toast stack with every other one, rather
      // than as a label inside whichever card happened to change.
      addToast('success', i18n.t('status.saved', { ns: 'settings' }));
      if (savedTimerRef.current) clearTimeout(savedTimerRef.current);
      savedTimerRef.current = setTimeout(() => setStatus('idle'), 2000);
    } catch (err) {
      setStatus('error');
      addToast('error', err instanceof Error ? err.message : i18n.t('errors.failedToSave', { ns: 'common' }));
    }
    savingRef.current = false;
    if (pendingRef.current) {
      pendingRef.current = false;
      saveRef.current();
    }
  }, [saveFn, addToast]);

  const saveRef = useRef(save);
  // eslint-disable-next-line react-hooks/immutability -- latest-ref pattern: the armed timer must call the newest save without re-arming on every render
  saveRef.current = save;

  // A change is waiting on the debounce timer and has not been saved yet.
  const dirtyRef = useRef(false);

  useEffect(() => {
    // Skip the initial render (don't save on mount)
    if (initialRef.current) {
      initialRef.current = false;
      return;
    }
    dirtyRef.current = false;
    if (!enabled) return;

    if (timerRef.current) clearTimeout(timerRef.current);
    dirtyRef.current = true;
    timerRef.current = setTimeout(() => {
      dirtyRef.current = false;
      void saveRef.current();
    }, delay);

    return () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    };

  }, [data, delay, enabled]);

  // Leaving the page (unmount) within the debounce window must not drop the
  // last change: flush it now, with the latest data, instead of cancelling it.
  useEffect(() => () => {
    if (!dirtyRef.current) return;
    dirtyRef.current = false;
    void saveRef.current();
  }, []);

  // Save immediately (for blur events etc)
  const saveNow = useCallback(() => {
    if (timerRef.current) clearTimeout(timerRef.current);
    dirtyRef.current = false;
    void save();
  }, [save]);

  return { saveNow, status };
}
