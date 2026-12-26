import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import { copyEntries, deleteEntry, type CopyEntriesBody } from '@/api/entries';
import { ApiError } from '@/api/client';
import { formatDay } from '@/lib/format';
import { nextToastSeq, toastAccount, useToastStore } from '@/stores/toastStore';

/**
 * Copy entries ("log again") with the app's usual feedback: one server call
 * that copies atomically, a toast naming how many went where, and Undo, which
 * deletes exactly the copies this call made.
 *
 * Resolves to the day the copies landed on, or null when the copy failed (the
 * toast has said so) or another copy from this hook is still running.
 */
export function useCopyEntries() {
  const { t } = useTranslation('dashboard');
  const queryClient = useQueryClient();
  const addToast = useToastStore((s) => s.addToast);
  const [copying, setCopying] = useState(false);

  const refresh = () => {
    // The SSE echo only reaches this tab when the write hit the instance that
    // holds its stream, so refresh locally too (as every entry write does).
    queryClient.invalidateQueries({ queryKey: ['dashboard'] });
    queryClient.invalidateQueries({ queryKey: ['day-entries'] });
    queryClient.invalidateQueries({ queryKey: ['recent-foods'] });
  };

  const copy = async (body: CopyEntriesBody, label?: string): Promise<string | null> => {
    if (copying) return null;
    const seq = nextToastSeq();
    // Bound to the account that copied: a sign-in as someone else meanwhile
    // must not show (or Undo) this toast.
    const account = toastAccount();
    setCopying(true);
    try {
      const res = await copyEntries(body);
      refresh();
      const message = label
        ? t('copy.toastLogged', { name: label })
        : t('copy.toastCopied', { count: res.ids.length, date: formatDay(res.date, 'short') });
      addToast('success', message, {
        label: t('entries.undoLabel'),
        onClick: async () => {
          try {
            // One by one: Undo of a copy is rare and a day holds a few dozen
            // entries at most. A copy deleted meanwhile is already undone.
            await Promise.all(res.ids.map((id) => deleteEntry(id).catch((err: unknown) => {
              if (!(err instanceof ApiError && err.status === 404)) throw err;
            })));
          } catch (err) {
            addToast('error', err instanceof Error ? err.message : t('copy.toastUndoFailed'));
          }
          refresh();
        },
      }, { replaceKey: 'entry-copy', seq, account });
      return res.date;
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : t('copy.toastCopyFailed'));
      return null;
    } finally {
      setCopying(false);
    }
  };

  return { copy, copying };
}
