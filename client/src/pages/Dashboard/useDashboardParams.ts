import { useCallback } from 'react';
import { useSearchParams } from 'react-router';
import { localDateStr, parseLocalDate } from '@/lib/date';

/** A real calendar day as "YYYY-MM-DD" (2026-02-30 is not one). */
export function isCalendarDate(value: string | null): value is string {
  if (!value || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const d = parseLocalDate(value);
  return !Number.isNaN(d.getTime()) && localDateStr(d) === value;
}

/** "YYYY-MM-DD" plus `n` calendar days, in plain calendar arithmetic (no zones). */
export function addDays(day: string, n: number): string {
  const d = parseLocalDate(day);
  return localDateStr(new Date(d.getFullYear(), d.getMonth(), d.getDate() + n));
}

/** A positive integer id from the URL, else undefined ("abc", "1.5", "" and "-3" are not ids). */
function parseId(value: string | null): number | undefined {
  if (!value || !/^\d+$/.test(value)) return undefined;
  const n = Number(value);
  return Number.isSafeInteger(n) && n > 0 ? n : undefined;
}

export interface DashboardParams {
  /** ?date when it is a real calendar day (on your own view, no later than todayStr), else todayStr ('' until the dashboard has loaded). */
  date: string;
  /** ?user when it is self or a linked user, else selfId. Unknown and foreign ids fall back silently. */
  userId: number | undefined;
  isSelf: boolean;
  /** Replaces the history entry; omits ?date for today. */
  setDate(d: string): void;
  /** Replaces the history entry; omits ?user for self and keeps ?date. */
  setUser(id: number): void;
  /** Both at once (a day dot on someone's strip): two separate updates in one tick would not compose. */
  setView(id: number, d: string): void;
}

/**
 * The dashboard's selected day and viewed user live in the URL
 * (/dashboard?date=YYYY-MM-DD&user=<id>), so a reload or a shared link lands on
 * the same day and person. The URL is only a request: ?user is honoured only
 * for self or someone in `sharedUserIds` (the server's list of accepted links).
 */
export function useDashboardParams(
  todayStr: string | undefined,
  selfId: number | undefined,
  sharedUserIds: number[],
): DashboardParams {
  const [params, setParams] = useSearchParams();

  const requested = parseId(params.get('user'));
  const allowed = requested !== undefined && (requested === selfId || sharedUserIds.includes(requested));
  const userId = allowed ? requested : selfId;
  const isSelf = userId === undefined || userId === selfId;

  // Your own day never lies ahead of your today: everything else in the UI
  // stops there, and a future ?date opened Add food on a day not yet begun. A
  // linked person's day is read-only, and their today may run ahead of yours.
  const rawDate = params.get('date');
  const future = isSelf && !!todayStr && !!rawDate && rawDate > todayStr;
  const date = isCalendarDate(rawDate) && !future ? rawDate : (todayStr ?? '');

  const update = useCallback(
    (next: { user?: number; date?: string }) => {
      setParams(
        (prev) => {
          const p = new URLSearchParams(prev);
          if (next.date !== undefined) {
            if (!next.date || next.date === todayStr) p.delete('date');
            else p.set('date', next.date);
          }
          if (next.user !== undefined) {
            if (next.user === selfId) p.delete('user');
            else p.set('user', String(next.user));
          }
          return p;
        },
        { replace: true },
      );
    },
    [setParams, todayStr, selfId],
  );

  const setDate = useCallback((d: string) => update({ date: d }), [update]);
  const setUser = useCallback((id: number) => update({ user: id }), [update]);
  const setView = useCallback((id: number, d: string) => update({ user: id, date: d }), [update]);

  return { date, userId, isSelf, setDate, setUser, setView };
}
