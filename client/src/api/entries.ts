import { api } from './client';
import type { DashboardData, Entry } from '@/types';

export function getDashboard(params: { range?: number; start?: string; end?: string; day?: string }) {
  const qs = new URLSearchParams();
  if (params.range) qs.set('range', String(params.range));
  if (params.start) qs.set('start', params.start);
  if (params.end) qs.set('end', params.end);
  if (params.day) qs.set('day', params.day);
  return api<DashboardData>(`/api/dashboard?${qs}`);
}

export function getDayEntries(userId: number, date: string) {
  return api<{ ok: boolean; date: string; entries: Entry[] }>(`/entries/day?date=${date}&user=${userId}`, {
    headers: { Accept: 'application/json' },
  });
}

export interface CreateEntryBody {
  amount?: number;
  entry_name?: string;
  entry_date?: string;
  weight?: number;
  protein_g?: number;
  carbs_g?: number;
  fat_g?: number;
  fiber_g?: number;
  sugar_g?: number;
  /** RFC 3339; omitted means now. Undo sends the deleted row's own time. */
  created_at?: string;
  /** Undo's restore body sets it: the amount is kept as given, never recomputed from macros. */
  restore?: boolean;
}

export function createEntry(data: CreateEntryBody) {
  return api<{ ok: boolean }>('/entries', {
    method: 'POST',
    body: JSON.stringify(data),
  });
}

export function updateEntry(id: number, data: Record<string, unknown>) {
  return api<{ ok: boolean; entry?: Entry }>(`/entries/${id}/update`, {
    method: 'POST',
    body: JSON.stringify(data),
  });
}

export function deleteEntry(id: number) {
  // restore is the deleted row as a createEntry body (logged time and every
  // macro column included), for Undo.
  return api<{ ok: boolean; restore?: CreateEntryBody }>(`/entries/${id}/delete`, { method: 'POST' });
}

export interface CopyEntriesBody {
  /** Your own entries to copy. Send this or source_date, not both. */
  entry_ids?: number[];
  /** Copy every entry of this day. */
  source_date?: string;
  /** The day to copy to; omitted means today in the account's time zone. */
  target_date?: string;
}

/** Copies entries atomically on the server; answers the target day and the new ids (for Undo). */
export function copyEntries(body: CopyEntriesBody) {
  return api<{ ok: boolean; date: string; ids: number[] }>('/entries/copy', {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export interface RecentFood {
  /** The latest entry with these values: logging it again is copying it. */
  entry_id: number;
  name: string;
  calories: number;
  macros: {
    protein_g: number | null;
    carbs_g: number | null;
    fat_g: number | null;
    fiber_g: number | null;
    sugar_g: number | null;
  };
  count: number;
  last_date: string;
}

/** Your distinct named entries of the last 30 days, most often logged first. */
export function getRecentFoods() {
  return api<{ ok: boolean; recent: RecentFood[] }>('/entries/recent');
}
