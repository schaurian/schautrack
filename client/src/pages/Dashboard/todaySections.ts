/**
 * The Today page's sections, by stable id. One ordered list drives the page at
 * every width (and the app's Today screen mirrors it, TodayLogic.kt
 * DEFAULT_TODAY_SECTIONS): on a phone it is the order top to bottom, and from
 * lg up each column shows the sections assigned to it, in this same order.
 *
 * `weight` is one group: the day's weight row with the weight goal (PlanCard)
 * right under it, so the reading and the trend it moves are never apart.
 */
export type TodaySectionId = 'nutrition' | 'entries' | 'todos' | 'weight' | 'notes' | 'timeline';

/** The default order: what you ate, then the day's todos, weight and note, then the week. */
export const DEFAULT_TODAY_SECTIONS: readonly TodaySectionId[] = ['nutrition', 'entries', 'todos', 'weight', 'notes', 'timeline'];

export type TodayColumn = 'main' | 'side';

/**
 * The column each section takes from lg up. The main column (7 of 12) holds
 * the day's own records, the side column the todos and the week; the main one
 * then does not end in empty space while the side one runs on.
 */
export const WIDE_COLUMN: Record<TodaySectionId, TodayColumn> = {
  nutrition: 'main',
  entries: 'main',
  weight: 'main',
  notes: 'main',
  todos: 'side',
  timeline: 'side',
};

/** The two lg columns, each in the order of [order]. */
export function wideColumns(order: readonly TodaySectionId[]): Record<TodayColumn, TodaySectionId[]> {
  return {
    main: order.filter((id) => WIDE_COLUMN[id] === 'main'),
    side: order.filter((id) => WIDE_COLUMN[id] === 'side'),
  };
}

/** One row of the user's Today setting (/api/me `todaySections`). */
export interface TodaySectionSetting {
  id: TodaySectionId;
  visible: boolean;
}

const KNOWN = new Set<string>(DEFAULT_TODAY_SECTIONS);

/**
 * The user's Today setting as the page uses it: the server's list (it already
 * holds every section once, in order) with anything unknown dropped, or the
 * default order with everything shown when the payload has none (an older
 * server, a stale cache).
 */
export function resolveTodaySections(setting: readonly { id: string; visible: boolean }[] | null | undefined): TodaySectionSetting[] {
  if (!setting || setting.length === 0) return DEFAULT_TODAY_SECTIONS.map((id) => ({ id, visible: true }));
  const seen = new Set<string>();
  const out: TodaySectionSetting[] = [];
  for (const s of setting) {
    if (!KNOWN.has(s.id) || seen.has(s.id)) continue;
    seen.add(s.id);
    const id = s.id as TodaySectionId;
    out.push({ id, visible: id === 'entries' ? true : !!s.visible });
  }
  // A section an older payload did not name still shows, at the end.
  for (const id of DEFAULT_TODAY_SECTIONS) if (!seen.has(id)) out.push({ id, visible: true });
  return out;
}

/**
 * The ids Today renders, in the user's order. On your own day a hidden section
 * is left out. On a friend's day the order is still yours and nutrition,
 * weight and timeline follow your choice too; todos and notes do not: their
 * switch is whether YOU use todos or notes, and the friend's shares decide
 * whether you see theirs (as before this setting).
 */
export function todayOrder(setting: readonly { id: string; visible: boolean }[] | null | undefined, ownDay: boolean): TodaySectionId[] {
  return resolveTodaySections(setting)
    .filter((s) => s.visible || (!ownDay && (s.id === 'todos' || s.id === 'notes')))
    .map((s) => s.id);
}

/** [list] with the item at [index] moved by [delta] places (clamped); the same array when it cannot move. */
export function moveTodaySection<T>(list: readonly T[], index: number, delta: number): T[] {
  const to = index + delta;
  if (index < 0 || index >= list.length || to < 0 || to >= list.length || delta === 0) return list as T[];
  const next = list.slice();
  const [item] = next.splice(index, 1);
  next.splice(to, 0, item);
  return next;
}
