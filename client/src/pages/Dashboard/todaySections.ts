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
