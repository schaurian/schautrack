import { localDateStr, parseLocalDate } from '@/lib/date';

// Regions whose week starts on Sunday (CLDR weekData firstDay "sun"), for
// browsers without Intl.Locale weekInfo. Everything else used here starts on
// Monday; the Saturday-start regions are not among our locales' defaults.
const SUNDAY_REGIONS = new Set([
  'AG', 'AS', 'BD', 'BR', 'BS', 'BT', 'BW', 'BZ', 'CA', 'CN', 'CO', 'DM', 'DO', 'ET', 'GT', 'GU', 'HK', 'HN', 'ID',
  'IL', 'IN', 'JM', 'JP', 'KE', 'KH', 'KR', 'LA', 'MH', 'MM', 'MO', 'MT', 'MX', 'MZ', 'NI', 'NP', 'PA', 'PE', 'PH',
  'PK', 'PR', 'PT', 'PY', 'SA', 'SG', 'SV', 'TH', 'TT', 'TW', 'UM', 'US', 'VE', 'VI', 'WS', 'YE', 'ZA', 'ZW',
]);

/**
 * The week grid's columns, shared by the Timeline's weekday header and every
 * ShareCard so a weekday letter sits over its dots. Seven equal columns, each
 * holding a 44px-plus hit area (DayRing) centred in it. The grid bleeds 11px past
 * the card's 4px inset on each side: at 360px the card leaves 286px, and the
 * bleed makes that 308 = 7 x 44, so neighbouring hit areas touch without
 * overlapping and the outer squares still line up with the card's content
 * edges. Wider cards just widen the columns.
 */
export const WEEK_GRID_CLASS = '-mx-[11px] grid grid-cols-7 justify-items-center';

type WeekInfoLocale = Intl.Locale & { getWeekInfo?: () => { firstDay: number }; weekInfo?: { firstDay: number } };

/** The locale's first day of the week, 0 = Sunday … 6 = Saturday. */
export function firstWeekday(locale: string): number {
  try {
    const loc = new Intl.Locale(locale) as WeekInfoLocale;
    const info = loc.getWeekInfo?.() ?? loc.weekInfo;
    // weekInfo counts 1 = Monday … 7 = Sunday.
    if (info?.firstDay) return info.firstDay % 7;
    const region = (loc.maximize() as Intl.Locale).region;
    return region && SUNDAY_REGIONS.has(region) ? 0 : 1;
  } catch {
    return 1;
  }
}

/**
 * The dates laid out as calendar weeks: rows of seven cells, oldest first,
 * column 0 on [firstDay]. Cells before the first date and after the last are
 * null, so every date sits under its own weekday.
 */
export function weekRows(dates: string[], firstDay: number): (string | null)[][] {
  const sorted = [...dates].sort();
  if (sorted.length === 0) return [];
  const lead = (parseLocalDate(sorted[0]).getDay() - firstDay + 7) % 7;
  const cells: (string | null)[] = [...Array<null>(lead).fill(null), ...sorted];
  while (cells.length % 7) cells.push(null);
  const rows: (string | null)[][] = [];
  for (let i = 0; i < cells.length; i += 7) rows.push(cells.slice(i, i + 7));
  return rows;
}

/** One narrow weekday name per column, starting at [firstDay] ("M T W …"). */
export function weekdayLabels(locale: string, firstDay: number): string[] {
  const fmt = new Intl.DateTimeFormat(locale, { weekday: 'narrow' });
  // 2026-11-01 is a Sunday.
  return Array.from({ length: 7 }, (_, i) => fmt.format(new Date(2026, 10, 1 + ((firstDay + i) % 7))));
}

/** A first day of the week a person can pick (users.week_start); null is Automatic. */
export type WeekStart = 'monday' | 'sunday' | 'saturday';

/** Each pickable week start as a column-0 weekday, 0 = Sunday. */
export const WEEK_START_DAY: Record<WeekStart, 0 | 1 | 6> = { sunday: 0, monday: 1, saturday: 6 };

/**
 * Automatic's first weekday, from the internationalisation settings: the
 * browser's locale (it carries the region: en-GB Monday, en-US Sunday) unless
 * the person picked an app language the browser's is not, in which case that
 * language's own region decides (de → Monday). Bare tags fall back to CLDR's
 * likely region (en → US → Sunday).
 */
export function autoFirstWeekday(appLanguage: string | null | undefined, browserLanguage: string | undefined): number {
  const browser = browserLanguage?.trim();
  const app = appLanguage?.trim().toLowerCase();
  if (browser && (!app || browser.toLowerCase().split(/[-_]/)[0] === app)) return firstWeekday(browser);
  return firstWeekday(app || 'en');
}

/**
 * The column-0 weekday of every week the app draws (the Timeline strip, the
 * day picker): the person's own pick, else Automatic.
 */
export function resolveFirstDay(
  weekStart: string | null | undefined,
  appLanguage: string | null | undefined,
  browserLanguage: string | undefined = typeof navigator !== 'undefined' ? navigator.language : undefined,
): 0 | 1 | 2 | 3 | 4 | 5 | 6 {
  if (weekStart && weekStart in WEEK_START_DAY) return WEEK_START_DAY[weekStart as WeekStart];
  return autoFirstWeekday(appLanguage, browserLanguage) as 0 | 1 | 2 | 3 | 4 | 5 | 6;
}

/** "YYYY-MM-DD" plus `n` calendar days (no zones involved). */
function plusDays(day: string, n: number): string {
  const d = parseLocalDate(day);
  return localDateStr(new Date(d.getFullYear(), d.getMonth(), d.getDate() + n));
}

/** The first day of the calendar week holding `day`, with weeks starting on [firstDay]. */
export function weekStartOf(day: string, firstDay: number): string {
  const back = (parseLocalDate(day).getDay() - firstDay + 7) % 7;
  return plusDays(day, -back);
}

/**
 * The week `offset` weeks from the one holding `today` (0 = this week,
 * -1 = last week): its seven dates, first to last.
 */
export function weekDates(today: string, firstDay: number, offset: number): string[] {
  const start = plusDays(weekStartOf(today, firstDay), offset * 7);
  return Array.from({ length: 7 }, (_, i) => plusDays(start, i));
}

/** How many weeks `day`'s week lies from `today`'s: 0 the same week, -1 the one before. */
export function weekOffsetOf(day: string, today: string, firstDay: number): number {
  const a = parseLocalDate(weekStartOf(day, firstDay));
  const b = parseLocalDate(weekStartOf(today, firstDay));
  // Calendar dates at local midnight: a DST change shifts the difference by an
  // hour at most, which the rounding absorbs.
  return Math.round((a.getTime() - b.getTime()) / (7 * 86_400_000));
}

/**
 * How far back the timeline's ‹ goes: one year of weeks. The API serves any
 * past week (start/end), but a year is as far as a week-by-week strip is a
 * sensible way to browse; the day picker reaches anything older.
 */
export const MAX_WEEKS_BACK = 52;

/** "Dec 7 – 13", "Nov 30 – Dec 6": the locale's own range format. */
export function weekTitle(first: string, last: string, locale: string): string {
  const fmt = new Intl.DateTimeFormat(locale, { month: 'short', day: 'numeric' });
  return fmt.formatRange(parseLocalDate(first), parseLocalDate(last));
}
