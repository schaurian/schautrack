import { parseLocalDate } from '@/lib/date';

// Regions whose week starts on Sunday (CLDR weekData firstDay "sun"), for
// browsers without Intl.Locale weekInfo. Everything else used here starts on
// Monday; the Saturday-start regions are not among our locales' defaults.
const SUNDAY_REGIONS = new Set([
  'AG', 'AS', 'BD', 'BR', 'BS', 'BT', 'BW', 'BZ', 'CA', 'CN', 'CO', 'DM', 'DO', 'ET', 'GT', 'GU', 'HK', 'HN', 'ID',
  'IL', 'IN', 'JM', 'JP', 'KE', 'KH', 'KR', 'LA', 'MH', 'MM', 'MO', 'MT', 'MX', 'MZ', 'NI', 'NP', 'PA', 'PE', 'PH',
  'PK', 'PR', 'PT', 'PY', 'SA', 'SG', 'SV', 'TH', 'TT', 'TW', 'UM', 'US', 'VE', 'VI', 'WS', 'YE', 'ZA', 'ZW',
]);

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
