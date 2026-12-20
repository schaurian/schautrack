import { describe, expect, it } from 'vitest';
import { autoFirstWeekday, firstWeekday, resolveFirstDay, weekDates, weekOffsetOf, weekStartOf, weekTitle, weekdayLabels, weekRows } from './weekGrid';

// Design review r1 #8: the timeline was 14 unlabelled squares wrapping 7+7 or
// 9+5, today first. It is now calendar weeks from the locale's first weekday.

describe('weekRows', () => {
  // 2026-12-03 is a Thursday, 2026-12-09 a Wednesday.
  const days = ['2026-12-09', '2026-12-08', '2026-12-07', '2026-12-06', '2026-12-05', '2026-12-04', '2026-12-03'];

  it('lays the days out oldest first, each under its own weekday, from a Monday', () => {
    expect(weekRows(days, 1)).toEqual([
      [null, null, null, '2026-12-03', '2026-12-04', '2026-12-05', '2026-12-06'],
      ['2026-12-07', '2026-12-08', '2026-12-09', null, null, null, null],
    ]);
  });

  it('starts the week on Sunday where the locale does', () => {
    expect(weekRows(days, 0)).toEqual([
      [null, null, null, null, '2026-12-03', '2026-12-04', '2026-12-05'],
      ['2026-12-06', '2026-12-07', '2026-12-08', '2026-12-09', null, null, null],
    ]);
  });

  it('is empty without days', () => {
    expect(weekRows([], 1)).toEqual([]);
  });
});

describe('firstWeekday', () => {
  it('reads the region: Monday in Germany and Britain, Sunday in the US', () => {
    expect(firstWeekday('de-DE')).toBe(1);
    expect(firstWeekday('en-GB')).toBe(1);
    expect(firstWeekday('en-US')).toBe(0);
  });

  it('falls back to the region table where Intl.Locale has no week info', () => {
    const proto = Intl.Locale.prototype as unknown as Record<string, unknown>;
    const saved = ['getWeekInfo', 'weekInfo'].map((k) => [k, Object.getOwnPropertyDescriptor(proto, k)] as const);
    for (const [k] of saved) Object.defineProperty(proto, k, { value: undefined, configurable: true });
    try {
      expect(firstWeekday('en-US')).toBe(0);
      expect(firstWeekday('pt-BR')).toBe(0);
      expect(firstWeekday('de-DE')).toBe(1);
    } finally {
      for (const [k, d] of saved) {
        if (d) Object.defineProperty(proto, k, d);
        else delete proto[k];
      }
    }
  });
});

describe('autoFirstWeekday', () => {
  it('follows the browser locale, which carries the region', () => {
    expect(autoFirstWeekday(null, 'en-US')).toBe(0);
    expect(autoFirstWeekday(null, 'en-GB')).toBe(1);
    expect(autoFirstWeekday('en', 'en-GB')).toBe(1);
    expect(autoFirstWeekday('de', 'de-AT')).toBe(1);
  });

  it('uses the picked app language when the browser speaks another one', () => {
    expect(autoFirstWeekday('de', 'en-US')).toBe(1);
    expect(autoFirstWeekday('pt', 'en-GB')).toBe(0); // bare pt is likely Brazil: Sunday
  });

  it('falls back to English (US) without any language', () => {
    expect(autoFirstWeekday(null, undefined)).toBe(0);
    expect(autoFirstWeekday(null, '')).toBe(0);
  });
});

describe('resolveFirstDay', () => {
  it('honours an explicit pick over the locale', () => {
    expect(resolveFirstDay('monday', null, 'en-US')).toBe(1);
    expect(resolveFirstDay('sunday', 'de', 'de-DE')).toBe(0);
    expect(resolveFirstDay('saturday', null, 'en-US')).toBe(6);
  });

  it('is Automatic for null, undefined or an unknown value', () => {
    expect(resolveFirstDay(null, null, 'en-US')).toBe(0);
    expect(resolveFirstDay(undefined, null, 'de-DE')).toBe(1);
    expect(resolveFirstDay('friday', null, 'en-GB')).toBe(1);
  });
});

describe('a Saturday week', () => {
  // 2026-12-20 is a Sunday: its Saturday week began the day before.
  it('lays out the week, its labels and offsets from Saturday', () => {
    expect(weekDates('2026-12-20', 6, 0)).toEqual(['2026-12-19', '2026-12-20', '2026-12-21', '2026-12-22', '2026-12-23', '2026-12-24', '2026-12-25']);
    expect(weekDates('2026-12-20', 6, -1)[0]).toBe('2026-12-12');
    expect(weekdayLabels('en-US', 6)).toEqual(['S', 'S', 'M', 'T', 'W', 'T', 'F']);
    expect(weekOffsetOf('2026-12-19', '2026-12-20', 6)).toBe(0);
    expect(weekOffsetOf('2026-12-18', '2026-12-20', 6)).toBe(-1);
    // The same yesterday is last week when weeks start on Sunday.
    expect(weekOffsetOf('2026-12-19', '2026-12-20', 0)).toBe(-1);
  });
});

describe('weekdayLabels', () => {
  it('names the columns from the first weekday', () => {
    expect(weekdayLabels('en-US', 1)).toEqual(['M', 'T', 'W', 'T', 'F', 'S', 'S']);
    expect(weekdayLabels('en-US', 0)).toEqual(['S', 'M', 'T', 'W', 'T', 'F', 'S']);
  });
});

// The Timeline is a week strip: one calendar week at a time, stepped with ‹ ›.
describe('week math', () => {
  // 2026-12-11 is a Friday.
  it('starts a week on the locale first weekday', () => {
    expect(weekStartOf('2026-12-11', 1)).toBe('2026-12-07');
    expect(weekStartOf('2026-12-11', 0)).toBe('2026-12-06');
    // The first day itself starts its own week.
    expect(weekStartOf('2026-12-07', 1)).toBe('2026-12-07');
    expect(weekStartOf('2026-12-06', 1)).toBe('2026-11-30');
  });

  it('lists the seven days of this week and of earlier ones, across month and year ends', () => {
    expect(weekDates('2026-12-11', 1, 0)).toEqual([
      '2026-12-07', '2026-12-08', '2026-12-09', '2026-12-10', '2026-12-11', '2026-12-12', '2026-12-13',
    ]);
    expect(weekDates('2026-12-11', 1, -1)[0]).toBe('2026-11-30');
    expect(weekDates('2026-12-11', 1, -1)[6]).toBe('2026-12-06');
    expect(weekDates('2026-01-02', 1, 0)).toEqual([
      '2025-12-29', '2025-12-30', '2025-12-31', '2026-01-01', '2026-01-02', '2026-01-03', '2026-01-04',
    ]);
  });

  it('counts how many weeks back a day lies, across a DST change', () => {
    expect(weekOffsetOf('2026-12-11', '2026-12-11', 1)).toBe(0);
    expect(weekOffsetOf('2026-12-07', '2026-12-11', 1)).toBe(0);
    expect(weekOffsetOf('2026-12-06', '2026-12-11', 1)).toBe(-1);
    expect(weekOffsetOf('2026-12-06', '2026-12-11', 0)).toBe(0);
    // Europe's clocks went back on 2026-10-25.
    expect(weekOffsetOf('2026-10-20', '2026-11-03', 1)).toBe(-2);
  });

  it('titles a week in the locale, naming the month twice only when it changes', () => {
    expect(weekTitle('2026-12-07', '2026-12-13', 'en-US')).toMatch(/^Dec 7\s–\s13$/);
    expect(weekTitle('2026-11-30', '2026-12-06', 'en-US')).toMatch(/^Nov 30\s–\sDec 6$/);
    expect(weekTitle('2026-12-07', '2026-12-13', 'de-DE')).toMatch(/^7\.\s?–\s?13\. Dez\.$/);
  });
});
