import { describe, expect, it } from 'vitest';
import { firstWeekday, weekdayLabels, weekRows } from './weekGrid';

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

describe('weekdayLabels', () => {
  it('names the columns from the first weekday', () => {
    expect(weekdayLabels('en-US', 1)).toEqual(['M', 'T', 'W', 'T', 'F', 'S', 'S']);
    expect(weekdayLabels('en-US', 0)).toEqual(['S', 'M', 'T', 'W', 'T', 'F', 'S']);
  });
});
