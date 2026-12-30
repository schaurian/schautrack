import { describe, expect, it } from 'vitest';
import { DEFAULT_TODAY_SECTIONS, moveTodaySection, resolveTodaySections, todayOrder } from './todaySections';

describe('resolveTodaySections', () => {
  it('is the default order, all shown, without a setting', () => {
    for (const none of [undefined, null, []]) {
      expect(resolveTodaySections(none)).toEqual(DEFAULT_TODAY_SECTIONS.map((id) => ({ id, visible: true })));
    }
  });

  it('keeps the order, drops unknown and repeated ids, appends a missing one, never hides entries', () => {
    expect(resolveTodaySections([
      { id: 'timeline', visible: false }, { id: 'water', visible: true }, { id: 'entries', visible: false },
      { id: 'timeline', visible: true }, { id: 'nutrition', visible: true }, { id: 'todos', visible: false },
      { id: 'notes', visible: true },
    ])).toEqual([
      { id: 'timeline', visible: false }, { id: 'entries', visible: true }, { id: 'nutrition', visible: true },
      { id: 'todos', visible: false }, { id: 'notes', visible: true }, { id: 'weight', visible: true },
    ]);
  });
});

describe('todayOrder', () => {
  const setting = [
    { id: 'notes', visible: false }, { id: 'weight', visible: false }, { id: 'entries', visible: true },
    { id: 'todos', visible: false }, { id: 'timeline', visible: true }, { id: 'nutrition', visible: false },
  ];
  it('leaves hidden sections out of your own day', () => {
    expect(todayOrder(setting, true)).toEqual(['entries', 'timeline']);
  });
  it("keeps your order on a friend's day; their todos and note are up to their shares", () => {
    expect(todayOrder(setting, false)).toEqual(['notes', 'entries', 'todos', 'timeline']);
  });
});

describe('moveTodaySection', () => {
  const list = ['a', 'b', 'c'];
  it('moves up and down', () => {
    expect(moveTodaySection(list, 1, -1)).toEqual(['b', 'a', 'c']);
    expect(moveTodaySection(list, 1, 1)).toEqual(['a', 'c', 'b']);
    expect(list).toEqual(['a', 'b', 'c']);
  });
  it('returns the same array past either end', () => {
    expect(moveTodaySection(list, 0, -1)).toBe(list);
    expect(moveTodaySection(list, 2, 1)).toBe(list);
  });
});
