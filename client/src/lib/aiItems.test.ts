import { describe, expect, it } from 'vitest';
import { scaleItem, sumItems } from './aiItems';

const egg = { name: 'Two eggs', grams: 100, calories: 155, macros: { protein: 13, fat: 11, carbs: 1.1 } };
const bread = { name: 'Rye bread', grams: 40, calories: 100, macros: { protein: 3, fat: 0.4, carbs: 18 } };

describe('scaleItem', () => {
  it('scales calories and macros by the grams the user settled on', () => {
    const s = scaleItem(egg, 150);
    expect(s.calories).toBeCloseTo(232.5);
    expect(s.macros.protein).toBeCloseTo(19.5);
    expect(s.macros.fat).toBeCloseTo(16.5);
  });

  it('keeps the AI figures while the field holds no number', () => {
    expect(scaleItem(egg, null).calories).toBe(155);
  });

  it('keeps the AI figures for an item the AI gave no weight', () => {
    expect(scaleItem({ ...egg, grams: 0 }, 80).calories).toBe(155);
  });

  it('zero grams is zero', () => {
    expect(scaleItem(egg, 0).calories).toBe(0);
  });
});

describe('sumItems', () => {
  it('adds the scaled items and rounds only the sums', () => {
    const total = sumItems([{ item: egg, grams: 100 }, { item: bread, grams: 80 }], ['protein', 'fat']);
    expect(total.calories).toBe(355);
    expect(total.macros).toEqual({ protein: 19, fat: 12 });
  });

  it('does not round each item first', () => {
    const tiny = { name: 'Butter', grams: 1, calories: 0.4, macros: { fat: 0.4 } };
    const rows = Array.from({ length: 10 }, () => ({ item: tiny, grams: 1 }));
    expect(sumItems(rows, ['fat'])).toEqual({ calories: 4, macros: { fat: 4 } });
  });

  it('reports only the macros the user tracks', () => {
    expect(Object.keys(sumItems([{ item: egg, grams: 100 }], []).macros)).toEqual([]);
  });
});
