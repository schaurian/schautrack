import { describe, expect, it } from 'vitest';
import i18n, { i18nReady } from '@/i18n';
import { MACRO_LABELS, computeCaloriesFromMacros, computeMacroStatus, getEnabledMacros, resolveGoalMode } from './macros';

describe('computeCaloriesFromMacros', () => {
  it('returns null when all macros are zero', () => {
    expect(computeCaloriesFromMacros(0, 0, 0)).toBeNull();
  });

  it('applies 4/4/9 kcal per gram', () => {
    // 10*4 + 20*4 + 5*9 = 40 + 80 + 45
    expect(computeCaloriesFromMacros(10, 20, 5)).toBe(165);
    expect(computeCaloriesFromMacros(25, 0, 0)).toBe(100);
  });
});

describe('getEnabledMacros', () => {
  it('keeps macro order and only returns explicitly-enabled keys', () => {
    expect(getEnabledMacros({ protein: true, carbs: false, fat: true })).toEqual([
      'protein',
      'fat',
    ]);
  });

  it('ignores unknown or non-true values', () => {
    // @ts-expect-error - exercising loosely-typed runtime input
    expect(getEnabledMacros({ protein: 1, sugar: 'yes', bogus: true })).toEqual([]);
  });
});

describe('computeMacroStatus', () => {
  it('reports no goal when the goal is null or zero', () => {
    expect(computeMacroStatus(50, null, 'target', 10)).toEqual({
      statusClass: '',
      statusText: 'No goal set',
    });
    expect(computeMacroStatus(50, 0, 'limit', 10)).toEqual({
      statusClass: '',
      statusText: 'No goal set',
    });
  });

  describe('target mode', () => {
    it('marks the goal met exactly on target', () => {
      expect(computeMacroStatus(100, 100, 'target', 10)).toEqual({
        statusClass: 'macro-stat--success',
        statusText: 'Goal met',
      });
    });

    it('reports the overshoot when above target', () => {
      expect(computeMacroStatus(120, 100, 'target', 10)).toEqual({
        statusClass: 'macro-stat--success',
        statusText: '20 over target',
      });
    });

    // Design review r1 #7: red is for limits. A missed target is amber however far it was missed.
    it('marks a missed target amber, never danger, however far it was missed', () => {
      expect(computeMacroStatus(80, 100, 'target', 10)).toEqual({
        statusClass: 'macro-stat--warning',
        statusText: '20 remaining',
      });
      expect(computeMacroStatus(0, 100, 'target', 10).statusClass).toBe('macro-stat--warning');
    });

    it('warns when the remaining amount is within the threshold', () => {
      // under=5, 5*100 < 100*10 => warning
      expect(computeMacroStatus(95, 100, 'target', 10)).toEqual({
        statusClass: 'macro-stat--warning',
        statusText: '5 remaining',
      });
    });
  });

  describe('limit mode', () => {
    it('reports remaining headroom when at or below the limit', () => {
      expect(computeMacroStatus(80, 100, 'limit', 10)).toEqual({
        statusClass: 'macro-stat--success',
        statusText: '20 remaining',
      });
      expect(computeMacroStatus(100, 100, 'limit', 10)).toEqual({
        statusClass: 'macro-stat--success',
        statusText: '0 remaining',
      });
    });

    it('flags danger when over the limit beyond the threshold', () => {
      // over=20, 20*100 > 100*10 => danger
      expect(computeMacroStatus(120, 100, 'limit', 10)).toEqual({
        statusClass: 'macro-stat--danger',
        statusText: '20 over',
      });
    });

    it('warns when over the limit but within the threshold', () => {
      // over=5, 5*100 < 100*10 => warning
      expect(computeMacroStatus(105, 100, 'limit', 10)).toEqual({
        statusClass: 'macro-stat--warning',
        statusText: '5 over',
      });
    });
  });
});

describe('MACRO_LABELS', () => {
  // The table is built at import time; a label captured then would stay in the
  // language that was active (English) after the user switches or a lazy
  // catalog arrives.
  it('follows the active language after a switch', async () => {
    await i18nReady;
    await i18n.changeLanguage('en');
    expect(MACRO_LABELS.carbs.label).toBe('Carbs');
    expect(MACRO_LABELS.carbs.short).toBe('C');
    await i18n.changeLanguage('de');
    try {
      expect(MACRO_LABELS.carbs.label).toBe('Kohlenhydrate');
      expect(MACRO_LABELS.fiber.label).toBe('Ballaststoffe');
      // The entry row's chip letter too: German carbs are "KH", not "C".
      expect(MACRO_LABELS.carbs.short).toBe('KH');
    } finally {
      await i18n.changeLanguage('en');
    }
  });
});

// Design review r1 #7: today is not judged until its outcome is settled.
describe('a day that is not over', () => {
  it('leaves an open limit and an unmet target pending', () => {
    expect(computeMacroStatus(80, 100, 'limit', 10, false).statusClass).toBe('macro-stat--pending');
    expect(computeMacroStatus(100, 100, 'limit', 10, false).statusClass).toBe('macro-stat--pending');
    expect(computeMacroStatus(30, 140, 'target', 10, false).statusClass).toBe('macro-stat--pending');
  });

  it('colours an outcome that is already settled', () => {
    expect(computeMacroStatus(120, 100, 'limit', 10, false).statusClass).toBe('macro-stat--danger');
    expect(computeMacroStatus(105, 100, 'limit', 10, false).statusClass).toBe('macro-stat--warning');
    expect(computeMacroStatus(140, 140, 'target', 10, false).statusClass).toBe('macro-stat--success');
  });
});

describe('resolveGoalMode', () => {
  it('takes the first real mode, else the metric default', () => {
    expect(resolveGoalMode('protein')).toBe('target');
    expect(resolveGoalMode('fiber', '', undefined)).toBe('target');
    expect(resolveGoalMode('sugar', 'junk')).toBe('limit');
    expect(resolveGoalMode('protein', undefined, 'limit')).toBe('limit');
    expect(resolveGoalMode('carbs', 'target', 'limit')).toBe('target');
  });
});
