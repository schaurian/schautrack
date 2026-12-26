import i18n from '@/i18n';

export const MACRO_KEYS = ['protein', 'carbs', 'fat', 'fiber', 'sugar'] as const;
export type MacroKey = (typeof MACRO_KEYS)[number];

// `label` is a getter, not a value: this module is evaluated once at import,
// before a lazily-loaded non-English catalog has arrived and long before a
// language switch, so a value captured here stays English forever.
// `short` is the chip letter ("P" / "KH" / "B"): a getter for the same reason.
const macroLabel = (key: MacroKey) => ({
  get short() {
    return i18n.t(`macros.short.${key}`, { ns: 'common' });
  },
  get label() {
    return i18n.t(`macros.${key}`, { ns: 'common' });
  },
});

export const MACRO_LABELS: Record<MacroKey, { readonly short: string; readonly label: string }> = {
  protein: macroLabel('protein'),
  carbs: macroLabel('carbs'),
  fat: macroLabel('fat'),
  fiber: macroLabel('fiber'),
  sugar: macroLabel('sugar'),
};

export function computeCaloriesFromMacros(protein: number, carbs: number, fat: number): number | null {
  const p = protein || 0;
  const c = carbs || 0;
  const f = fat || 0;
  if (p === 0 && c === 0 && f === 0) return null;
  return p * 4 + c * 4 + f * 9;
}

export function getEnabledMacros(macrosEnabled: Record<string, boolean>): MacroKey[] {
  return MACRO_KEYS.filter((key) => macrosEnabled[key] === true);
}

/**
 * The colour a goal earns (Go service.ComputeDayStatus, app macroStatus). Red
 * (danger) means over a limit by more than the threshold and nothing else; a
 * limit exceeded within it, or a missed target, is amber. A day that is not
 * over (`dayOver` false) is coloured only once its outcome is settled — a limit
 * already exceeded, a target already met; until then it is pending (neutral).
 */
export function computeMacroStatus(total: number, goal: number | null, mode: string, threshold: number, dayOver = true): { statusClass: string; statusText: string } {
  if (goal == null || goal === 0) {
    return { statusClass: '', statusText: i18n.t('macros.noGoalSet', { ns: 'common' }) };
  }
  if (mode === 'target') {
    if (total >= goal) {
      const over = total - goal;
      return over > 0
        ? { statusClass: 'macro-stat--success', statusText: i18n.t('macros.overTarget', { ns: 'common', amount: over }) }
        : { statusClass: 'macro-stat--success', statusText: i18n.t('macros.goalMet', { ns: 'common' }) };
    }
    const statusText = i18n.t('macros.remaining', { ns: 'common', amount: goal - total });
    return { statusClass: dayOver ? 'macro-stat--warning' : STATUS_PENDING, statusText };
  }
  // Limit mode
  if (total <= goal) {
    return { statusClass: dayOver ? 'macro-stat--success' : STATUS_PENDING, statusText: i18n.t('macros.remaining', { ns: 'common', amount: goal - total }) };
  }
  const over = total - goal;
  return over * 100 > goal * threshold
    ? { statusClass: 'macro-stat--danger', statusText: i18n.t('macros.over', { ns: 'common', amount: over }) }
    : { statusClass: 'macro-stat--warning', statusText: i18n.t('macros.over', { ns: 'common', amount: over }) };
}

/** A goal on a running day whose outcome is still open: drawn neutral, never judged. */
export const STATUS_PENDING = 'macro-stat--pending';
