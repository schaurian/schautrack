import type { AIEstimateItem } from '@/api/ai';

/** An estimated item as the review step shows it: the AI's numbers plus the grams the user settled on. */
export interface ReviewItem {
  item: AIEstimateItem;
  /** The grams in the field; null while it holds no usable number. */
  grams: number | null;
}

/**
 * The item's calories and macros for `grams`, scaled from the AI's own
 * amount. The AI's figures are per its grams, so 150 g of a 100 g / 155 kcal
 * item is 232.5 kcal. An item the AI gave no weight cannot be scaled and keeps
 * its numbers.
 */
export function scaleItem(item: AIEstimateItem, grams: number | null): { calories: number; macros: Record<string, number> } {
  const factor = item.grams > 0 && grams != null && grams >= 0 ? grams / item.grams : 1;
  const macros: Record<string, number> = {};
  for (const [k, v] of Object.entries(item.macros ?? {})) macros[k] = v * factor;
  return { calories: item.calories * factor, macros };
}

/**
 * The entry the reviewed items add up to. Rounding happens once, on the sums,
 * so ten items of 0.4 g fat are 4 g, not 0.
 */
export function sumItems(rows: ReviewItem[], enabledMacros: string[]): { calories: number; macros: Record<string, number> } {
  let calories = 0;
  const macros: Record<string, number> = {};
  for (const k of enabledMacros) macros[k] = 0;
  for (const row of rows) {
    const scaled = scaleItem(row.item, row.grams);
    calories += scaled.calories;
    for (const k of enabledMacros) macros[k] += scaled.macros[k] ?? 0;
  }
  for (const k of enabledMacros) macros[k] = Math.round(macros[k]);
  return { calories: Math.round(calories), macros };
}
