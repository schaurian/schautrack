/**
 * Client-side parsing of the body-fat input, kept in lockstep with the server's
 * `service.ParseBodyFat` and the `weight_entries_body_fat_range` CHECK.
 *
 * It exists so an out-of-range percentage fails where the user typed it instead
 * of round-tripping to the server just to come back as a generic error toast.
 */

import { parseDecimalInput } from '@/lib/decimal';

/** Mirror of `service.MaxBodyFatPct`. Deliberately loose — the highest values
 *  ever recorded are around 70 — and the bound is inclusive on both sides:
 *  0 < pct <= 75. */
export const MAX_BODY_FAT_PCT = 75;

/**
 * The three outcomes of reading the field, matching the three states the
 * `body_fat` key has on the wire: `null` clears the stored reading, a number
 * sets it, and an unusable value is rejected without a request.
 */
export type BodyFatInput =
  | { ok: true; value: number | null }
  | { ok: false };

export function parseBodyFatInput(raw: string): BodyFatInput {
  if (raw.trim() === '') return { ok: true, value: null };
  // Same comma-decimal tolerance and length guard as the server.
  const num = parseDecimalInput(raw);
  if (num === null || num <= 0 || num > MAX_BODY_FAT_PCT) return { ok: false };
  return { ok: true, value: num };
}
