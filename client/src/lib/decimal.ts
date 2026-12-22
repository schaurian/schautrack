/**
 * A typed decimal from a free-text field ("80.5", German "80,5"), or null when
 * the field is empty or holds no number.
 *
 * `parseFloat` is the wrong tool here: it stops at the first character it does
 * not know, so "80,5" became 80 and "1.2.3" became 1.2. `Number` rejects the
 * whole string instead, after the decimal comma has become a dot.
 */
export function parseDecimalInput(raw: string): number | null {
  const trimmed = raw.trim();
  // The length guard keeps a pasted essay from reaching Number at all.
  if (trimmed === '' || trimmed.length > 12) return null;
  const num = Number(trimmed.replace(',', '.'));
  return Number.isFinite(num) ? num : null;
}
