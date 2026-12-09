import { describe, expect, it } from 'vitest';
import i18n from '@/i18n';
import { passkeyRowValue, scopeSummary } from './scopes';

const t = i18n.getFixedT('en', 'settings');
const ALL_WRITE = ['entries', 'weight', 'todos', 'foods', 'notes', 'plan', 'links', 'settings'].map((a) => `${a}:write`);

describe('scopeSummary', () => {
  it('reads every write scope plus AI as full access', () => {
    expect(scopeSummary([...ALL_WRITE, 'ai:estimate'], t)).toBe('Full access');
  });

  it('says so when AI is the only thing missing', () => {
    expect(scopeSummary(ALL_WRITE, t)).toBe('Full access except AI photo estimates');
  });

  it('names the areas in plain language, read-only ones as view only', () => {
    expect(scopeSummary(['weight:read', 'entries:write', 'ai:estimate'], t)).toBe('Food entries, Weight (view only), AI photo estimates');
  });

  it('never shows a raw resource:action scope for a known area', () => {
    const out = scopeSummary(['entries:write', 'foods:write', 'notes:read'], t);
    expect(out).not.toMatch(/:(read|write)/);
    expect(out).toBe('Food entries, Saved foods, Notes (view only)');
  });
});

describe('passkeyRowValue', () => {
  it('reads "None" with no passkeys, a count otherwise', () => {
    expect(passkeyRowValue(0, t)).toBe('None');
    expect(passkeyRowValue(1, t)).toBe('1 passkey');
    expect(passkeyRowValue(3, t)).toBe('3 passkeys');
  });
});
