// Design review r1 #14: labels, titles and buttons are sentence case, and the
// account actions are "Sign in", "Sign out" and "Create account" everywhere.
// English is the source every other catalogue is translated from, so it is the
// one held to the rule; German capitalises nouns and is exempt by grammar.
import { describe, it, expect } from 'vitest';

type Catalog = { [key: string]: string | Catalog };

const modules = import.meta.glob('./locales/en/*.json', { eager: true });

function strings(cat: Catalog, prefix: string, out: [string, string][]) {
  for (const [k, v] of Object.entries(cat)) {
    if (typeof v === 'string') out.push([prefix + k, v]);
    else strings(v, `${prefix}${k}.`, out);
  }
  return out;
}

const all: [string, string][] = [];
for (const path in modules) {
  const ns = /\/([^/]+)\.json$/.exec(path)![1];
  strings((modules[path] as { default: Catalog }).default, `${ns}:`, all);
}

/** Names that keep their capitals mid-label. */
const PROPER = new Set(['GitHub', 'Android', 'Today', 'Food', 'Facts', 'Shift+Enter']);

/** Capitalised words after the first in a short label, outside a new sentence. */
function titleCased(label: string): string[] {
  if (label.includes('{{')) return [];
  const words = label.trim().split(/\s+/);
  if (words.length > 6) return [];
  const bad: string[] = [];
  let first = true;
  for (const raw of words) {
    const w = raw.replace(/^[^\p{L}\p{N}+]+|[^\p{L}\p{N}+]+$/gu, '');
    if (!/\p{L}/u.test(w)) {
      if (/[.!?·:]/.test(raw)) first = true; // " · Hold or …" starts afresh
      continue; // emoji, "+"
    }
    const upperFirst = w[0] !== w[0].toLowerCase();
    const acronym = w === w.toUpperCase() || /\d/.test(w);
    if (!first && upperFirst && !acronym && !PROPER.has(w)) bad.push(w);
    first = /[.!?·:]$/.test(raw);
  }
  return bad;
}

describe('English labels are sentence case (review r1 #14)', () => {
  it('has no Title Case labels', () => {
    const offenders = all.filter(([, v]) => titleCased(v).length > 0).map(([k, v]) => `${k} = ${v}`);
    expect(offenders).toEqual([]);
  });

  it('names the account actions Sign in, Sign out and Create account', () => {
    const get = (key: string) => all.find(([k]) => k === key)?.[1];
    expect(get('common:nav.login')).toBe('Sign in');
    expect(get('common:nav.logout')).toBe('Sign out');
    expect(get('settings:account.logout')).toBe('Sign out');
    expect(get('auth:login.title')).toBe('Sign in');
    expect(get('auth:login.submit')).toBe('Sign in');
    expect(get('auth:register.submit')).toBe('Create account');
    const loginWords = all.filter(([, v]) => /^(log ?in|log ?out)$/i.test(v.trim()));
    expect(loginWords).toEqual([]);
  });
});
