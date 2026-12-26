// Translation quality guards that key parity (scripts/i18n-parity.mjs) cannot
// see: a locale can have every key and still show English for a million, call
// a passkey two different things, or address the user as "du" on one screen
// and "Sie" on the next.
//
// Catalogs load through the same import.meta.glob as src/i18n/index.ts (see
// catalogs.test.ts for why not node:fs).
import { describe, expect, it } from 'vitest';
import { createInstance } from 'i18next';

type Catalog = Record<string, unknown>;

const modules = import.meta.glob('./locales/*/*.json', { eager: true });
const catalogs: Record<string, Record<string, Catalog>> = {};
for (const path in modules) {
  const match = /\.\/locales\/([^/]+)\/([^/]+)\.json$/.exec(path);
  if (!match) continue;
  const [, lng, ns] = match;
  (catalogs[lng] ??= {})[ns] = (modules[path] as { default: Catalog }).default;
}
const LOCALES = Object.keys(catalogs).sort();

/** Every leaf as `ns:dotted.key` -> value. */
function leaves(lng: string): Map<string, string> {
  const out = new Map<string, string>();
  const walk = (obj: Catalog, ns: string, prefix: string) => {
    for (const [k, v] of Object.entries(obj)) {
      const key = prefix ? `${prefix}.${k}` : k;
      if (v && typeof v === 'object') walk(v as Catalog, ns, key);
      else out.set(`${ns}:${key}`, String(v));
    }
  };
  for (const [ns, cat] of Object.entries(catalogs[lng])) walk(cat, ns, '');
  return out;
}

const PLURAL = /_(zero|one|two|few|many|other)$/;
const pluralBases = [...leaves('en').keys()]
  .filter((k) => k.endsWith('_one') || k.endsWith('_other'))
  .map((k) => k.replace(PLURAL, ''))
  .filter((k, i, all) => all.indexOf(k) === i);

describe('plural forms', () => {
  it('found the plural keys', () => {
    expect(pluralBases.length).toBeGreaterThan(10);
  });

  // i18next looks up exactly `key_<category>` and then the bare key; it never
  // falls back to `_other`. A missing category therefore falls through to the
  // English catalog: French "1 000 000" (CLDR `many`) read "1000000 photo
  // estimates left today". Polish needs few AND many for every count.
  for (const lng of LOCALES) {
    it(`${lng} has every CLDR category its plural rules can select`, () => {
      const keys = leaves(lng);
      const categories = new Intl.PluralRules(lng).resolvedOptions().pluralCategories;
      const missing = pluralBases.flatMap((base) =>
        categories.filter((c) => !keys.has(`${base}_${c}`)).map((c) => `${base}_${c}`),
      );
      expect(missing).toEqual([]);
    });

    it(`${lng} never answers a count with the English text`, () => {
      if (lng === 'en') return;
      const inst = createInstance();
      inst.init({
        lng,
        fallbackLng: 'en',
        resources: { [lng]: catalogs[lng], en: catalogs.en },
        ns: Object.keys(catalogs[lng]),
        defaultNS: 'common',
        interpolation: { escapeValue: false },
      });
      const en = inst.getFixedT('en');
      const own = leaves(lng);
      const enLeaves = leaves('en');
      const leaked: string[] = [];
      for (const key of pluralBases) {
        for (const count of [0, 1, 2, 3, 5, 12, 22, 25, 101, 1_000_000, 1.5]) {
          const opts = { count, name: 'x', avg: '1', unit: 'kg', value: '1' };
          const got = inst.t(key, opts);
          const english = en(key, opts);
          // A form the locale legitimately writes like English ("{{count}}/10000",
          // Dutch " week") is not a leak; the fallback is only visible when no
          // form of the key matches its English counterpart.
          const sameAsEnglish = [...own].some(([k, v]) => k.replace(PLURAL, '') === key && v === enLeaves.get(k));
          if (got === english && !sameAsEnglish) {
            leaked.push(`${key} count=${count}`);
          }
        }
      }
      expect(leaked).toEqual([]);
    });
  }
});

/**
 * One word per concept per locale, and one form of address. Each entry is the
 * variant that must NOT appear, with the word the locale uses everywhere else.
 * Add a line when a review settles a term; the test then holds every catalog
 * to it. The emails hold the same register (internal/service/email_locales_test.go).
 */
type Rule = { banned: RegExp; use: string; whenEn?: (en: string) => boolean };

/** A whole-word pattern; JS `\b` is ASCII-only, so "êtes" would match "tes". */
const word = (alternatives: string, flags = '') =>
  new RegExp(`(?<![\\p{L}-])(?:${alternatives})(?![\\p{L}])`, `u${flags}`);

const GLOSSARY: Record<string, Rule[]> = {
  de: [
    // "ihr" (plural you, both linked users) is fine; the formal register is not.
    { banned: word('Sie|Ihnen|Ihre[nmrs]?'), use: 'du / dein (the informal register of every other string)' },
  ],
  es: [{ banned: word('llaves? de acceso', 'i'), use: 'clave de acceso (passkey)' }],
  fr: [{ banned: word('tu|ton|ta|tes|toi', 'i'), use: 'vous / votre' }],
  nl: [{ banned: word('gelogd', 'i'), use: 'bijgehouden (logged / tracked)' }],
  pt: [
    // English keeps "goal" (calorie goal) and "target" (weight / macro target)
    // apart; so does pt: objetivo and meta.
    {
      banned: word('metas?', 'i'),
      use: 'objetivo (goal; "meta" is target)',
      whenEn: (en) => /\bgoal/i.test(en) && !/\btarget/i.test(en),
    },
    { banned: word('e-mail', 'i'), use: 'email' },
    { banned: word('entradas?', 'i'), use: 'registo (entry)', whenEn: (en) => /\bentr(y|ies)\b(?! field)/i.test(en) },
  ],
};

describe('glossary', () => {
  for (const [lng, rules] of Object.entries(GLOSSARY)) {
    it(`${lng} keeps to its glossary`, () => {
      const hits: string[] = [];
      const enLeaves = leaves('en');
      for (const [key, value] of leaves(lng)) {
        const text = value.replace(/\{\{[^}]*\}\}/g, '');
        const en = enLeaves.get(key) ?? enLeaves.get(key.replace(PLURAL, '_other')) ?? '';
        for (const { banned, use, whenEn } of rules) {
          if (whenEn && !whenEn(en)) continue;
          const m = banned.exec(text);
          if (m) hits.push(`${key}: "${m[0]}" -> ${use}`);
        }
      }
      expect(hits).toEqual([]);
    });
  }

  // A catalog that mixes ' and ’ reads as two translators. The straight one is
  // the majority in every locale, and the one people type in the app.
  for (const lng of LOCALES) {
    it(`${lng} uses one apostrophe`, () => {
      const curly = [...leaves(lng)].filter(([, v]) => v.includes('’')).map(([k]) => k);
      expect(curly).toEqual([]);
    });
  }
});

describe('macro chip letters', () => {
  // The entry row's coloured letters were hard-coded English (P/C/F/Fi/S).
  for (const lng of LOCALES) {
    it(`${lng} has its own, distinct letter per macro`, () => {
      const short = (catalogs[lng].common.macros as Catalog).short as Record<string, string>;
      expect(Object.keys(short).sort()).toEqual(['carbs', 'fat', 'fiber', 'protein', 'sugar']);
      expect(new Set(Object.values(short)).size).toBe(5);
    });
  }
});
