// Copy that names another control must use that control's real label, in
// every language, or the instruction points at a button that does not exist.
import { describe, expect, it } from 'vitest';

type Catalog = Record<string, Record<string, string>>;
const modules = import.meta.glob('./locales/*/*.json', { eager: true });
const catalogs: Record<string, Record<string, Catalog>> = {};
for (const path in modules) {
  const m = /\.\/locales\/([^/]+)\/([^/]+)\.json$/.exec(path);
  if (m) (catalogs[m[1]] ??= {})[m[2]] = (modules[path] as { default: Catalog }).default;
}
const LOCALES = Object.keys(catalogs).sort();

describe('copy that names other controls', () => {
  it('finds all eight locales', () => {
    expect(LOCALES).toEqual(['de', 'en', 'es', 'fr', 'it', 'nl', 'pl', 'pt']);
  });

  it.each(LOCALES)('%s: the Saved foods empty state names the real buttons', (lng) => {
    const d = catalogs[lng].dashboard;
    const empty = d.savedFoods.emptyState;
    expect(empty).toContain(d.entries.saveAsQuickAddLabel);
    expect(empty).toContain(d.savedFoods.newButton);
  });

  it.each(LOCALES)('%s: the Preferences section is not named like the Settings page', (lng) => {
    const pageTitle = catalogs[lng].common.nav.settings;
    expect(catalogs[lng].settings.sections.preferences).not.toBe(pageTitle);
  });
});
