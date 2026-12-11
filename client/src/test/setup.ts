import '@testing-library/jest-dom/vitest';
import { cleanup, waitFor } from '@testing-library/react';
import { afterEach, beforeAll, vi } from 'vitest';
import i18n, { i18nReady } from '@/i18n';

// Import the real i18n instance rather than stubbing useTranslation. Without
// it react-i18next warns NO_I18NEXT_INSTANCE and t() returns the key itself,
// so a query for /decrease/i matches the string "quantityStepper.decrease" and
// the test passes without ever proving the label is translated — or that the
// key exists in the catalog at all. With the real instance, a key deleted from
// common.json fails the component test that depends on it.
beforeAll(async () => {
  // Pin English: the language detector otherwise reads the environment, and a
  // machine set to German would render German copy into assertions written
  // against English.
  await i18nReady;
  await i18n.changeLanguage('en');
});

// Vitest's `globals: true` gives Testing Library its automatic cleanup, but
// only for the default export path. Registering it explicitly means a
// component left mounted by one test cannot leak into the DOM the next one
// queries — the usual cause of a test that passes alone and fails in a suite.
//
// Before unmounting, let any sonner toast that is mid-exit finish leaving.
// Dismissing a toast (its action button, a replacing toast) marks it
// data-removed and starts a bare 200 ms setTimeout that then calls the
// Toaster's setState. Unmounting does not cancel that timer, so a test that
// ends right after an Undo click leaves it pending; on a slow runner it fires
// after jsdom is torn down, React reads `window.event`, and vitest reports
// "ReferenceError: window is not defined" as an unhandled error that fails
// the run although every test passed. Under fake timers the exit would never
// finish, so such a test is left to manage its own timers.
afterEach(async () => {
  if (!vi.isFakeTimers()) {
    await waitFor(() => {
      if (document.querySelector('[data-sonner-toast][data-removed="true"]')) {
        throw new Error('a sonner toast is still leaving');
      }
    });
  }
  cleanup();
});

// jsdom has no matchMedia, and sonner (the toaster) and the theme code call it
// unguarded. Default to "no match" (light, fine pointer, below every
// breakpoint); a test that needs another answer stubs it with vi.stubGlobal.
if (typeof window.matchMedia !== 'function') {
  window.matchMedia = (query: string) =>
    ({
      matches: false,
      media: query,
      onchange: null,
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
      dispatchEvent: () => false,
    }) as unknown as MediaQueryList;
}

// jsdom has no pointer capture; vaul (the mobile drawer) calls it on press.
if (!Element.prototype.setPointerCapture) {
  Element.prototype.setPointerCapture = () => {};
  Element.prototype.releasePointerCapture = () => {};
  Element.prototype.hasPointerCapture = () => false;
}
