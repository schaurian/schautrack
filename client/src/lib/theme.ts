import { useSyncExternalStore } from 'react';

// Light / dark / system, per device. Stored in localStorage rather than on the
// server: there is no server-side theme preference, and a per-device choice is
// what the Android WebView wants. public/theme-init.js applies the same logic
// before first paint (an inline script would be blocked by the CSP).

export type ThemePref = 'light' | 'dark' | 'system';
export const THEME_KEY = 'schautrack.theme';

const DARK_QUERY = '(prefers-color-scheme: dark)';
const LIGHT_BACKGROUND = '#ffffff';
/** The dark theme's grey; global.css's --dark-base wins when it is set. */
const DARK_BACKGROUND = '#1a1a1a';

/** The browser-chrome colour for a theme: the page background it sits on. */
function background(theme: 'light' | 'dark'): string {
  if (theme === 'light') return LIGHT_BACKGROUND;
  const base = typeof getComputedStyle === 'function'
    ? getComputedStyle(document.documentElement).getPropertyValue('--dark-base').trim()
    : '';
  return base || DARK_BACKGROUND;
}

const listeners = new Set<() => void>();

function systemDark(): boolean {
  return typeof window.matchMedia === 'function' && window.matchMedia(DARK_QUERY).matches;
}

export function readThemePref(): ThemePref {
  try {
    const v = window.localStorage.getItem(THEME_KEY);
    return v === 'light' || v === 'dark' || v === 'system' ? v : 'system';
  } catch {
    return 'system';
  }
}

export function resolveTheme(pref: ThemePref, isSystemDark: boolean): 'light' | 'dark' {
  if (pref === 'system') return isSystemDark ? 'dark' : 'light';
  return pref;
}

export function applyTheme(pref: ThemePref): void {
  const resolved = resolveTheme(pref, systemDark());
  const root = document.documentElement;
  root.classList.toggle('dark', resolved === 'dark');
  root.style.colorScheme = resolved;
  // index.html ships one theme-color meta per colour scheme. An explicit choice
  // overrides the OS, so both must then carry the chosen background; on
  // 'system' each goes back to its own scheme's colour.
  for (const meta of document.querySelectorAll<HTMLMetaElement>('meta[name="theme-color"]')) {
    if (pref === 'system') {
      meta.content = background(meta.media.includes('dark') ? 'dark' : 'light');
    } else {
      meta.content = background(resolved);
    }
  }
}

export function setThemePref(pref: ThemePref): void {
  try {
    window.localStorage.setItem(THEME_KEY, pref);
  } catch {
    // Storage blocked (private mode): the choice still applies for this page.
  }
  applyTheme(pref);
  for (const l of listeners) l();
}

/** Follows the OS colour scheme while the preference is 'system'. */
export function watchSystemTheme(): () => void {
  if (typeof window.matchMedia !== 'function') return () => {};
  const mql = window.matchMedia(DARK_QUERY);
  const onChange = () => {
    if (readThemePref() === 'system') applyTheme('system');
  };
  mql.addEventListener('change', onChange);
  return () => mql.removeEventListener('change', onChange);
}

function subscribe(cb: () => void): () => void {
  listeners.add(cb);
  const onStorage = (e: StorageEvent) => {
    if (e.key === THEME_KEY) {
      applyTheme(readThemePref());
      cb();
    }
  };
  window.addEventListener('storage', onStorage);
  return () => {
    listeners.delete(cb);
    window.removeEventListener('storage', onStorage);
  };
}

export function useThemePref(): [ThemePref, (p: ThemePref) => void] {
  const pref = useSyncExternalStore(subscribe, readThemePref, () => 'system' as ThemePref);
  return [pref, setThemePref];
}
