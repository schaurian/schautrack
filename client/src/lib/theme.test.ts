import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// The logic project runs in node: give the module the little DOM it touches.
type Listener = () => void;
let dark = false;
let mqListeners: Listener[] = [];
const store = new Map<string, string>();
const classes = new Set<string>();
const root = {
  classList: { toggle: (c: string, on: boolean) => (on ? classes.add(c) : classes.delete(c)) },
  style: { colorScheme: '' },
};
const metas = [
  { media: '(prefers-color-scheme: light)', content: '#ffffff' },
  { media: '(prefers-color-scheme: dark)', content: '#1a1a1a' },
];
const cssVars = new Map<string, string>();

beforeEach(() => {
  dark = false;
  mqListeners = [];
  store.clear();
  cssVars.clear();
  classes.clear();
  root.style.colorScheme = '';
  vi.stubGlobal('window', {
    matchMedia: () => ({
      get matches() { return dark; },
      addEventListener: (_: string, l: Listener) => mqListeners.push(l),
      removeEventListener: (_: string, l: Listener) => { mqListeners = mqListeners.filter((x) => x !== l); },
    }),
    localStorage: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => void store.set(k, v),
    },
    addEventListener: () => {},
    removeEventListener: () => {},
  });
  vi.stubGlobal('document', { documentElement: root, querySelectorAll: () => metas });
  vi.stubGlobal('getComputedStyle', () => ({ getPropertyValue: (k: string) => cssVars.get(k) ?? '' }));
});

afterEach(() => vi.unstubAllGlobals());

const load = () => import('./theme');

function flipSystem(isDark: boolean) {
  dark = isDark;
  for (const l of mqListeners) l();
}

describe('theme', () => {
  it('reads a missing or invalid preference as system', async () => {
    const { readThemePref, THEME_KEY } = await load();
    expect(readThemePref()).toBe('system');
    store.set(THEME_KEY, 'blue');
    expect(readThemePref()).toBe('system');
  });

  it('resolves system from the OS', async () => {
    const { resolveTheme } = await load();
    expect(resolveTheme('system', true)).toBe('dark');
    expect(resolveTheme('system', false)).toBe('light');
    expect(resolveTheme('light', true)).toBe('light');
  });

  it('applies dark and light to <html>', async () => {
    const { applyTheme } = await load();
    applyTheme('dark');
    expect(classes.has('dark')).toBe(true);
    expect(root.style.colorScheme).toBe('dark');
    expect(metas.map((m) => m.content)).toEqual(['#1a1a1a', '#1a1a1a']);
    applyTheme('light');
    expect(classes.has('dark')).toBe(false);
    expect(root.style.colorScheme).toBe('light');
    expect(metas.map((m) => m.content)).toEqual(['#ffffff', '#ffffff']);
    applyTheme('system');
    expect(metas.map((m) => m.content)).toEqual(['#ffffff', '#1a1a1a']);
  });

  it('paints the dark browser chrome in the configured --dark-base', async () => {
    const { applyTheme } = await load();
    cssVars.set('--dark-base', ' #262626');
    applyTheme('dark');
    expect(metas.map((m) => m.content)).toEqual(['#262626', '#262626']);
    applyTheme('system');
    expect(metas.map((m) => m.content)).toEqual(['#ffffff', '#262626']);
  });

  it('persists the preference', async () => {
    const { setThemePref, THEME_KEY } = await load();
    setThemePref('light');
    expect(store.get(THEME_KEY)).toBe('light');
  });

  it('follows the OS only while the preference is system', async () => {
    const { setThemePref, watchSystemTheme } = await load();
    const stop = watchSystemTheme();
    setThemePref('system');
    flipSystem(true);
    expect(classes.has('dark')).toBe(true);
    flipSystem(false);
    expect(classes.has('dark')).toBe(false);

    setThemePref('light');
    flipSystem(true);
    expect(classes.has('dark')).toBe(false); // light stays light
    stop();
  });
});
