import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Switch } from '@/components/ui/switch';
import { Toggle } from '@/components/ui/toggle';
// @ts-expect-error -- the client tsconfig has no node types; vitest runs this file in node.
import { readFileSync } from 'node:fs';

// Design review r1, P3: outlines of unselected controls (the todo checkbox,
// outline toggles such as Limit/Target) reach 3:1 against the surface they sit
// on (WCAG 1.4.11), and in dark mode the switch's "on" knob is the bright one.

function hex(h: string): [number, number, number] {
  const v = h.replace('#', '');
  return [0, 2, 4].map((i) => parseInt(v.slice(i, i + 2), 16)) as [number, number, number];
}
function lum([r, g, b]: [number, number, number]) {
  const f = (c: number) => { const s = c / 255; return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4; };
  return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
}
function contrast(a: [number, number, number], b: [number, number, number]) {
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}
const mix = (a: [number, number, number], b: [number, number, number], pct: number) =>
  a.map((c, i) => Math.round(c + (b[i] - c) * (pct / 100))) as [number, number, number];
const token = (name: string, block: string) => block.match(new RegExp(`--${name}:\\s*([^;]+);`))?.[1].trim();

// Read from disk: vitest stubs CSS imports, ?raw included.
const css: string = readFileSync('src/styles/global.css', 'utf8'); // vitest runs from client/

const lightBlock = css.slice(css.indexOf(':root'), css.indexOf('.dark {'));
const darkBlock = css.slice(css.indexOf('.dark {'));

describe('control outline contrast', () => {
  it('light: at least 3:1 on white cards and the off-white sidebar', () => {
    const border = hex(token('control-border', lightBlock) as string);
    for (const surface of ['card', 'background', 'sidebar']) {
      const s = hex(token(surface, lightBlock) as string);
      expect(contrast(border, s), surface).toBeGreaterThanOrEqual(3);
    }
  });

  it('dark: at least 3:1 on the default dark base and its cards', () => {
    const base = hex(token('dark-base', css) as string);
    const pct = Number(token('control-border', darkBlock)?.match(/#ffffff (\d+)%/)?.[1]);
    const border = mix(base, [255, 255, 255], pct);
    expect(contrast(border, base)).toBeGreaterThanOrEqual(3);
    expect(contrast(border, mix(base, [255, 255, 255], 5))).toBeGreaterThanOrEqual(3);
  });

  it('outline toggles draw their unselected outline with the control border', () => {
    render(<Toggle variant="outline">Limit</Toggle>);
    expect(screen.getByRole('button', { name: 'Limit' }).className).toMatch(/\bborder-control-border\b/);
  });

  it('dark switch: the on knob is bright, the off knob muted', () => {
    const { container } = render(<Switch aria-label="x" />);
    const thumb = container.querySelector('[data-slot="switch-thumb"]') as HTMLElement;
    expect(thumb.className).toContain('dark:data-[state=checked]:bg-foreground');
    expect(thumb.className).toContain('dark:data-[state=unchecked]:bg-muted-foreground');
  });

  it('logo tile takes the palette primary in both themes (review r1 #28)', () => {
    for (const block of [lightBlock, darkBlock]) {
      expect(token('brand', block)).toBe('var(--primary)');
      expect(token('brand-foreground', block)).toBe('var(--primary-foreground)');
    }
  });
});
