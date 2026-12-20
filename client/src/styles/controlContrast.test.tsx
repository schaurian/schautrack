import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Switch } from '@/components/ui/switch';
import { Toggle } from '@/components/ui/toggle';
import { Logo } from '@/components/app/Logo';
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

  // The owner's call (2026-12-20): one logo colour everywhere. The in-app tile
  // is the purple of public/logo.svg (launcher icon, favicon, store images) in
  // both themes, so the two can no longer drift apart.
  it("logo tile and mark use public/logo.svg's purple in both themes", () => {
    const svg: string = readFileSync('../public/logo.svg', 'utf8');
    const fill = svg.match(/<rect[^>]*fill="(#[0-9a-f]{6})"/i)?.[1];
    const stroke = svg.match(/<g[^>]*stroke="(#[0-9a-f]{6})"/i)?.[1];
    expect(fill).toBe('#7e22ce');
    for (const block of [lightBlock, darkBlock]) {
      expect(token('brand', block)).toBe(fill);
      expect(token('brand-foreground', block)).toBe(stroke);
    }
    expect(contrast(hex(stroke as string), hex(fill as string))).toBeGreaterThanOrEqual(4.5);
  });

  it('logo tile edge reaches 3:1 on the light and dark surfaces it sits on', () => {
    const brand = hex(token('brand', lightBlock) as string);
    expect(token('brand-border', lightBlock)).toBe('var(--brand)');
    for (const surface of ['background', 'sidebar', 'card']) {
      expect(contrast(brand, hex(token(surface, lightBlock) as string)), surface).toBeGreaterThanOrEqual(3);
    }
    const base = hex(token('dark-base', css) as string);
    const pct = Number(token('brand-border', darkBlock)?.match(/^color-mix\(in srgb, var\(--brand\), #ffffff (\d+)%\)$/)?.[1]);
    const edge = mix(hex(token('brand', darkBlock) as string), [255, 255, 255], pct);
    // background, sidebar (+3%), card (+5%), popover (+7%), muted (+10%)
    for (const step of [0, 3, 5, 7, 10]) {
      expect(contrast(edge, mix(base, [255, 255, 255], step)), `+${step}%`).toBeGreaterThanOrEqual(3);
    }
  });

  it('the Logo draws its tile with the brand fill and edge', () => {
    const { container } = render(<Logo />);
    const rect = container.querySelector('rect') as SVGRectElement;
    expect(rect.getAttribute('fill')).toBe('var(--brand)');
    expect(rect.getAttribute('stroke')).toBe('var(--brand-border)');
    expect(container.querySelector('g')?.getAttribute('stroke')).toBe('var(--brand-foreground)');
  });
});
