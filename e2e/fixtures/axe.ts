import { expect, type BrowserContextOptions, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

/**
 * The axe setup every accessibility spec shares. There are no waived rules:
 * every finding fails. A finding that is genuinely hard to fix gets a named,
 * reasoned entry here rather than a silent skip, so it shows up in review.
 */

export const AXE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'];

/**
 * The four ways the web is checked: both themes, at desktop size and at a
 * 390px phone. The phone is a touch device, so ResponsiveDialog renders its
 * drawer and the shell its bottom tab bar. The theme follows the OS by
 * default (lib/theme.ts), so the colour scheme alone selects it.
 */
export interface Variant {
  name: string;
  dark: boolean;
  mobile: boolean;
  options: BrowserContextOptions;
}

export const VARIANTS: Variant[] = [false, true].flatMap((mobile) => [false, true].map((dark) => ({
  name: `${dark ? 'dark' : 'light'}, ${mobile ? '390px phone' : 'desktop'}`,
  dark,
  mobile,
  options: {
    colorScheme: dark ? 'dark' : 'light',
    viewport: mobile ? { width: 390, height: 844 } : { width: 1280, height: 900 },
    ...(mobile ? { isMobile: true, hasTouch: true } : {}),
  } satisfies BrowserContextOptions,
})));

/**
 * Let finite animations (a dialog's fade/zoom-in, a drawer's slide) finish
 * first: axe measures colour contrast on the rendered pixels, so a half-faded
 * dialog reads as low contrast. Infinite ones (skeleton pulse) are skipped,
 * they never finish.
 */
export async function settleAnimations(page: Page) {
  await page.evaluate(() => Promise.all(document.getAnimations()
    .filter((a) => a.effect?.getComputedTiming().iterations !== Infinity)
    .map((a) => a.finished.catch(() => undefined))));
}

type Violation = { id: string; nodes: { target: unknown[] }[] };
const summarize = (vs: Violation[]) => vs.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`);

/**
 * Run axe over the page as it is now and record any violation as a SOFT
 * failure labelled with `where`, so one run reports every screen's findings
 * instead of stopping at the first. A dark variant first proves the dark
 * theme is really on: a silent light pass must not count as a dark one.
 */
export async function checkAxe(page: Page, where: string, variant?: Variant) {
  if (variant) {
    await expect(page.locator('html'), `${where}: theme`).toHaveClass(variant.dark ? /(^|\s)dark(\s|$)/ : /^(?!.*\bdark\b)/);
  }
  await settleAnimations(page);
  const result = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
  expect.soft(summarize(result.violations), `axe: ${where}`).toEqual([]);
}

/**
 * Exactly one visible h1 per page, and heading levels that never skip one on
 * the way down (h1 -> h3 with no h2 between). axe's page-has-heading-one only
 * asks for at least one, and heading-order only looks at the first skip.
 */
export async function checkHeadings(page: Page, where: string) {
  // Rendered headings only (an sr-only one has a 1px box, so it counts), and
  // none under an open dialog's aria-hidden backdrop.
  const levels = await page.evaluate(() => [...document.querySelectorAll('h1, h2, h3, h4, h5, h6')]
    .filter((h) => h.getClientRects().length > 0 && !h.closest('[aria-hidden="true"], [hidden], [inert]'))
    .map((h) => Number(h.tagName[1])));
  expect.soft(levels.filter((l) => l === 1).length, `${where}: one h1 (levels ${levels.join(',')})`).toBe(1);
  const skips = levels.flatMap((l, i) => (i > 0 && l > levels[i - 1] + 1 ? [`h${levels[i - 1]}->h${l}`] : []));
  expect.soft(skips, `${where}: heading levels skip`).toEqual([]);
}
