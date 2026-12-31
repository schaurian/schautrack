/**
 * Captures the README and website screenshots from the seeded demo account.
 *
 *   npm run screenshots          # stack + seed + capture (see package.json)
 *   npx tsx scripts/screenshots.ts   # capture only, against a running stack
 *
 * Every capture is DARK mode (owner, 2026-12-20: dark-mode pictures only).
 * The theme is forced through the app's own preference key, not just the
 * emulated colour scheme, so a capture can never fall back to light.
 *
 * Writes docs/screenshots/*.png:
 *   dashboard (desktop, down to the week card; linked from outside),
 *   dashboard-desktop, dashboard-mobile, add-sheet-mobile, plan-desktop,
 *   plan-mobile, settings-desktop, settings-mobile   raw app captures
 *   card-macros, card-timeline, card-trend           single cards, for the website
 *   card-weight                                      the day's weight row and the
 *                                                    weight goal card right under it
 *   card-today-sections, card-empty-day              single cards: the Settings
 *                                                    "Today page" card and the
 *                                                    one-line Entries card of a
 *                                                    day with nothing logged
 *   hero.png                                         the README hero, composed
 *   og.png                                           schautrack.com's link preview, composed
 *
 * `scripts/site-shots.sh` turns these into the website's avif/webp/jpg set and
 * `scripts/store-frames.ts` frames the Android captures for Google Play.
 */
import { chromium, type Page, type Browser } from '@playwright/test';
import { mkdirSync, readFileSync } from 'fs';
import { FRAME } from './frame-style';

const BASE = process.env.SCREENSHOT_BASE_URL || 'http://localhost:3001';
const OUT = process.env.SCREENSHOT_OUT || 'docs/screenshots';
const EMAIL = 'demo@schautrack.app';
const PASSWORD = 'demo1234demo';

const DESKTOP = { width: 1280, height: 800 };
const MOBILE = { width: 390, height: 844 };

/** The demo timezone's date N days back (as scripts/demo-seed.ts computes it). */
function daysBack(n: number): string {
  const today = new Intl.DateTimeFormat('en-CA', { timeZone: process.env.DEMO_TZ || 'Europe/Berlin' }).format(new Date());
  const d = new Date(`${today}T12:00:00Z`);
  d.setUTCDate(d.getUTCDate() - n);
  return d.toISOString().slice(0, 10);
}

async function newDarkPage(browser: Browser, viewport: { width: number; height: number }, scale: number) {
  const ctx = await browser.newContext({ viewport, deviceScaleFactor: scale, colorScheme: 'dark', reducedMotion: 'reduce' });
  await ctx.addInitScript(() => {
    try { localStorage.setItem('schautrack.theme', 'dark'); } catch { /* private mode: colorScheme still says dark */ }
  });
  return ctx.newPage();
}

async function login(page: Page) {
  await page.goto(`${BASE}/login`);
  await page.waitForLoadState('domcontentloaded');
  await page.getByLabel('Email').fill(EMAIL);
  await page.getByLabel('Password').fill(PASSWORD);
  const captcha = page.getByLabel(/captcha|challenge/i).first();
  if (await captcha.isVisible({ timeout: 800 }).catch(() => false)) await captcha.fill('1');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.waitForURL(/dashboard/, { timeout: 20000 });
  await settle(page);
}

/**
 * Step the Timeline back to last week, which the seed fills for both people.
 * This week holds only the days up to today, so on a Monday it showed one to
 * three rings and four empty ones; last week is full whatever the weekday.
 * Fails unless both rows count seven logged days.
 */
async function lastFullWeek(page: Page) {
  const timeline = page.getByTestId('timeline');
  await timeline.getByRole('button', { name: 'Previous week', exact: true }).click();
  await page.waitForFunction(
    () => (document.querySelector('[data-testid="timeline"]')?.textContent?.match(/ of 7 on goal/g) ?? []).length === 2,
    undefined,
    { timeout: 20000 },
  );
  await settle(page);
}

/**
 * Wait for the view to stop moving. The rings and macro bars animate their
 * width/stroke on mount, so capturing too early freezes them mid-sweep.
 */
async function settle(page: Page) {
  await page.waitForLoadState('networkidle').catch(() => {});
  await page.waitForTimeout(1200);
  const dark = await page.evaluate(() => document.documentElement.classList.contains('dark'));
  if (!dark) throw new Error(`${page.url()} rendered in light mode`);
}

async function shot(page: Page, name: string, fullPage = false) {
  await settle(page);
  await page.screenshot({ path: `${OUT}/${name}.png`, fullPage });
  console.log(`  ${OUT}/${name}.png${fullPage ? ' (full page)' : ''}`);
}

/**
 * Crop from the top of the page down to the bottom of `endAt`, so the image
 * ends on a section boundary instead of slicing a card in half.
 */
async function shotThrough(page: Page, name: string, endAt: string) {
  await settle(page);
  const box = await page.locator(endAt).first().boundingBox();
  if (!box) throw new Error(`${endAt} not on ${page.url()}`);
  // A viewport as tall as the crop, so the fixed sidebar reaches the bottom.
  const viewport = page.viewportSize()!;
  const height = Math.ceil(box.y + box.height + 12);
  await page.setViewportSize({ width: viewport.width, height });
  await settle(page);
  await page.screenshot({ path: `${OUT}/${name}.png` });
  await page.setViewportSize(viewport);
  console.log(`  ${OUT}/${name}.png (${height}px tall)`);
}

/** One card, with a little of the page around it so its border is not clipped. */
async function card(page: Page, name: string, selector: string) {
  await settle(page);
  const el = page.locator(selector).first();
  await el.scrollIntoViewIfNeeded();
  await page.waitForTimeout(400);
  const box = await el.boundingBox();
  if (!box) throw new Error(`${selector} not on ${page.url()}`);
  const pad = 12;
  await page.screenshot({
    path: `${OUT}/${name}.png`,
    clip: { x: box.x - pad, y: box.y - pad, width: box.width + 2 * pad, height: box.height + 2 * pad },
  });
  console.log(`  ${OUT}/${name}.png (${selector})`);
}

/** Two stacked elements as one picture, from the top of `from` to the bottom of `to`. */
async function cards(page: Page, name: string, from: string, to: string) {
  await settle(page);
  await page.locator(from).first().scrollIntoViewIfNeeded();
  await page.waitForTimeout(400);
  const a = await page.locator(from).first().boundingBox();
  const b = await page.locator(to).first().boundingBox();
  if (!a || !b) throw new Error(`${from} / ${to} not on ${page.url()}`);
  const pad = 12;
  const x = Math.min(a.x, b.x) - pad, y = Math.min(a.y, b.y) - pad;
  await page.screenshot({
    path: `${OUT}/${name}.png`,
    clip: { x, y, width: Math.max(a.x + a.width, b.x + b.width) + pad - x, height: Math.max(a.y + a.height, b.y + b.height) + pad - y },
  });
  console.log(`  ${OUT}/${name}.png (${from} .. ${to})`);
}

/**
 * Compose the README hero: the desktop app and two phones side by side, on
 * the flat brand stage (no gradients, glows or shadows — see frame-style.ts).
 * Rendered as a page because the browser is already here.
 */
async function composeHero(browser: Browser) {
  const inline = (file: string) => `data:image/png;base64,${readFileSync(`${OUT}/${file}`).toString('base64')}`;
  const html = `<!doctype html><html><head><meta charset="utf-8"><style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { width: 1600px; height: 682px; background: ${FRAME.stage}; }
    .stage { position: relative; width: 1600px; height: 682px; overflow: hidden; background: ${FRAME.stage}; }
    /* Side by side, nothing overlapping, all three the same height, so every
       screen reads whole. 880x550 keeps the desktop capture's 16:10. */
    .desktop {
      position: absolute; left: 64px; top: 64px; width: 884px; height: 554px; overflow: hidden;
      border-radius: 14px; border: 2px solid ${FRAME.edge}; background: ${FRAME.edge};
    }
    .desktop img { width: 100%; display: block; }
    .phone {
      position: absolute; top: 64px; width: 266px; height: 554px; overflow: hidden;
      border-radius: 36px; border: 8px solid ${FRAME.bezel}; outline: 2px solid ${FRAME.edge}; outline-offset: -1px;
      background: ${FRAME.bezel};
    }
    .phone img { width: 100%; height: 100%; object-fit: cover; object-position: top; display: block; border-radius: 28px; }
    .phone-back { left: 980px; }
    .phone-front { left: 1270px; }
  </style></head><body>
    <div class="stage">
      <div class="desktop"><img src="${inline('dashboard-desktop.png')}"></div>
      <div class="phone phone-back"><img src="${inline('dashboard-mobile.png')}"></div>
      <div class="phone phone-front"><img src="${inline('add-sheet-mobile.png')}"></div>
    </div>
  </body></html>`;
  const page = await browser.newPage({ viewport: { width: 1600, height: 682 }, deviceScaleFactor: 2 });
  await page.setContent(html, { waitUntil: 'load' });
  await page.locator('.stage').screenshot({ path: `${OUT}/hero.png` });
  await page.close();
  console.log(`  ${OUT}/hero.png (composed)`);
}

/**
 * The link preview (og:image) for schautrack.com: 1200x630, the wordmark and
 * line next to the desktop app, on the same flat stage as the hero.
 */
async function composeOg(browser: Browser) {
  const data = (path: string, type: string) => `data:${type};base64,${readFileSync(path).toString('base64')}`;
  const html = `<!doctype html><html><head><meta charset="utf-8"><style>
    @font-face { font-family: 'Noto Sans'; font-weight: 400; src: url(${data('scripts/store-assets/noto-sans-latin-400-normal.woff2', 'font/woff2')}) format('woff2'); }
    @font-face { font-family: 'Noto Sans'; font-weight: 700; src: url(${data('scripts/store-assets/noto-sans-latin-700-normal.woff2', 'font/woff2')}) format('woff2'); }
    * { margin: 0; padding: 0; box-sizing: border-box; }
    html, body { width: 1200px; height: 630px; overflow: hidden; background: ${FRAME.stage}; font-family: ${FRAME.font}; color: ${FRAME.ink}; }
    .brand { position: absolute; left: 64px; top: 64px; display: flex; align-items: center; gap: 16px; font-size: 34px; font-weight: 700; }
    .brand img { width: 56px; height: 56px; border-radius: 13px; outline: 1.5px solid ${FRAME.edge}; }
    h1 { position: absolute; left: 64px; top: 170px; width: 470px; font-size: 54px; line-height: 1.08; font-weight: 700; letter-spacing: -0.015em; text-wrap: balance; }
    p { position: absolute; left: 64px; top: 440px; width: 440px; font-size: 24px; line-height: 1.4; color: ${FRAME.inkMuted}; text-wrap: balance; }
    .desktop { position: absolute; left: 580px; top: 64px; width: 860px; height: 538px; overflow: hidden;
               border-radius: 14px; border: 2px solid ${FRAME.edge}; }
    .desktop img { width: 100%; display: block; }
  </style></head><body>
    <div class="brand"><img src="${data('public/logo.svg', 'image/svg+xml')}">Schautrack</div>
    <h1>Track what you eat, on your own server</h1>
    <p>Open-source calorie and macro tracker. Self-host it with Docker.</p>
    <div class="desktop"><img src="${data(`${OUT}/dashboard-desktop.png`, 'image/png')}"></div>
  </body></html>`;
  const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1 });
  await page.setContent(html, { waitUntil: 'load' });
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({ path: `${OUT}/og.png` });
  await page.close();
  console.log(`  ${OUT}/og.png (composed)`);
}

(async () => {
  mkdirSync(OUT, { recursive: true });
  const browser = await chromium.launch();
  console.log(`capturing from ${BASE} (dark)`);

  // ---- desktop -----------------------------------------------------------
  const desktop = await newDarkPage(browser, DESKTOP, 2);
  await login(desktop);
  await lastFullWeek(desktop);
  await shot(desktop, 'dashboard-desktop');
  // The historical standalone dashboard.png: kept because pages outside this
  // repository may link it.
  await shotThrough(desktop, 'dashboard', '[data-testid="timeline"]');
  await card(desktop, 'card-macros', '[data-testid="today-summary"]');
  await card(desktop, 'card-timeline', '[data-testid="timeline"]');
  await cards(desktop, 'card-weight', '[data-testid="weight-row-wrap"]', ':has(> section[aria-labelledby="plan-card-heading"])');
  await desktop.evaluate(() => window.scrollTo(0, 0));

  await desktop.goto(`${BASE}/plan`);
  await shot(desktop, 'plan-desktop');

  // The chart card at the width the website shows it, so its labels are not
  // shrunk to nothing the way a full-width desktop card would be.
  const narrow = await newDarkPage(browser, { width: 640, height: 900 }, 2);
  await login(narrow);
  await narrow.goto(`${BASE}/plan`);
  await card(narrow, 'card-trend', '[data-slot="card"]:has([data-testid="plan-chart-legend"])');
  await narrow.context().close();

  await desktop.goto(`${BASE}/settings`);
  await shot(desktop, 'settings-desktop');
  await card(desktop, 'card-today-sections', '[data-testid="today-sections-card"]');
  await desktop.evaluate(() => window.scrollTo(0, 0));

  // A day before the seeded meal history (it starts 41 days back) but with a
  // weigh-in (every second day): the compact one-line empty Entries card.
  await desktop.goto(`${BASE}/dashboard?date=${daysBack(44)}`);
  await desktop.getByTestId('entries-empty').waitFor({ timeout: 20000 });
  await card(desktop, 'card-empty-day', 'section[aria-labelledby="entries-heading"]');

  // ---- mobile ------------------------------------------------------------
  const mobile = await newDarkPage(browser, MOBILE, 3);
  await login(mobile);
  await shot(mobile, 'dashboard-mobile');

  await mobile.goto(`${BASE}/plan`);
  await shot(mobile, 'plan-mobile');

  await mobile.goto(`${BASE}/settings`);
  await shot(mobile, 'settings-mobile');

  // The add sheet with a meal typed in, so the form reads as in use rather
  // than as an empty form with a disabled button.
  await mobile.goto(`${BASE}/dashboard`);
  await settle(mobile);
  await mobile.getByTestId('add-food-mobile').click();
  const sheet = mobile.getByRole('dialog', { name: 'Add food' });
  await sheet.waitFor({ timeout: 10000 });
  await sheet.locator('#entry-name').fill('Flat white');
  await sheet.locator('#entry-calories').fill('120');
  await mobile.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
  await sheet.evaluate((el) => el.querySelector('[data-slot="drawer-content"], [role="dialog"]')?.scrollTo(0, 0));
  await shot(mobile, 'add-sheet-mobile');

  await composeHero(browser);
  await composeOg(browser);
  await browser.close();
})();
