/**
 * Frames the Android captures for the Google Play listing (and the F-Droid /
 * IzzyOnDroid metadata, which reads the same fastlane folder).
 *
 *   npx tsx scripts/store-frames.ts <dir with dark-store-*.png>
 *
 * Input: the raw 1080x2400 dark-mode screenshots `scripts/android-shots.sh`
 * pulls off the emulator. Output:
 *   app/fastlane/metadata/android/en-US/images/phoneScreenshots/1..7.png
 *     1080x1920 (9:16, Play's minimum is 1080 on the short side), opaque PNG:
 *     a short headline over the app on the flat brand stage
 *   app/fastlane/metadata/android/en-US/images/featureGraphic.png  1024x500
 *   app/assets/screenshot-1..3.png   the first three, for app/README.md
 *
 * Rendered as HTML in Chromium so the type is real text, not a raster font.
 * Flat on purpose: no gradients, glows or drop shadows (frame-style.ts).
 */
import { chromium } from '@playwright/test';
import { copyFileSync, mkdirSync, readFileSync } from 'fs';
import { join } from 'path';
import { FRAME } from './frame-style';

const IN = process.argv[2];
if (!IN) throw new Error('usage: store-frames.ts <dir with dark-store-*.png>');

const META = 'app/fastlane/metadata/android/en-US/images';
const SHOTS = `${META}/phoneScreenshots`;
const README_SHOTS = 'app/assets';

/** Order is the listing order: the first two or three are what most people see. */
const FRAMES: Array<{ shot: string; title: string; sub: string }> = [
  { shot: 'store-today', title: 'Your whole day at a glance', sub: 'Calories and five macros, each with its own goal' },
  { shot: 'store-add', title: 'Log food in seconds', sub: 'Saved foods, a barcode, a photo or a description' },
  { shot: 'store-week', title: 'Keep each other on track', sub: 'Your week and a friend\'s, one ring per day' },
  { shot: 'store-plan-chart', title: 'Plan your weight', sub: 'A daily budget, a target date and your trend' },
  { shot: 'store-todos', title: 'Build daily habits', sub: 'Recurring todos with streaks, and a note per day' },
  { shot: 'store-today-sections', title: 'Make Today yours', sub: 'Show, hide and reorder the sections of your day' },
  { shot: 'store-server', title: 'Self-hosted. Your data stays yours', sub: 'Sign in to your own Schautrack server' },
];

const dataUrl = (path: string, type: string) => `data:${type};base64,${readFileSync(path).toString('base64')}`;
const FONTS = `
  @font-face { font-family: 'Noto Sans'; font-weight: 400; src: url(${dataUrl('scripts/store-assets/noto-sans-latin-400-normal.woff2', 'font/woff2')}) format('woff2'); }
  @font-face { font-family: 'Noto Sans'; font-weight: 700; src: url(${dataUrl('scripts/store-assets/noto-sans-latin-700-normal.woff2', 'font/woff2')}) format('woff2'); }
`;

// The phone: the device screenshot in a flat bezel with a thin light edge.
// It bleeds off the bottom of the canvas, which keeps the UI large enough to
// read at Play's thumbnail size; the cut lands in the lower part of the
// screen, below what each headline talks about.
const PHONE_CSS = `
  .phone { position: absolute; overflow: hidden; background: ${FRAME.bezel};
           border: 7px solid ${FRAME.bezel}; outline: 1.5px solid ${FRAME.edge}; border-radius: 40px; }
  .phone img { display: block; width: 100%; border-radius: 33px; }
`;

function phoneHtml(title: string, sub: string, img: string) {
  return `<!doctype html><html><head><meta charset="utf-8"><style>${FONTS}${PHONE_CSS}
    * { margin: 0; padding: 0; box-sizing: border-box; }
    html, body { width: 540px; height: 960px; background: ${FRAME.stage}; overflow: hidden; }
    body { font-family: ${FRAME.font}; color: ${FRAME.ink}; text-align: center; }
    /* The words sit centred in the band above the phone, one line or two. */
    .head { position: absolute; left: 36px; right: 36px; top: 28px; height: 196px; display: flex; flex-direction: column; justify-content: center; gap: 12px; }
    h1 { font-size: 38px; line-height: 1.12; font-weight: 700; letter-spacing: -0.01em; text-wrap: balance; }
    p  { padding: 0 8px; font-size: 19px; line-height: 1.35; color: ${FRAME.inkMuted}; text-wrap: balance; }
    .phone { left: 60px; top: 240px; width: 420px; }
  </style></head><body>
    <div class="head"><h1>${title}</h1><p>${sub}</p></div>
    <div class="phone"><img src="${img}"></div>
  </body></html>`;
}

function featureHtml(img: string) {
  return `<!doctype html><html><head><meta charset="utf-8"><style>${FONTS}${PHONE_CSS}
    * { margin: 0; padding: 0; box-sizing: border-box; }
    html, body { width: 1024px; height: 500px; background: ${FRAME.stage}; overflow: hidden; }
    body { font-family: ${FRAME.font}; color: ${FRAME.ink}; }
    .brand { position: absolute; left: 72px; top: 118px; display: flex; align-items: center; gap: 18px; }
    .brand img { width: 72px; height: 72px; border-radius: 16px; outline: 1.5px solid ${FRAME.edge}; }
    .brand span { font-size: 44px; font-weight: 700; letter-spacing: -0.01em; }
    h1 { position: absolute; left: 72px; top: 228px; width: 540px; font-size: 40px; line-height: 1.15; font-weight: 700; text-wrap: balance; }
    p { position: absolute; left: 72px; top: 336px; width: 560px; font-size: 21px; line-height: 1.4; color: ${FRAME.inkMuted}; text-wrap: balance; }
    .phone { left: 690px; top: 52px; width: 270px; border-radius: 34px; border-width: 6px; }
    .phone img { border-radius: 28px; }
  </style></head><body>
    <div class="brand"><img src="${dataUrl('public/logo.svg', 'image/svg+xml')}"><span>Schautrack</span></div>
    <h1>Track what you eat, on your own server</h1>
    <p>Calories, macros, weight and habits. Free and open source.</p>
    <div class="phone"><img src="${img}"></div>
  </body></html>`;
}

(async () => {
  mkdirSync(SHOTS, { recursive: true });
  const browser = await chromium.launch();

  const page = await browser.newPage({ viewport: { width: 540, height: 960 }, deviceScaleFactor: 2 });
  for (const [i, f] of FRAMES.entries()) {
    const src = join(IN, `dark-${f.shot}.png`);
    await page.setContent(phoneHtml(f.title, f.sub, dataUrl(src, 'image/png')), { waitUntil: 'load' });
    await page.evaluate(() => document.fonts.ready);
    const out = `${SHOTS}/${i + 1}.png`;
    // omitBackground stays false: Play rejects screenshots with an alpha channel.
    await page.screenshot({ path: out });
    console.log(`  ${out}  <- ${src}`);
    if (i < 3) copyFileSync(out, `${README_SHOTS}/screenshot-${i + 1}.png`);
  }

  const fg = await browser.newPage({ viewport: { width: 1024, height: 500 }, deviceScaleFactor: 1 });
  await fg.setContent(featureHtml(dataUrl(join(IN, 'dark-store-today.png'), 'image/png')), { waitUntil: 'load' });
  await fg.evaluate(() => document.fonts.ready);
  await fg.screenshot({ path: `${META}/featureGraphic.png` });
  console.log(`  ${META}/featureGraphic.png`);

  await browser.close();
})();
