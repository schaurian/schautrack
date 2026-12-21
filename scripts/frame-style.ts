/**
 * The one look every composed marketing image shares: the README hero, the
 * Google Play phone screenshots and the feature graphic.
 *
 * Flat on purpose (no gradients, glows or drop shadows). The stage is the
 * launcher icon's purple family (public/logo.svg: tile #7e22ce, glyph #f3e8ff),
 * taken dark so the dark-mode screenshots sit on it without the app's dark
 * grey turning muddy; a thin light edge separates the device from the stage.
 */
export const FRAME = {
  stage: '#3b0764',      // purple-950: the icon tile's hue, deep enough for dark UI
  tile: '#7e22ce',       // the icon tile itself, for small accents
  ink: '#f3e8ff',        // headline colour: the icon glyph
  inkMuted: '#d8b4fe',   // sub-line
  bezel: '#141414',      // device body: darker than the app's #1a1a1a, never pure black
  edge: 'rgba(243, 232, 255, 0.28)',
  font: "'Noto Sans', 'Inter', system-ui, sans-serif",
};
