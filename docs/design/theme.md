# Schautrack theme: light and dark

Source of truth: `client/src/styles/global.css`. This page explains the palette, lists its contrast ratios, and is the hand-off for the native apps.

## Principles

- **Two complete themes.** Light has near-black text on white. Dark is a grey (never pure black) built from one variable, `--dark-base`. The default follows the OS. Settings → Preferences has a Light / Dark / System toggle, stored per device in `localStorage["schautrack.theme"]` and painted before first render by `public/theme-init.js`.
- **shadcn names.** `background`, `foreground`, `card`, `popover`, `primary`, `secondary`, `muted`, `accent`, `destructive`, `border`, `input`, `ring`, `chart-1..5` and `sidebar-*`, plus four extras: `success`, `warning`, `brand` and `macro-*`. Each is a Tailwind colour (`bg-success`, `text-macro-protein`, …). Outside `components/ui/` no hex or palette literal is allowed (`internal/ui` `TestClientUsesThemeTokens`).
- **Brand.** The primary is sky (`#0ea5e9` family): sky-700 on light, sky-400 on dark. Purple is the logo tile (`brand`) and `chart-2`. `secondary` and `muted` stay neutral greys. `accent`, the hover and selected surface, is a light sky tint.
- **Colour carries meaning, and never alone.**
  - Status: `success` (on goal), `warning` (near: over within the threshold, or short of a target) and `destructive` (over the threshold). These colour the calorie ring, macro bars, day dots, delta text and the Plan badges. Every such element also has `data-status` and a check or triangle icon with text, and the near ring is dashed.
  - Each macro has its own colour: a swatch by its name, its letter in entry rows, and its ring when there is no goal. A status colour always wins over the macro colour.
  - Charts use `chart-1..5` and keep their dash patterns.
- **Dark surfaces.** Everything is `color-mix(in srgb, var(--dark-base), #ffffff N%)`: card 5, popover 7, muted/secondary 10, border 14, input 22, sidebar 3. Accent mixes in 20% sky. Change `--dark-base` (on `:root` or live on `<html>`) and the whole dark theme follows. Any neutral base from `#0c0c0c` to `#262626` keeps every text colour at 4.5:1 or more on background, card and popover. The browser chrome colour (`<meta name="theme-color">`) reads `--dark-base` when the theme is applied.

## Tokens and contrast (WCAG 2.x ratios; dark at the default `--dark-base: #1a1a1a`)

Dark surfaces resolve to: background `#1a1a1a`, card `#252525`, popover `#2a2a2a`, muted/secondary `#313131`, accent `#203b46`, border `#3a3a3a`, input `#4c4c4c`, sidebar `#212121`. Light: background/card/popover `#ffffff`, muted/secondary `#f4f4f5`, accent `#e0f2fe`, border `#e4e4e7`, input `#d4d4d8`, sidebar `#fafafa`.

| token | light | on bg / card / muted | dark | on bg / card / muted |
|---|---|---|---|---|
| `foreground` | `#18181b` | 17.72 / 17.72 / 16.12 | `#ededed` | 14.87 / 13.09 / 11.11 |
| `muted-foreground` | `#52525b` | 7.73 / 7.73 / 7.03 | `#a3a3a3` | 6.90 / 6.08 / 5.16 |
| `primary` | `#0369a1` | 5.93 / 5.93 / 5.40 | `#38bdf8` | 8.12 / 7.16 / 6.07 |
| `destructive` | `#b91c1c` | 6.47 / 6.47 / 5.89 | `#f87777` | 6.54 / 5.76 / 4.89 |
| `success` | `#15803d` | 5.02 / 5.02 / 4.56 | `#4ade80` | 9.99 / 8.80 / 7.47 |
| `warning` | `#b45309` | 5.02 / 5.02 / 4.57 | `#fbbf24` | 10.43 / 9.18 / 7.79 |
| `macro-kcal` | `#4f46e5` | 6.29 / 6.29 / 5.72 | `#8b95f9` | 6.44 / 5.67 / 4.81 |
| `macro-protein` | `#0e7490` | 5.36 / 5.36 / 4.87 | `#22d3ee` | 9.63 / 8.48 / 7.20 |
| `macro-carbs` | `#7c3aed` | 5.70 / 5.70 / 5.18 | `#a78bfa` | 6.40 / 5.63 / 4.78 |
| `macro-fat` | `#c2410c` | 5.18 / 5.18 / 4.71 | `#fb923c` | 7.69 / 6.77 / 5.75 |
| `macro-fiber` | `#4d7c0f` | 4.99 / 4.99 / 4.54 | `#a3e635` | 11.54 / 10.17 / 8.63 |
| `macro-sugar` | `#be185d` | 6.04 / 6.04 / 5.49 | `#f472b6` | 6.57 / 5.79 / 4.91 |
| `chart-1` | `#0369a1` | 5.93 / 5.93 / 5.40 | `#38bdf8` | 8.12 / 7.16 / 6.07 |
| `chart-2` | `#9333ea` | 5.38 / 5.38 / 4.90 | `#c084fc` | 6.59 / 5.80 / 4.92 |
| `chart-3` | `#15803d` | 5.02 / 5.02 / 4.56 | `#4ade80` | 9.99 / 8.80 / 7.47 |
| `chart-4` | `#b45309` | 5.02 / 5.02 / 4.57 | `#fbbf24` | 10.43 / 9.18 / 7.79 |
| `chart-5` | `#be185d` | 6.04 / 6.04 / 5.49 | `#f472b6` | 6.57 / 5.79 / 4.91 |

| pair | light | dark |
|---|---|---|
| `primary-foreground` on `primary` | 5.93 | 6.48 |
| `accent-foreground` on `accent` | 8.24 | 10.10 |
| `foreground` on `popover` | 17.72 | 12.26 |
| `muted-foreground` on `popover` | 7.73 | 5.69 |
| `success-foreground` on `success` | 5.02 | 8.55 |
| `warning-foreground` on `warning` | 5.02 | 8.97 |
| `destructive-foreground` on `destructive` | 6.47 | 6.07 |
| `brand-foreground` on `brand` | 5.92 | 5.92 |
| `brand-border` (logo tile edge) on `sidebar` | 6.69 | 4.19 |
| `foreground` on `sidebar` | 16.97 | 13.75 |
| `primary` on `accent` | 5.17 | 5.52 |

Text needs 4.5:1. Fills such as bars, rings and dots need 3:1. Every pair above passes on background and card. On `muted` (bar tracks, secondary buttons) only fills are drawn, apart from `foreground` and `muted-foreground`.

With the lightest supported base, `--dark-base: #262626`, the lowest text pairs are `muted-foreground` 5.16, `macro-kcal` 4.81 and `destructive` 4.89 on card, and still at least 4.5 on popover.

Verified in Chrome on 2026-12-06 against the seeded demo account: every signed-in page at 390 and 1280 px and the dialogs and drawers at 390 px, light and dark. A script walked every visible text node and composited its colour over the real background chain. It found no pair under its threshold and no pure-black surface, and it was re-run after `--dark-base` was changed live.

## Hand-off for the Android and iOS apps

Mirror these values. On dark, derive the surfaces from the base with the same percentages rather than hard-coding them.

| role | light | dark |
|---|---|---|
| base / background | `#ffffff` | `--dark-base` `#1a1a1a` |
| surface (card) | `#ffffff` | base + 5% white |
| surface raised (popover, sheet) | `#ffffff` | base + 7% white |
| surface muted / secondary | `#f4f4f5` | base + 10% white |
| border / input outline | `#e4e4e7` / `#d4d4d8` | base + 14% / + 22% white |
| text / text muted | `#18181b` / `#52525b` | `#ededed` / `#a3a3a3` |
| primary / on-primary | `#0369a1` / `#ffffff` | `#38bdf8` / `#082f49` |
| accent (hover, selected) / on-accent | `#e0f2fe` / `#0c4a6e` | base + 20% `#38bdf8` / `#ededed` |
| focus ring | `#0284c7` | `#38bdf8` |
| success / warning / destructive | `#15803d` / `#b45309` / `#b91c1c` | `#4ade80` / `#fbbf24` / `#f87777` |
| on success / warning / destructive | `#ffffff` ×3 | `#052e16` / `#451a03` / `#450a0a` |
| brand tile / mark (logo) | `#7e22ce` / `#f3e8ff` | same |
| brand tile edge (`brand-border`) | = `brand` | `brand` + 30% white (`#a564dd`) |
| macro kcal, protein, carbs | `#4f46e5`, `#0e7490`, `#7c3aed` | `#8b95f9`, `#22d3ee`, `#a78bfa` |
| macro fat, fiber, sugar | `#c2410c`, `#4d7c0f`, `#be185d` | `#fb923c`, `#a3e635`, `#f472b6` |
| chart 1–5 | `#0369a1`, `#9333ea`, `#15803d`, `#b45309`, `#be185d` | `#38bdf8`, `#c084fc`, `#4ade80`, `#fbbf24`, `#f472b6` |

Radius: `0.625rem` (10 px) base; sm −4 px, md −2 px, xl +4 px. Font: Noto Sans.
