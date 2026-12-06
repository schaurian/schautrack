# Schautrack Web Redesign (shadcn/ui, monochrome) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: use superpowers:subagent-driven-development or superpowers:executing-plans to carry this plan out task by task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Rebuild the whole web client on shadcn/ui with a strictly monochrome theme (black on white, white on black, red only for destructive), a new mobile-first app shell and information hierarchy, and skeleton, empty and error states everywhere. Every route and feature keeps working.

**Architecture:** One integration branch, `schautrack-redesign`, cut from `origin/main` at `6f65c38f`. First comes **Foundation**: shadcn init, tokens, the theme, the new primitives, the shell, the toast adapter, the overlay history, the whole i18n wording table, and a legacy bridge so every page still compiles. Foundation merges into the integration branch. After it, **five lanes** branch off it, each owning a disjoint set of files, and merge back with `--no-ff`. A **Final** task deletes the bridge, turns on the guard tests, runs the full gate, and opens the one PR from `schautrack-redesign` to `main`. The owner merges that PR; no agent ever merges to `main`.

**Tech Stack:**
- Existing: React 19, Vite 8, TypeScript 7, React Router 8, TanStack Query 5, Zustand 5, Tailwind v4, tw-animate-css, class-variance-authority, clsx, tailwind-merge, lucide-react.
- New: shadcn/ui ("new-york" style, `neutral` base, CSS variables), the `radix-ui` umbrella package, `vaul` (drawer), `sonner` (toast), `react-day-picker` and `date-fns` (calendar), `recharts` (chart), `cmdk` (command), and `react-hook-form` with `zod` and `@hookform/resolvers` (form).
- Font: Noto Sans only, self-hosted via `@fontsource/noto-sans`.
- Gates and tests: Vitest, Playwright 1.64.1 and Go `internal/ui` guard tests. All of them run on w0.

**Spec:** this document. The inputs were three read-only audits at `6f65c38f`. Their screenshots are the "before" baseline: `w0:/mnt/build/scratch/audit-visual-redesign/auditvis-shots/` (`{m|d}-{light|dark}-<page>.png`, m = 390px, d = 1280px) and `w0:/mnt/build/scratch/redesign-audit-ia-nav/shots{,2,3}/`. The capture script is `w0:/mnt/build/scratch/audit-visual-redesign/auditvis-capture.ts`. Its `BASE` constant is hard-coded to `http://localhost:3091`; change it to your lane's port.

## Coordinator rulings

## Global Constraints

**Branches and merging**
- Integration branch `schautrack-redesign`. Each lane branch is `redesign/<slug>`, cut from `schautrack-redesign` *after* Foundation is merged into it.
- Lanes never merge anything. The coordinator merges a lane only after two checks:
  1. `git diff --name-only schautrack-redesign...redesign/<slug>` lists only paths that the File map assigns to that lane.
  2. The lane's gate output ends in `EXIT=0`.
- No PR into `main` until the Final task. Nothing is ever merged to `main` by an agent.

**Working on w5 (the workstation) and w0 (the build host)**
- One clone per branch on w5: `/home/schaurian/Sync/code/<branch-name-with-slashes-as-dashes>`. Never touch `/home/schaurian/Sync/code/schautrack`.
- Nothing builds, tests, formats or screenshots on w5. Everything heavy runs on w0 (`ssh w0`) in `/mnt/build/scratch/schautrack-redesign-<slug>/`. Name every scratch file per branch.
- Stage by explicit path only. Never `git add -A`, `git add .` or `git commit -a`.
- Every commit ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Use a conventional title (`feat(web):`, `refactor(web):`, `test(e2e):`).
- `w0-build` and `w0-fmt` are taldro-only and must not be used here. Use the recipes in "Gate recipes" below.
- Waits run in the foreground and are bounded (`timeout 1800 ...`). Never pipe a gate through `tail` or `head`; end it with `; echo "EXIT=$?"`.

**i18n**
- Lanes NEVER edit `client/src/i18n/locales/**`. Foundation seeds every new key from the Wording table below, in all 8 locales (de, en, es, fr, it, nl, pl, pt).
- A lane that needs a key not in the table stops and asks the coordinator, who adds it on `schautrack-redesign`.
- No existing key's English value changes. The e2e suite finds controls by that copy ("Log In", "Track", "Add food", "Delete entry", "Undo", "Today", "Settings").
- Every user-visible string goes through `t()`. `i18n:drift` and `i18n:check` must pass. `removeUnusedKeys` is false, so seeded-but-unused keys are fine. Keep catalogs sorted (`sort: true`).

**Selectors**
- Selectors that other lanes' specs rely on are frozen. Keep these accessible names and ids:
  - Accessible names: button "Add food", dialog "Add food", "Track", "Delete entry", "Undo", dialog /confirm it's you/, dialog "Time of day", nav links "Today", "Plan", "Settings", "Account".
  - Test ids: `share-card`, `welcome-tour`, `welcome-tour-next`, `entry-calories`, `entry-macro-*`, `settings-page`, `account-page`, `goal-prompt-cta`, `goal-prompt-dismiss`, `time-picker-trigger`, `ai-settings-card`, `admin-user-row`.
  - Ids and placeholders: `#pref-weight-unit`, `#pref-timezone`, `#password`, `#confirm-password`, "Search by email...", "Todo name", "Email (optional)", "Write a note".
  - Attributes: `data-fab`, `data-modal-layer`, and `data-value` on Select triggers and options.
- A lane may change a selector only in a spec it owns.

**Code rules**
- `inputmode="tel"` on the calorie input stays.
- No `eval` or `Function()` (the CSP blocks `unsafe-eval`).
- No inline `<script>` (CSP `script-src 'self'`).
- Never a native `<select>` (`TestClientUsesTheSharedSelect`).
- Colour rules, enforced by the Final guard test, which lanes self-check with the grep in Gate recipes:
  - No hex literal, `rgb(a)(`, Tailwind palette colour (`bg-white`, `text-green-400`, ...), `font-display`, `.surface`, or `success`/`warning`/`macro-*`/`primary`-hue tokens outside `components/ui/` and `styles/global.css`.
  - The only colour is `destructive`.
- Touch targets are at least 44×44 CSS px below `lg`. Use the Button/Input sizes from Task F2; never shrink them with ad-hoc `h-8`.
- Navigation uses router `Link`/`navigate` only. No raw `<a href>` to an internal route, and no `setTimeout(navigate)`.
- Code that navigates right after closing a `ResponsiveDialog` must `await whenHistorySettled()` first (Task F4).

**Mutations**
- Every rule names one mutation. **MUST-RUN** ones (money, data, privacy, a security boundary) are run by the lane: apply all of them, run the named tests in ONE w0 call, revert, and paste the red output in the merge request to the coordinator. List the rest as "not run".

**E2E**
- E2E runs once per lane, for the lane's owned specs only, at the end of the lane. The Final task runs the full suite.

**Gate recipes** (`<slug>` is the lane slug, `<ref>` a pushed branch; `<P>` is the lane's port digit: F=0, L1=1, L2=2, L3=3, L4=4, L5=5, Final=9)

```
# one-time clone on w0
ssh w0 'git clone -q https://github.com/schaurian/schautrack.git /mnt/build/scratch/schautrack-redesign-<slug>/repo; echo "EXIT=$?"'

# U — unit gate at a pushed ref (client)
ssh w0 'cd /mnt/build/scratch/schautrack-redesign-<slug>/repo && git fetch -q origin && git checkout -q --detach origin/<ref> && git log --oneline -1 && timeout 1800 docker run --rm --user "$(id -u):$(id -g)" -e npm_config_cache=/tmp/npmc -v "$PWD":/w -w /w/client node:24-alpine sh -c "npm ci --no-audit --no-fund && npm run typecheck && npm run lint && npm test && npm run i18n:drift && npm run i18n:check"; echo "EXIT=$?"'

# G — Go guard tests
ssh w0 'cd /mnt/build/scratch/schautrack-redesign-<slug>/repo && timeout 900 docker run --rm --user "$(id -u):$(id -g)" -e GOCACHE=/tmp/gc -e GOPATH=/tmp/gp -v "$PWD":/w -w /w golang:1.27.4-alpine go test ./internal/ui/...; echo "EXIT=$?"'

# E — e2e for named specs. Write the override once:
#   /mnt/build/scratch/schautrack-redesign-<slug>/override.yml
#   services:
#     web:     { ports: !override ["127.0.0.1:331<P>:3000"], environment: ["PASSKEYS_RP_ORIGINS=http://localhost:331<P>"] }
#     mailpit: { ports: !override ["127.0.0.1:831<P>:8025"] }
ssh w0 'cd /mnt/build/scratch/schautrack-redesign-<slug>/repo && export COMPOSE_PROJECT_NAME=st-<slug> && docker compose -f compose.test.yml -f ../override.yml down -v; timeout 1200 docker compose -f compose.test.yml -f ../override.yml up -d --build --wait && timeout 2400 docker run --rm --network host --group-add "$(getent group docker | cut -d: -f3)" --user "$(id -u):$(id -g)" -e HOME=/tmp -e npm_config_cache=/tmp/npmc -e COMPOSE_PROJECT_NAME=st-<slug> -e E2E_BASE_URL=http://localhost:331<P> -e MAILPIT_URL=http://localhost:831<P> -v /var/run/docker.sock:/var/run/docker.sock -v /usr/bin/docker:/usr/bin/docker:ro -v "$PWD":/w -w /w mcr.microsoft.com/playwright:v1.64.1-noble sh -c "npm ci --no-audit --no-fund && npx tsx e2e/setup-test-user.ts && npx playwright test <spec files> --reporter=line --workers=2"; echo "EXIT=$?"; docker compose -f compose.test.yml -f ../override.yml down -v'

# S — screenshots: copy auditvis-capture.ts to ../shots-<slug>.ts, set BASE to http://localhost:331<P>, keep only
#     the lane's pages, run it in the same playwright container (with the stack from E still up, i.e. run S before the down),
#     OUT=/w/../shots-<slug>. Seed demo data first: COMPOSE_PROJECT_NAME=st-<slug> npx tsx scripts/demo-seed.ts
#     (needs E2E_BASE_URL as above). Output names: {m|d}-{light|dark}-<page>[-<state>].png at 390x844 and 1280x900.

# Colour self-check (run on w5; it is a grep, not a build). Must print nothing for the lane's own files:
grep -nE "#[0-9a-fA-F]{6}([0-9a-fA-F]{2})?\b|\[#[0-9a-fA-F]{3,4}\]|rgba?\(|\b(bg|text|border|ring|fill|stroke|from|via|to|outline|shadow|decoration)-(white|black|slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)\b|font-display|\bsurface\b|\b(bg|text|border|ring|fill|stroke)-(success|warning|macro-[a-z]+)\b|components/legacy" <lane files>
```

## Decided questions

1. **Delivery.** The plan lives at `docs/plans/schautrack-redesign.md` on `schautrack-redesign` and ships inside the redesign PR. As the brief requires, it does not go to `docs/superpowers/plans/` through a separate docs PR to `main`.
2. **Bridge.** Foundation `git mv`s the old PascalCase primitives to `client/src/components/legacy/` and rewrites every import in one mechanical commit, so lanes can start in parallel.
   - Legacy components are re-skinned onto the new tokens; their API is unchanged.
   - Lanes move their own files off `legacy/`. Final deletes the directory, and `TestClientHasNoLegacyImports` keeps it gone.
3. **Overlays.** There is one `ResponsiveDialog`: a vaul Drawer below 768px and a Radix Dialog from 768px up. Native `confirm()` becomes `AlertDialog`.
   - Add food does **not** stack dialogs. The AI photo, barcode and saved-foods manager become *views inside the one Add food dialog*, each with a Back control.
   - The `mobile-shell` stacking tests are rewritten (L2) to pin the new invariant: the scanner view lives inside the Add food dialog; Escape or Back returns to the form with typed values kept; a second Escape closes.
   - `data-modal-layer="scanner" | "saved-foods"` stays on the view container.
4. **Phone Back closes overlays.** `useOverlayHistory` pushes one history entry per open `ResponsiveDialog`. Back pops it and closes the dialog; closing from the UI pops it with `history.back()`. AlertDialog, Popover and DropdownMenu do not push.
5. **Theme.** `light | dark | system`, stored in `localStorage["schautrack.theme"]`, default `system`. It is not stored on the server, because the UI has no server-side theme preference and the per-device choice is right for the Android WebView.
   - Pre-paint is a classic script `public/theme-init.js` loaded in `<head>`. It is CSP-safe because the CSP allows `script-src 'self'`, and an inline script would be blocked.
   - The toggle lives in Settings → Preferences.
6. **Status encoding (no hue).** Every status-bearing element carries `data-status="success|warning|danger|none"`. Specs assert that attribute; for `danger` they also assert the computed colour equals the destructive token.

   | status | ring stroke | macro bar fill | day dot | text cue |
   |---|---|---|---|---|
   | success (under limit / target met) | `--foreground`, solid | `bg-foreground` | solid `bg-foreground` | check icon + "x left" |
   | warning (over, within threshold / under target) | `--foreground`, dashed `stroke-dasharray: 6 4` | `.bg-hatch` (diagonal foreground hatch) | `.bg-hatch` + 1px foreground border | triangle icon + "x over" |
   | danger (beyond threshold) | `--destructive` | `bg-destructive` | `bg-destructive` | destructive text + "x over" |
   | none (no goal) | `--muted-foreground` | `bg-muted-foreground` | — | muted text |
   | zero / no data (dots) | — | — | `bg-muted` / dashed `border-border` transparent | — |

   - Selected day: `ring-2 ring-foreground ring-offset-2 ring-offset-background`.
   - Today: a 2px foreground underline bar under the dot.
   - Macros are told apart by their printed label only. All macro bars use the same style.
   - Charts use gray shades and dash patterns (Task L4.2).
7. **Dates.** Native `<input type="date">` stays for typed dates (entry form, plan target date, timeline range), restyled via the shadcn Input. Those specs `.fill()` them.
   - The dashboard day control becomes `‹ date ›`: two icon Buttons around a Popover with Calendar.
   - L1 rewrites `day-boundary.spec.ts` (its only consumer) to drive it.
8. **Checkboxes and switches** become Radix Checkbox/Switch (role `checkbox`/`switch`). Each owning lane updates its specs' `input[type="checkbox"]` selectors to `getByRole(...)`. The completed-todo `line-through` class stays.
9. **Routing.** Every existing path keeps resolving, including the server redirects to `/login?error=*`, `/settings?error|success=oidc_*`, `/account?error|success`, `/delete`, `/settings/email/verify`, `/verify-email` and `/reset-password`. Foundation adds two things:
   - a `*` NotFound route;
   - for the dashboard, the selected date and viewed user move into the URL as `/dashboard?date=YYYY-MM-DD&user=<id>`. L1 does this inside its own files; `router.tsx` is unchanged for it.
10. **Navigation.**
    - Same order everywhere: Today, Plan, Settings, Account. Four bottom tabs, never five.
    - Admin is not a tab. It is a row in Account ("Administration") and, at `lg` and up, a separate link at the bottom of the sidebar.
    - Friends stay on Today, behind the view switcher; link management stays in Settings → Sharing.
11. **Settings vs Account** stay two routes, keeping the e2e tests "account tab reaches logout in one tap" and the OIDC redirects.
    - Settings becomes one grouped page: Goals & tracking, Preferences, Sharing, AI, Help & about. Each group has an `id` anchor and there is an in-page section nav. There are no sub-routes.
    - Account: Profile, Security, Developer, Your data, Support, Administration (admins only), Danger zone, Log out.
12. **Goal setting.** Calorie and macro goals stay in Settings → Goals & tracking (`#goals`); Plan keeps "Apply as my calorie goal".
    - The goal prompt and the tour's last step go to `/settings#goals`.
    - Plan links there instead of duplicating the form. Moving the macro form to Plan would cross two lanes for little gain.
13. **Disabled submits** (Register "Continue", "Track", "Delete my account") stay disabled, which existing specs rely on, but get a visible muted helper line saying what is missing (wording table).
14. **Footer.** The authenticated shell has no footer. Legal links, version, GitHub and the store link render in a shared `AboutLinks` component, shown in the guest footer and in Settings → Help & about.
15. **Logo.** It becomes a monochrome inline SVG (`components/app/Logo.tsx`, `currentColor`): a circle outline with a crossed fork and spoon, after the old mark.
    - The PNG/WebP favicons, `logo.png`, `logo-128.webp` and `og-image.jpg` are re-rendered from `public/logo.svg` as white on black.
    - The colour Google Play badge is replaced by an outline Button link "Get it on Google Play".
16. **Font.** Noto Sans only. Space Grotesk, `--font-display` and the `font-display` class go.
    - Type scale:
      - body `text-base` (16px; no more 15px, and inputs stay at 16px to avoid iOS zoom);
      - secondary `text-sm`;
      - captions `text-xs`;
      - page title `text-2xl font-semibold tracking-tight`;
      - card title `text-base font-semibold`;
      - hero numbers `text-4xl font-semibold tabular-nums`.
    - Labels are sentence case, never uppercase-tracked eyebrows.
17. **Calendar.** shadcn Calendar is used only in the dashboard date popover. **Command** (cmdk) is used for the user search in Admin → Users. **Chart** (recharts) is used for PlanChart and the dashboard weight sparkline.
18. **Length.** The plan runs to about 1,150 lines against the ~1,000 target: the brief asked for tokens, wireframes and a wording table in the plan itself, and those are the decisions. Behaviour elsewhere is stated, not coded.
19. **shadcn Form.** If the current registry no longer serves `form`, use `field` with react-hook-form and record it in the commit message. Forms move to `Form`/`FormField`/`FormMessage` where a lane rewrites them; the API calls stay identical.

## Design system

**Tokens.** Write these exactly; they replace the whole `@theme` block in `client/src/styles/global.css`.

```css
@import "tailwindcss";
@import "tw-animate-css";
@custom-variant dark (&:is(.dark *));

:root {
  --radius: 0.625rem;
  --background: #ffffff;  --foreground: #000000;
  --card: #ffffff;        --card-foreground: #000000;
  --popover: #ffffff;     --popover-foreground: #000000;
  --primary: #000000;     --primary-foreground: #ffffff;
  --secondary: #f5f5f5;   --secondary-foreground: #000000;
  --muted: #f5f5f5;       --muted-foreground: #737373;
  --accent: #f5f5f5;      --accent-foreground: #000000;
  --destructive: #dc2626; --destructive-foreground: #ffffff;
  --border: #e5e5e5;      --input: #d4d4d4;   --ring: #000000;
  --chart-1: #000000; --chart-2: #525252; --chart-3: #a3a3a3; --chart-4: #d4d4d4; --chart-5: #737373;
  --sidebar: #ffffff; --sidebar-foreground: #000000; --sidebar-border: #e5e5e5;
  --sidebar-accent: #f5f5f5; --sidebar-accent-foreground: #000000;
  color-scheme: light;
}
.dark {
  --background: #000000;  --foreground: #ffffff;
  --card: #0a0a0a;        --card-foreground: #ffffff;
  --popover: #0a0a0a;     --popover-foreground: #ffffff;
  --primary: #ffffff;     --primary-foreground: #000000;
  --secondary: #171717;   --secondary-foreground: #ffffff;
  --muted: #171717;       --muted-foreground: #a3a3a3;
  --accent: #171717;      --accent-foreground: #ffffff;
  --destructive: #dc2626; --destructive-foreground: #ffffff;
  --border: #262626;      --input: #404040;   --ring: #ffffff;
  --chart-1: #ffffff; --chart-2: #d4d4d4; --chart-3: #737373; --chart-4: #404040; --chart-5: #a3a3a3;
  --sidebar: #000000; --sidebar-foreground: #ffffff; --sidebar-border: #262626;
  --sidebar-accent: #171717; --sidebar-accent-foreground: #ffffff;
  color-scheme: dark;
}
@theme inline {
  --font-sans: 'Noto Sans', system-ui, -apple-system, sans-serif;
  --color-background: var(--background); --color-foreground: var(--foreground);
  --color-card: var(--card); --color-card-foreground: var(--card-foreground);
  --color-popover: var(--popover); --color-popover-foreground: var(--popover-foreground);
  --color-primary: var(--primary); --color-primary-foreground: var(--primary-foreground);
  --color-secondary: var(--secondary); --color-secondary-foreground: var(--secondary-foreground);
  --color-muted: var(--muted); --color-muted-foreground: var(--muted-foreground);
  --color-accent: var(--accent); --color-accent-foreground: var(--accent-foreground);
  --color-destructive: var(--destructive); --color-destructive-foreground: var(--destructive-foreground);
  --color-border: var(--border); --color-input: var(--input); --color-ring: var(--ring);
  --color-chart-1: var(--chart-1); --color-chart-2: var(--chart-2); --color-chart-3: var(--chart-3);
  --color-chart-4: var(--chart-4); --color-chart-5: var(--chart-5);
  --color-sidebar: var(--sidebar); --color-sidebar-foreground: var(--sidebar-foreground);
  --color-sidebar-border: var(--sidebar-border); --color-sidebar-accent: var(--sidebar-accent);
  --color-sidebar-accent-foreground: var(--sidebar-accent-foreground);
  --radius-sm: calc(var(--radius) - 4px); --radius-md: calc(var(--radius) - 2px);
  --radius-lg: var(--radius); --radius-xl: calc(var(--radius) + 4px);
}
@layer base {
  * { @apply border-border outline-ring/50; }
  html { -webkit-tap-highlight-color: transparent; }
  body { @apply bg-background text-foreground font-sans antialiased; }
  ::selection { @apply bg-foreground text-background; }
}
@utility bg-hatch {
  background-image: repeating-linear-gradient(135deg, var(--foreground) 0 3px, transparent 3px 7px);
}
```

- Contrast, all at or above 4.5:1: muted text 4.74:1 on white and 8.9:1 on black; destructive 4.6:1 on black and 4.8:1 on white.
- Foundation keeps three temporary aliases so un-migrated pages still render. All three go in Final:
  - `--font-display: var(--font-sans)`;
  - `--color-success`, `--color-warning` and `--color-macro-*` set to `var(--foreground)`;
  - a `.surface` class equal to `bg-card text-card-foreground border rounded-xl`.
- Delete everything else in the old file: gradient body, dark-only autofill/scrollbar/checkbox CSS, cyan `::selection`, `toast-replace`.

**Spacing and layout.**
- 4px grid using Tailwind defaults.
- Cards: `p-4` mobile, `lg:p-6`, `gap-4` between cards on mobile and `gap-6` at `lg`.
- Page gutter `px-4` / `lg:px-8`.
- Content widths: guest pages `max-w-5xl`; auth cards `max-w-sm`; app pages `max-w-6xl` at `lg`, as two columns on Dashboard and one column (`max-w-3xl`) on Settings, Account, Plan and Admin.
- Radius scale from `--radius`. Borders are 1px `border-border`. No shadows except the overlays' own.

**Components.** These are generated into `client/src/components/ui/` by the shadcn CLI and used everywhere:
- Required by the brief: button, input, label, card, dialog, sheet, drawer, tabs, select, dropdown-menu, popover, tooltip, sonner, progress, badge, avatar, separator, skeleton, switch, checkbox, radio-group, form, table, calendar, chart, command, alert-dialog, scroll-area.
- Added by this plan: alert, textarea, toggle-group, collapsible.

Custom components that stay, restyled to tokens and kept in `components/ui/`:
- `Ring.tsx`
- `QuantityStepper.tsx` (Button + Input)
- `InlineEditInput.tsx` (on shadcn Input; `inline-edit-typography.spec` pins its computed font)
- `TimePicker.tsx` (now inside a `ResponsiveDialog` titled "Time of day")

App patterns go in `client/src/components/app/`: ResponsiveDialog, PageHeader, EmptyState, ErrorState, PageSkeleton, LoadingButton, Logo, ThemeToggle and AboutLinks.

**Wireframes.**

```
DASHBOARD — mobile 390                         DASHBOARD — desktop 1280
┌──────────────────────────────────┐           ┌────────┬───────────────────────────────────────────────┐
│ Today          ‹ Sat, Dec 6 ›    │ sticky    │ ◯ logo │ Today              ‹ Sat, Dec 6 ›  [+ Add food] │
│ [You ▾]  (only if links exist)   │ header    │ Today  ├──────────────────────────┬────────────────────┤
├──────────────────────────────────┤           │ Plan   │ ◯ 1,240   760 left       │ Todos 2/5          │
│  ◯ 1,240 kcal   ✓ 760 left       │ summary   │Settings│ Protein ▓▓▓▓▓░ 92/120 g  │ ☐ Stretch          │
│  Protein ▓▓▓▓▓▓▓░░  92 / 120 g   │           │ Account│ Carbs   ▓▓▓░░░ 140/250 g │ Weight 72.4 kg [✎] │
│  Carbs   ▓▓▓▓░░░░░ 140 / 250 g   │           │        ├──────────────────────────┤ Note  "Felt…" [✎] │
├──────────────────────────────────┤           │        │ Entries               3  │ History ▸ (strip)  │
│ Entries                       3  │           │        │ Oatmeal  08:10   420  ⋯  │ Weight goal → Plan │
│ Oatmeal           08:10  420  ⋯  │ 1 line    │ ────── │ P 12 · C 70 · F 8        │                    │
│ P 12 · C 70 · F 8 (muted, xs)    │ + muted   │ Admin  │                          │                    │
│ Coffee            10:30   35  ⋯  │           └────────┴──────────────────────────┴────────────────────┘
├──────────────────────────────────┤
│ Todos 2/5    ☐ Stretch  ☑ Walk   │           ADD FOOD — Drawer (mobile) / Dialog (desktop)
│ Weight   72.4 kg            [✎]  │           ┌ Add food ─────────────────────── [×] ┐
│ Note     "Felt good…"       [✎]  │           │ [▦ Scan barcode] [◎ Photo] [★ Saved] │ methods row
│ History ▸   Weight goal →        │           │ (🍌 Banana) (☕ Coffee) (+3)          │ quick-add chips
└──────────────────────────────────┘           │ Name [______________]                │
                               [ + ] FAB       │ Amount [−][1][+]   kcal [_____]      │
│ ◷ Today │ ◔ Plan │ ⚙ Settings │ ◯ Account │  │ Protein [__] Carbs [__] Fat [__] …   │ enabled macros
                                               │ Date [2026-12-06]  ☐ Save as quick-add│
FRIEND VIEW: header shows                      │ "Enter a name or calories to track."  │ helper (disabled)
[Anna ▾] Badge "Read-only" [Back to me];       │ [══════════════ Track ══════════════] │ sticky footer
no FAB/todo edit/notes edit; unshared          └──────────────────────────────────────┘
macros show "Not shared" text, not 0/250 g.    Scan/Photo/Saved replace the body; header shows [‹ Back].

ACCOUNT — mobile                               SETTINGS — mobile (desktop: section nav left, sticky)
┌──────────────────────────────────┐           ┌──────────────────────────────────┐
│ Account                          │           │ Settings                         │
│ Sign-in, security and your data  │           │ [Goals][Preferences][Sharing][AI][Help] chips│
├ Profile ─────────────────────────┤           ├ Goals & tracking ────────────────┤
│ Email  demo@schautrack.app    ›  │           │ Calories  [2000] kcal  Limit|Target│
├ Security ────────────────────────┤           │ Protein ☑ [120] g      Limit|Target│
│ Password                      ›  │           │ Todos ⏻  Notes ⏻  Body fat ⏻      │
│ Two-factor   Off              ›  │ › opens a  ├ Preferences ─────────────────────┤
│ Passkeys     2                ›  │ Responsive │ Theme  (Light|Dark|System)       │
│ Single sign-on  Linked        ›  │ Dialog     │ Language & region …              │
├ Developer: API tokens       ›  ──┤           ├ Sharing … ├ AI … ├ Help & about ──┤
├ Your data: Export · Import ──────┤           │ Show the tour · Privacy · Terms · v1.x│
├ Support: Report an issue ────────┤           └──────────────────────────────────┘
├ Administration (admins) ›  ──────┤
├ Danger zone: Delete account ─────┤ red outline button
│ [ Log out ]  (outline, full width)│
└──────────────────────────────────┘
```

## Wording table (English; Foundation adds all keys to all 8 locales)

| ns | key | en |
|---|---|---|
| common | ui.cancel | Cancel |
| common | ui.save | Save |
| common | ui.close | Close |
| common | ui.back | Back |
| common | ui.edit | Edit |
| common | ui.moreActions | More actions |
| common | ui.loading | Loading… |
| common | ui.notShared | Not shared |
| common | ui.errorState.title | Something went wrong |
| common | ui.errorState.body | This couldn't be loaded. Check your connection and try again. |
| common | ui.errorState.retry | Try again |
| common | ui.errorState.details | Details |
| common | theme.label | Theme |
| common | theme.light | Light |
| common | theme.dark | Dark |
| common | theme.system | System |
| common | notFound.title | Page not found |
| common | notFound.body | This page doesn't exist or has moved. |
| common | notFound.toToday | Go to Today |
| common | notFound.toHome | Go to the start page |
| common | nav.main | Main navigation |
| common | about.title | About |
| common | about.version | Version {{version}} |
| common | about.source | Source code |
| common | about.googlePlay | Get it on Google Play |
| dashboard | dayHeader.previousDay | Previous day |
| dashboard | dayHeader.nextDay | Next day |
| dashboard | dayHeader.pickDate | Choose a date, {{date}} selected |
| dashboard | dayHeader.backToToday | Back to today |
| dashboard | viewSwitcher.label | Whose day |
| dashboard | viewSwitcher.you | You |
| dashboard | viewSwitcher.viewing | Viewing {{name}} |
| dashboard | viewSwitcher.readOnly | Read-only |
| dashboard | viewSwitcher.backToMe | Back to me |
| dashboard | addFood.methods | Ways to add |
| dashboard | addFood.scan | Scan barcode |
| dashboard | addFood.photo | Photo |
| dashboard | addFood.saved | Saved foods |
| dashboard | addFood.backToForm | Back to the form |
| dashboard | addFood.trackHint | Enter a name or calories to track. |
| dashboard | emptyDay.title | Nothing logged yet |
| dashboard | emptyDay.body | What you eat today shows up here. |
| dashboard | emptyDay.action | Add your first food |
| dashboard | emptyDay.friend | {{name}} hasn't logged anything for this day. |
| dashboard | entryRow.untitled | Untitled |
| dashboard | entryRow.actions | Entry actions |
| dashboard | dayCards.weightNone | No weigh-in for this day |
| dashboard | dayCards.weightLast | Last: {{value}} on {{date}} |
| dashboard | dayCards.editWeight | Edit weight |
| dashboard | dayCards.addWeight | Add weight |
| dashboard | dayCards.addNote | Add a note |
| dashboard | dayCards.editNote | Edit note |
| dashboard | dayCards.manageTodos | Manage todos |
| dashboard | dayCards.showHistory | Show history |
| dashboard | dayCards.hideHistory | Hide history |
| dashboard | planSetup.title | Complete your details |
| dashboard | planSetup.body | Add your height, weight and goal to get a daily budget. |
| dashboard | planSetup.goalsLink | Calorie and macro goals |
| settings | sections.goals | Goals & tracking |
| settings | sections.preferences | Preferences |
| settings | sections.sharing | Sharing |
| settings | sections.ai | AI |
| settings | sections.help | Help & about |
| settings | sections.languageRegion | Language & region |
| settings | sections.description | Goals, preferences and sharing |
| settings | accountSections.profile | Profile |
| settings | accountSections.security | Security |
| settings | accountSections.developer | Developer |
| settings | accountSections.data | Your data |
| settings | accountSections.support | Support |
| settings | accountSections.admin | Administration |
| settings | accountSections.adminLink | Open the admin panel |
| settings | accountSections.danger | Danger zone |
| settings | accountSections.description | Sign-in, security and your data |
| settings | confirmUnlink.title | Unlink {{provider}}? |
| settings | confirmUnlink.body | You can link it again later. Make sure you still have another way to sign in. |
| settings | confirmUnlink.confirm | Unlink |
| settings | adminTabs.users | Users |
| settings | adminTabs.invites | Invites |
| settings | adminTabs.settings | Settings |
| settings | confirmDeleteUser.title | Delete {{email}}? |
| settings | confirmDeleteUser.body | This deletes the account and all its data. It can't be undone. |
| settings | confirmDeleteUser.confirm | Delete user |
| auth | deleteFlow.cancel | Cancel |
| auth | deleteFlow.hint | Tick the box to confirm. |
| auth | registerFlow.hint | Fill in every field and accept both terms to continue. |
| common | ui.on | On |
| common | ui.off | Off |
| dashboard | addFood.date | Date |
| settings | accountSections.notLinked | Not linked |
| settings | accountSections.passkeyCount_one | {{count}} passkey |
| settings | accountSections.passkeyCount_other | {{count}} passkeys |
| settings | twofaSteps.scan | Scan the QR code |
| settings | twofaSteps.confirm | Enter the code from your app |
| settings | twofaSteps.backup | Save your backup codes |
| settings | adminBadges.env | ENV |
| settings | adminBadges.restart | Restart required |
| settings | adminBadges.dangerous | Dangerous |

Reuse existing keys where they fit: `auth:login.or` / `common:stepUp.or` ("or"), `dashboard:entries.saveAsQuickAddLabel`, `settings:link.linked`, `settings:twofa.backupCodesTitle`. Plural keys get every CLDR form a locale needs (pl: `_one`/`_few`/`_many`/`_other`).

## File map

Every file below belongs to exactly one owner. A file Foundation edits mechanically (legacy import rewrite, toast selector, footer measurement) is afterwards owned by the lane listed. Files not listed are frozen: `client/src/api/**`, `client/src/lib/**` except where listed, `client/src/types/**`, `client/src/hooks/**` except where listed, `client/src/stores/**` except where listed, `client/src/i18n/index.ts`, `e2e/fixtures/**`, and every spec not listed (Final owns any frozen spec the redesign breaks). Directory-relative names below are under the path given at the start of the line.

**F — Foundation** (`redesign/foundation`)
- Root/build: `CLAUDE.md`, `client/components.json` (new), `client/package.json`, `client/package-lock.json`, `client/index.html`, `client/tests/fonts.test.ts`, `internal/ui/client_controls_test.go`.
- `public/`: `theme-init.js` (new), `logo.svg` (new), `logo.png`, `logo-128.webp`, `favicon-16.png`, `favicon-32.png`, `apple-touch-icon.png`, `og-image.jpg`, `manifest.webmanifest`.
- `client/src/`: `main.tsx`, `App.tsx`, `router.tsx`, `styles/global.css`, `styles/fonts.css`, `i18n/locales/**`, `pages/NotFound/NotFound.tsx` (new), `pages/Dashboard/AddFoodDrawer.tsx` (new, extracted; then L2's).
- `client/src/components/`: `ui/**` (generated + `Ring.tsx`, `QuantityStepper.tsx`, `QuantityStepper.test.tsx`, `InlineEditInput.tsx`, `TimePicker.tsx`), `legacy/**` (new, moved), `app/**` (new), `Layout/**`, `Onboarding/**`, `StepUpModal.tsx`, `ErrorBoundary.tsx`, `ErrorBoundary.test.tsx`.
- `client/src/`: `hooks/useOverlayHistory.ts`, `hooks/useOverlayHistory.test.ts`, `hooks/useMediaQuery.ts`, `lib/theme.ts`, `lib/theme.test.ts`, `lib/status.ts`, `lib/status.test.ts`, `lib/ring.ts`, `lib/ring.test.ts`, `stores/toastStore.ts`, `stores/toastStore.test.ts`.
- `e2e/`: `navigation.spec.ts`, `error-handling.spec.ts`, `onboarding.spec.ts`, `redesign-shell.spec.ts` (new).

**L1 — dashboard-day** (`redesign/dashboard-day`)
- `client/src/pages/Dashboard/`: `Dashboard.tsx`, `Dashboard.test.tsx`, `TodayPanel.tsx`, `TodayPanel.test.tsx`, `EntryList.tsx`, `EntryList.test.tsx`, `EntryList.focus.test.tsx`, `EntryList.inlineEdit.test.tsx`, `Timeline.tsx`, `Timeline.test.tsx`, `DayDot.tsx`, `DayDot.test.tsx`, `ShareCard.tsx`, `TodoList.tsx`, `NoteEditor.tsx`, `WeightRow.tsx`, `WeightRow.test.tsx`, `PlanCard.tsx`, `GoalPromptCard.tsx`, `GoalPromptCard.test.tsx`, `viewLabel.ts`; new `DayHeader.tsx`, `ViewSwitcher.tsx`, `useDashboardParams.ts`, `useDashboardParams.test.tsx`, `DashboardSkeleton.tsx`.
- `client/src/`: `stores/dashboardStore.ts`, `hooks/useDayRollover.ts`, `hooks/useDayRollover.test.tsx`, `lib/macros.ts`, `lib/macros.test.ts`.
- `e2e/` specs: `dashboard-state`, `dashboard-goal`, `day-boundary`, `timezone`, `mobile`, `mobile-touch-targets`, `desktop-shell`, `inline-edit-typography`, `entries`, `entry-cards`, `entry-edit`, `entry-macros`, `macro-colors`, `macro-threshold`, `timeline`, `todos`, `todo-persistence`, `notes`, `weight`, `bodyfat`, `linked-user-data`, `linked-timezone`, `linked-sse`, `sse-realtime`, `share-card`.

**L2 — dashboard-add** (`redesign/dashboard-add`)
- `client/src/pages/Dashboard/`: `AddFoodDrawer.tsx`, `EntryForm.tsx`, `EntryForm.test.tsx`, `SavedFoodsRow.tsx`, `SavedFoodsRow.test.tsx`, `SavedFoodsModal.tsx`, `SavedFoodsModal.test.tsx`, `SavedFoodsModal.values.test.tsx`, `AIPhotoModal.tsx`, `BarcodeScanModal.tsx`; new `AddFoodDrawer.test.tsx`.
- `e2e/` specs: `mobile-shell`, `entry-form`, `barcode`, `barcode-extended`, `ai-modal`, `ai-estimation`, `saved-food-undo`, `shared-quick-adds`.

**L3 — settings-account** (`redesign/settings-account`)
- `client/src/pages/`: `Settings/**` (all 19 files + new `OIDCSettings.test.tsx`), `Account/**`, `Delete/**`, `VerifyEmailChange/**`.
- `e2e/` specs: `settings`, `settings-extra`, `macros-settings`, `language-switch`, `account-linking`, `link-sharing`, `api-tokens`, `two-factor`, `reset-2fa`, `passkey`, `password`, `stepup`, `email-change`, `data-export-import`, `delete-account`.

**L4 — plan-admin** (`redesign/plan-admin`)
- `client/src/pages/Plan/**` (+ new `PlanSetupCard.tsx`), `client/src/pages/Admin/**` (+ new `AdminUsers.tsx`, `AdminInvites.tsx`, `AdminSettings.tsx`), `client/src/lib/chartScale.ts`, `client/src/lib/chartScale.test.ts`.
- `e2e/` specs: `plan`, `admin`, `admin-last-login`, `invite-code`.

**L5 — public** (`redesign/public`)
- `client/src/pages/`: `Landing/**`, `Login/**`, `Register/**`, `ForgotPassword/**`, `ResetPassword/**`, `VerifyEmail/**`, `Legal/**`; `public/google-play-badge.png` (delete).
- `e2e/` specs: `auth`, `register`, `legal`, `seo-public`, `forgot-password`, `email-verification`, `captcha`, `session-expiry`, `sitemap`.

**Final** (on `schautrack-redesign`): delete `client/src/components/legacy/**`; the alias removal in `client/src/styles/global.css`; `internal/ui/client_controls_test.go` (guards on); `e2e/a11y.spec.ts` and any frozen spec the redesign breaks; `scripts/screenshots.ts`; `docs/screenshots/*.png`; README screenshot references if names change.

---

## Foundation tasks (sequential, one branch `redesign/foundation`)

### Task F1: shadcn init, dependencies, CLAUDE.md, legacy bridge

**Files:**
- `client/components.json`, `client/package.json`, `client/package-lock.json`
- `CLAUDE.md`
- `client/src/components/legacy/*` (moved), plus import specifiers in every importer

**Behaviour:**

1. `git mv` these files from `client/src/components/ui/` to `client/src/components/legacy/`:
   - `Button.tsx`, `Card.tsx`, `Input.tsx`, `Alert.tsx`
   - `SectionLabel.tsx`, `QueryError.tsx`, `MacroPill.tsx`, `Fab.tsx`
   - `SegmentedControl.tsx`, `Sheet.tsx`, `Sheet.test.tsx`
   
   Then rewrite every `@/components/ui/<Name>` import of those files to `@/components/legacy/<Name>`, by `sed` over `client/src`. Do this before any shadcn file exists, so the case-insensitive w7 Mac never sees `Button.tsx` next to `button.tsx`. Commit this move alone.
2. Write `client/components.json`:
   ```json
   {"$schema":"https://ui.shadcn.com/schema.json","style":"new-york","rsc":false,"tsx":true,
    "tailwind":{"config":"","css":"src/styles/global.css","baseColor":"neutral","cssVariables":true,"prefix":""},
    "aliases":{"components":"@/components","utils":"@/lib/utils","ui":"@/components/ui","lib":"@/lib","hooks":"@/hooks"},
    "iconLibrary":"lucide"}
   ```
3. On w0, in the node container, run `npx shadcn@latest add -y -o` with every component in the Design system list.
   - Then `npm i sonner vaul recharts react-day-picker date-fns cmdk react-hook-form zod @hookform/resolvers` if the CLI did not.
   - Then `npm uninstall @fontsource/space-grotesk @radix-ui/react-checkbox @radix-ui/react-label @radix-ui/react-separator`, but only those no longer imported: `@radix-ui/react-dialog` and `@radix-ui/react-select` stay until their importers are gone, and the CLI may switch them to `radix-ui`.
   - Commit the generated files as produced, with no hand edits in this commit.
4. Regenerated `select.tsx`: re-add `data-value={value}` on the trigger (mirroring the controlled value) and on every `SelectItem`, as `e2e/fixtures/select.ts` requires.
5. Rewrite `CLAUDE.md`:
   - Frontend Styling becomes "Tailwind v4 + shadcn/ui (`client/components.json`); tokens in `client/src/styles/global.css`".
   - Replace "Color Scheme", "UI/UX" and "Styling Guidelines" with a short monochrome section covering the token rule, destructive as the only colour, the 44px targets, ResponsiveDialog/AlertDialog/sonner, and "no native select".
   - Change "Things to Remember" #6 to "Keep the UI monochrome; destructive red is the only colour".
   - Keep #11 (`inputmode="tel"`) and #12 (no eval) verbatim.

**Tests:** U gate green (nothing behaves differently yet).
**MUTATION (not run):** skip the step-4 `data-value` on SelectItem → `e2e/settings.spec.ts` `chooseOption` times out.
**Commits:**
- `refactor(web): move hand-rolled primitives to components/legacy` (the moved files plus the rewritten importers, listed explicitly from `git status --porcelain`)
- `feat(web): add shadcn/ui components` (`client/components.json client/package.json client/package-lock.json client/src/components/ui`)
- `docs: monochrome shadcn styling rules in CLAUDE.md` (`CLAUDE.md`)

### Task F2: tokens, font, button and input sizes

**Files:** `client/src/styles/global.css`, `client/src/styles/fonts.css`, `client/tests/fonts.test.ts`, `client/src/components/ui/button.tsx`, `client/src/components/ui/input.tsx`, `client/src/components/ui/textarea.tsx`, `client/src/components/ui/select.tsx` (trigger height), `client/src/components/legacy/*.tsx` (re-skin)

**Behaviour:**
- Write the token block from the Design system section verbatim, plus the three temporary aliases.
- Drop the Space Grotesk `@font-face` rules from `fonts.css`, and drop `'Space Grotesk'` from `EXPECTED_WEIGHTS` in `fonts.test.ts`. Keep Noto Sans 400/500/600/700 latin + latin-ext with their `unicode-range`.
- Button: keep shadcn's variants and set the sizes to exactly:
  ```ts
  size: {
    default: 'h-11 px-4 py-2 has-[>svg]:px-3 lg:h-9',
    sm: 'h-11 rounded-md gap-1.5 px-3 lg:h-8',
    lg: 'h-12 rounded-md px-6 lg:h-10',
    icon: 'size-11 lg:size-9',
    'icon-sm': 'size-11 lg:size-8',
  },
  ```
  The `default` variant is `bg-primary text-primary-foreground hover:bg-primary/90`. That is solid black in light and solid white in dark, as the brief asks.
- Input and SelectTrigger: `h-11 text-base lg:h-9 lg:text-sm`. Textarea: `text-base lg:text-sm`.
- Legacy re-skin:
  - Every legacy component's hard-coded colour becomes a token. legacy `Button` delegates to `buttonVariants` with this variant map, keeping its `loading` prop: `default` → `default`, `outline` → `outline`, `destructive` → `destructive`, `ghost` → `ghost`.
  - Legacy `Card` uses `bg-card border rounded-xl`.
  - Legacy `Alert` maps success/info → default and error → destructive.
  - Legacy `Sheet` panel uses `bg-background`.
  - `Fab` becomes `bg-primary text-primary-foreground` with no gradient or glow.

**Tests:**
- `fonts.test.ts` passes with Noto only.
- New `client/src/components/ui/button.sizes.test.tsx`: render `<Button>` and `<Button size="icon">` and assert the class lists contain `h-11` and `size-11`.

**MUTATION (not run):** change `icon: 'size-11 lg:size-9'` to `'size-9'` → `button.sizes.test.tsx` fails (and `mobile-touch-targets.spec` in L1).
**Commit:** `feat(web): monochrome tokens, Noto Sans only, 44px touch sizes` (the files above, explicitly)

### Task F3: theme (pre-paint, provider, toggle) and status encoding

**Files:** `public/theme-init.js`, `client/index.html`, `public/manifest.webmanifest`, `client/src/lib/theme.ts`, `client/src/lib/theme.test.ts`, `client/src/components/app/ThemeToggle.tsx`, `client/src/main.tsx`, `client/src/lib/status.ts`, `client/src/lib/status.test.ts`, `client/src/lib/ring.ts`, `client/src/lib/ring.test.ts`, `client/src/components/ui/Ring.tsx`

**`public/theme-init.js`** (exact):
```js
(function () {
  try {
    var p = localStorage.getItem('schautrack.theme');
    var dark = p === 'dark' || (p !== 'light' && window.matchMedia('(prefers-color-scheme: dark)').matches);
    var root = document.documentElement;
    root.classList.toggle('dark', dark);
    root.style.colorScheme = dark ? 'dark' : 'light';
  } catch (e) {}
})();
```

**`client/index.html`:**
- `<script src="/theme-init.js"></script>` as the first child of `<head>`. It must be a classic script, without `type=module`.
- Replace the single `theme-color` meta with `<meta name="theme-color" media="(prefers-color-scheme: light)" content="#ffffff" />` and the same for dark with `#000000`.

**Manifest:** `theme_color` and `background_color` both `#000000`.

**`client/src/lib/theme.ts`** (contract):
```ts
export type ThemePref = 'light' | 'dark' | 'system';
export const THEME_KEY = 'schautrack.theme';
export function readThemePref(): ThemePref;            // invalid/missing → 'system'
export function resolveTheme(pref: ThemePref, systemDark: boolean): 'light' | 'dark';
export function applyTheme(pref: ThemePref): void;     // toggles .dark on <html>, sets style.colorScheme,
                                                       // and rewrites BOTH theme-color metas' content to the
                                                       // resolved background (#ffffff / #000000) when pref ≠ 'system'
export function setThemePref(pref: ThemePref): void;   // persist + apply
export function watchSystemTheme(): () => void;        // matchMedia listener; re-applies only while pref = 'system'
export function useThemePref(): [ThemePref, (p: ThemePref) => void]; // useSyncExternalStore over the above
```
`main.tsx` calls `applyTheme(readThemePref())` and `watchSystemTheme()` before `createRoot`.

**ThemeToggle:** `ThemeToggle({ id }: { id?: string })` is a ToggleGroup (type single) with Light, Dark and System items, each with an icon and a visible label. L3 places it.

**`client/src/lib/status.ts`** (contract; the single source of the status table in Decided question 6):
```ts
export type Status = 'success' | 'warning' | 'danger' | 'none';
export function toStatus(statusClass: string): Status;  // 'macro-stat--success'→'success', …, ''→'none'
export const STATUS_BAR: Record<Status, string>;        // 'bg-foreground' | 'bg-hatch' | 'bg-destructive' | 'bg-muted-foreground'
export const STATUS_TEXT: Record<Status, string>;       // 'text-foreground' | 'text-foreground' | 'text-destructive' | 'text-muted-foreground'
export const STATUS_STROKE: Record<Status, { stroke: string; dasharray?: string }>;
                                                        // success {var(--foreground)}, warning {var(--foreground),'6 4'},
                                                        // danger {var(--destructive)}, none {var(--muted-foreground)}
export type DotStatus = 'under' | 'over' | 'over_threshold' | 'zero' | 'none';
export const DOT_CLASS: Record<DotStatus, string>;      // 'bg-foreground' | 'bg-hatch border border-foreground' |
                                                        // 'bg-destructive' | 'bg-muted' | 'border border-dashed border-border'
```

**`lib/ring.ts`:** `ringColor` is replaced by `ringStroke(statusClass: string): { stroke: string; dasharray?: string }`, delegating to `STATUS_STROKE`. `ringProgress` is unchanged. `Ring.tsx` takes `{ value, size, stroke, dasharray, status }`, renders `data-status`, and has no glow or `rgba`.

**Tests:**
- `theme.test.ts`:
  - `readThemePref` with a missing value → `system`, and with `'blue'` → `system`.
  - `resolveTheme('system', true)` → `dark`.
  - `applyTheme('dark')` sets `.dark` and `colorScheme = 'dark'`; `applyTheme('light')` removes `.dark`.
  - `setThemePref('light')` persists `'light'`.
  - After `setThemePref('system')`, flipping the mocked matchMedia re-applies; after `setThemePref('light')` it does not.
- `status.test.ts`: every `Status` maps; `toStatus('macro-stat--danger')` → `danger`; `toStatus('')` → `none`.
- `ring.test.ts`: rewritten for `ringStroke`.

**MUTATION (not run):** in `watchSystemTheme`, drop the `pref === 'system'` check → the "light stays light" case fails.
**Commit:** `feat(web): light/dark/system theme with CSP-safe pre-paint and monochrome status encoding`

### Task F4: overlay layer (ResponsiveDialog, history, toasts)

**Files:**
- Hooks: `client/src/hooks/useOverlayHistory.ts`, `client/src/hooks/useOverlayHistory.test.ts`, `client/src/hooks/useMediaQuery.ts`
- App components: `client/src/components/app/ResponsiveDialog.tsx`, `client/src/components/app/ResponsiveDialog.test.tsx`
- UI: `client/src/components/ui/sonner.tsx`, `client/src/components/ui/TimePicker.tsx`
- Delete: `client/src/components/ui/Toaster.tsx`, `client/src/components/ui/Toaster.test.tsx`
- Stores: `client/src/stores/toastStore.ts`, `client/src/stores/toastStore.test.ts`
- App and modals: `client/src/App.tsx`, `client/src/components/StepUpModal.tsx`
- E2E selector edits: `e2e/desktop-shell.spec.ts`, `e2e/mobile-shell.spec.ts`

**`useOverlayHistory`** (exact; this is the decision):
```ts
import { useEffect, useLayoutEffect, useRef } from 'react';

const KEY = '__overlay';
type Entry = { id: string; close: () => void };
const stack: Entry[] = [];
let selfPops = 0;
let seq = 0;
let installed = false;
let settleWaiters: Array<() => void> = [];

function settle() {
  if (selfPops === 0) { const w = settleWaiters; settleWaiters = []; w.forEach((f) => f()); }
}

function onPop(e: PopStateEvent) {
  if (selfPops > 0) { selfPops--; settle(); return; }          // our own history.back() from a UI close
  const current = (e.state as Record<string, unknown> | null)?.[KEY];
  while (stack.length && stack[stack.length - 1].id !== current) {
    stack.pop()!.close();                                       // Back closes the topmost overlay(s) above the entry we landed on
  }
}

/** Resolves once every history.back() issued by a UI close has landed. Await it before navigate(). */
export function whenHistorySettled(): Promise<void> {
  return selfPops === 0 ? Promise.resolve() : new Promise((r) => settleWaiters.push(r));
}

export function useOverlayHistory(open: boolean, onClose: () => void): void {
  const closeRef = useRef(onClose);
  useLayoutEffect(() => { closeRef.current = onClose; });
  useEffect(() => {
    if (!open) return;
    if (!installed) { window.addEventListener('popstate', onPop); installed = true; }
    const entry: Entry = { id: `o${++seq}`, close: () => closeRef.current() };
    stack.push(entry);
    window.history.pushState({ ...(window.history.state ?? {}), [KEY]: entry.id }, '');
    return () => {
      const i = stack.indexOf(entry);
      if (i === -1) return;                                      // already closed by Back
      stack.splice(i, 1);
      if ((window.history.state as Record<string, unknown> | null)?.[KEY] === entry.id) {
        selfPops++;
        window.history.back();
      }
    };
  }, [open]);
}
```
- The router's `idx` is preserved by spreading `history.state`, so React Router treats the pop as a same-location POP.
- The listener is never removed, so a pending `selfPops` cannot leak onto a later real Back.

**`ResponsiveDialog`** (contract):
```ts
export interface ResponsiveDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;                       // accessible name ("Add food", "Time of day", …)
  description?: string;                // rendered muted under the title; sr-only when `hideDescription`
  hideDescription?: boolean;
  headerStart?: React.ReactNode;       // e.g. a Back icon button for in-dialog views
  footer?: React.ReactNode;            // sticky action row (primary action last, full width on mobile)
  onEscapeKeyDown?: (e: KeyboardEvent) => void;  // call e.preventDefault() to keep it open
  className?: string;
  bodyProps?: React.HTMLAttributes<HTMLDivElement> & { 'data-modal-layer'?: string };
  children: React.ReactNode;
}
export function ResponsiveDialog(props: ResponsiveDialogProps): JSX.Element;
```
- Below 768px (`useMediaQuery('(min-width: 768px)')` false) it renders a vaul `Drawer` with `handleOnly` and `repositionInputs`. At 768px and up it renders a `Dialog` (`max-w-lg`).
- It calls `useOverlayHistory(open, () => onOpenChange(false))`.
- Initial focus on a fine pointer goes to `[data-autofocus]`, else the first tabbable. On a coarse pointer it goes to the title element (`data-sheet-title`, tabIndex -1), so the keyboard does not pop over the quick-add chips.
- Focus returns to the trigger on close.
- An Escape inside a nested Popover or Select closes only that popover (Radix default; covered by a test).
- `TimePicker` and `StepUpModal` move onto it. StepUpModal keeps the accessible name /confirm it's you/.

**`toastStore`** stays the public API: `useToastStore((s) => s.addToast)`, the same signature, and `nextToastSeq`. Internally:
```ts
addToast: (type, message, action, options) => {
  const replaceKey = options?.replaceKey;
  if (replaceKey !== undefined && options?.seq !== undefined) {
    const shown = shownSeq.get(replaceKey);
    if (shown !== undefined && options.seq < shown) return;      // a slow earlier click never takes a newer slot
    shownSeq.set(replaceKey, options.seq);
  }
  const duration = type === 'error' || action ? 10000 : 5000;
  const id = replaceKey !== undefined ? `k:${replaceKey}` : action ? undefined : `m:${type}:${message}`;
  const show = type === 'error' ? toast.error : type === 'success' ? toast.success : toast.info;
  show(message, { id, duration, action: action && { label: action.label, onClick: action.onClick } });
},
removeToast: (id: string | number) => toast.dismiss(id),
```
- If sonner does not restart the timer when an existing `id` is re-shown, `toast.dismiss(id)` first and re-show; the test below decides.
- `pauseToast` and `resumeToast` are removed, because sonner pauses on hover and focus itself. Grep their callers to be sure there are none outside `Toaster.tsx`.
- `<Toaster />` in App: `position="bottom-center"`, `mobileOffset={{ bottom: 'calc(4.5rem + env(safe-area-inset-bottom))' }}`, `offset={{ bottom: '1.5rem' }}`, lucide icons, and `toastOptions.classNames` with neutral `bg-popover text-popover-foreground border` and error `text-destructive`.

**E2E:** in `desktop-shell.spec.ts:100` and `mobile-shell.spec.ts:228`, `[role="status"] > div` becomes `[data-sonner-toast]`. That is the only edit to those files in F.

**Tests:**
- `useOverlayHistory.test.ts` (jsdom; await popstate with `await new Promise((r) => setTimeout(r, 0))`):
  - (a) Open pushes exactly one entry: `history.length` +1 and `history.state.__overlay` set.
  - (b) Dispatching Back (`history.back()`) calls `onClose` once and leaves `__overlay` undefined.
  - (c) Closing from the UI (`open` → false): `onClose` is not called. Synchronously after the close, a `whenHistorySettled()` promise is still PENDING (check after one microtask). After the popstate lands it is resolved, and `history.state.__overlay` is undefined.
  - (d) Nested A then B: one Back closes only B; a second Back closes A.
  - (e) A real Back after a UI close is not swallowed: after (c) settles, push a plain entry, `history.back()`, and assert a router-style popstate listener saw it.
  - (f) Close B from the UI and open C in the same tick (A stays open). After the pop settles, C is still open, and one later Back closes C but not A.
- `ResponsiveDialog.test.tsx`: port the seven `legacy/Sheet.test.tsx` behaviours.
  - (1) `[data-autofocus]` focused on a fine pointer.
  - (2) Title focused on a coarse pointer.
  - (3) Escape closes and returns focus to the trigger.
  - (4) Tab stays inside.
  - (5) A parent re-render does not move focus out of a typed field.
  - (6) Escape in a nested Popover keeps the dialog open.
  - (7) `onEscapeKeyDown` with `preventDefault` keeps it open.
  - Run each at both widths by mocking `matchMedia`.
- `toastStore.test.ts` (sonner rendered via `<Toaster />` in jsdom, fake timers):
  - Same `replaceKey` → one toast in the DOM showing the newer message.
  - An older `seq` arriving after a newer one is dropped.
  - Two identical plain notices → one toast.
  - Two toasts with actions → two.
  - An error stays at least 9.9s.
  - A replaced toast is still visible 4.9s after replacement.

**MUTATION (MUST-RUN, data):** delete the line `if (shown !== undefined && options.seq < shown) return;` → the toastStore case "older seq is dropped" fails. Nothing else filters by `seq`, and sonner would show the stale message in the same id slot.

**MUTATION (MUST-RUN, data, Back must not navigate away from typed input):** in `useOverlayHistory`, remove `selfPops++;` → two tests fail. (c) fails because `whenHistorySettled()` resolves immediately: `selfPops` stays 0, and that is the only thing keeping it pending. That is exactly the navigate-after-close race. (f) fails because our own pop lands on B's entry and `onPop` closes the freshly opened C. Nothing else distinguishes our own pop from a user's Back.

**Commit:** `feat(web): ResponsiveDialog with phone Back support and sonner-backed toasts`

### Task F5: app patterns, shell, 404, logo, AddFoodDrawer extraction

**Files:**
- App patterns in `client/src/components/app/`: `PageHeader.tsx`, `EmptyState.tsx`, `ErrorState.tsx`, `PageSkeleton.tsx`, `LoadingButton.tsx`, `Logo.tsx`, `AboutLinks.tsx`
- Shell: `client/src/components/Layout/{Layout,Sidebar,BottomNav,Header,Footer,navIcons}.tsx`
- Routing and pages: `client/src/router.tsx`, `client/src/pages/NotFound/NotFound.tsx`, `client/src/pages/Dashboard/AddFoodDrawer.tsx`, `client/src/pages/Dashboard/Dashboard.tsx` (one extraction edit)
- Other components: `client/src/components/ErrorBoundary.tsx`, `client/src/components/ErrorBoundary.test.tsx`, `client/src/components/Onboarding/{WelcomeTour,tourArt}.tsx`, `client/src/components/Onboarding/WelcomeTour.test.tsx`
- Public: `public/logo.svg` and the re-rendered images
- i18n: `client/src/i18n/locales/**`
- E2E: `e2e/navigation.spec.ts`, `e2e/error-handling.spec.ts`, `e2e/onboarding.spec.ts`, `e2e/redesign-shell.spec.ts`, the footer parts of `e2e/mobile-touch-targets.spec.ts` (afterwards L1's)

**Contracts:**
```ts
// PageHeader: visible <h1>; below lg it is the sticky top app bar (sticky top-0 z-30 bg-background/95 backdrop-blur border-b,
// safe-area top padding); at lg it is a static header row. `children` renders under the title row (e.g. the view switcher).
export function PageHeader(p: { title: string; description?: string; actions?: React.ReactNode; children?: React.ReactNode }): JSX.Element;
export function EmptyState(p: { icon: LucideIcon; title: string; body?: string; action?: React.ReactNode }): JSX.Element;
// ErrorState replaces QueryError: Card with AlertCircle, ui.errorState.title/body, primary "Try again",
// raw message in a Collapsible "Details" (muted, mono).
export function ErrorState(p: { error: unknown; onRetry: () => void; retrying?: boolean }): JSX.Element;
export function PageSkeleton(p: { variant: 'dashboard' | 'list' | 'form' }): JSX.Element;
export function LoadingButton(p: React.ComponentProps<typeof Button> & { loading?: boolean }): JSX.Element; // Loader2 spin + disabled + aria-busy
export function Logo(p: { className?: string; title?: string }): JSX.Element; // currentColor SVG, viewBox 0 0 32 32
export function AboutLinks(p: { variant: 'footer' | 'settings' }): JSX.Element; // privacy, terms, imprint, version, GitHub, Google Play text link
export interface AddFoodDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  selectedDate: string;
  config: Pick<DashboardData, 'caloriesEnabled' | 'autoCalcCalories' | 'enabledMacros' | 'hasAiEnabled' | 'aiUsage' | 'aiProviderName' | 'barcodeEnabled'>;
  onTracked: () => void;   // Dashboard closes the dialog and invalidates ['dashboard'] and ['day-entries']
}
export default function AddFoodDrawer(p: AddFoodDrawerProps): JSX.Element;
```
- In F, `AddFoodDrawer` is a verbatim move of the `<Sheet>…<SavedFoodsRow/><EntryForm/></Sheet>` block out of `Dashboard.tsx`; behaviour is unchanged.
- `Dashboard.tsx` renders `<AddFoodDrawer … />`. The Fab stays in Dashboard.

**Shell behaviour:**
- **Sidebar** (`lg` and up, `w-60`, `bg-sidebar border-r`):
  - Top: Logo + "Schautrack" wordmark.
  - Then the nav: Today, Plan, Settings, Account, with lucide icons `CalendarDays`, `Target`, `Settings`, `User`. Replace the `navIcons.tsx` SVGs with lucide and delete the file.
  - Admin, if `isAdmin`, sits at the bottom under a Separator.
  - Active item: `bg-sidebar-accent font-medium`, with `aria-current`.
  - The pending-link badge goes on Settings as a `Badge` count.
- **BottomNav** (below `lg`):
  - Today, Plan, Settings, Account, in that order and never Admin.
  - `text-xs` labels, `min-h-14`, and safe-area padding.
  - Active item: `text-foreground font-semibold` with a 2px top bar. Inactive: `text-muted-foreground`.
  - The badge is a `size-2 bg-foreground` dot with the sr-only count.
  - `nav` has `aria-label={t('nav.main')}`.
- **Layout (authenticated):**
  - `lg:pl-60`; `main` is `mx-auto w-full max-w-6xl px-4 lg:px-8 pb-[calc(5rem+env(safe-area-inset-bottom))] lg:pb-10`.
  - No Footer.
  - The `Suspense` fallback is `<PageSkeleton variant="list" />`.
- **Layout (guest):** Header with Logo and wordmark, and on the right a `ghost` "Login" and a solid "Register" Button link (the existing keys). Footer is `<AboutLinks variant="footer" />`. On mobile the Header collapses the two links into one `ghost` "Login" plus the solid "Register".
- **NotFound:**
  - `EmptyState` with `FileQuestion`, `notFound.title` and `notFound.body`.
  - The action links to `/dashboard` (`notFound.toToday`) when logged in, else to `/` (`notFound.toHome`).
  - It renders in whichever shell is active, and sets `document.title` to `notFound.title`.
  - `router.tsx` gets `<Route path="*" element={<NotFound />} />` as the last child, and no other route change.
- **WelcomeTour:**
  - On `ResponsiveDialog`, with tour art redrawn in grayscale (`fill-foreground`, `fill-muted`, `stroke-border`).
  - The last step's "Set your goal" calls `await whenHistorySettled()` and then `navigate('/settings#goals')`.
  - `data-testid` values are kept.
- **ErrorBoundary:** the fallback uses ErrorState styling and keeps its existing copy. Update `ErrorBoundary.test.tsx` class assertions to roles.
- **Logo:**
  - Draw `public/logo.svg`: a 512px black square with a white 32-unit mark, a circle stroke plus a crossed fork and spoon.
  - Re-render `logo.png` 512, `logo-128.webp`, `favicon-16/32.png`, `apple-touch-icon.png` 180 and `og-image.jpg` 1200×630 (black, white mark + "Schautrack" in Noto Sans 600) on w0 with a one-off Playwright screenshot script kept in scratch, not in the repo.
- **i18n:** add every key of the Wording table to all 8 locales, translated (not English copies), sorted. `i18n:check` and `i18n:drift` stay green.
- **`mobile-touch-targets.spec.ts`:** "FAB covers nothing at the end of the page" now measures the last element inside `main`, not `footer`. "desktop keeps no tab-bar clearance" asserts the computed `padding-bottom` of `main` at 1280 is `40px` (`lg:pb-10`).
- **`navigation.spec.ts`:** "footer links work" runs logged out on `/`, and a new case checks the nav order. On a 390px page the bottom nav links are, in order, `['Today','Plan','Settings','Account']`, also for an admin (`admin@test.com` via `e2e/admin-setup.ts`).
- **`e2e/redesign-shell.spec.ts`** (new):
  - (1) `colorScheme: 'dark'` gives `<html class="dark">` and a computed body background of `rgb(0, 0, 0)`; `'light'` gives `rgb(255, 255, 255)`.
  - (2) `localStorage['schautrack.theme']='light'` under a dark colorScheme stays light after a reload, with no `.dark` at first paint (`page.evaluate` in `addInitScript` order).
  - (3) `/nope` shows the heading "Page not found", logged in and out.
  - (4) At 390px, a freshly registered user (the welcome tour opens on `ResponsiveDialog`): `page.goBack()` hides the tour while the URL stays `/dashboard`. Add food is still the legacy Sheet in F, so its Back case belongs to L2's `mobile-shell.spec.ts`.
  - (5) Admin at 390px: the bottom nav has no Admin link; Account has the "Open the admin panel" link (seeded key; L3 renders it, so F asserts only the bottom nav and leaves the Account half to L3's `settings-extra.spec.ts`).

**Tests:**
- `WelcomeTour.test.tsx`: the last-step navigation awaits settle. Mock `whenHistorySettled` with a deferred promise and assert `navigate` is not called before it resolves.
- E2E for F: run E with `navigation`, `error-handling`, `onboarding`, `redesign-shell`, `mobile-shell`, `desktop-shell`, `mobile-touch-targets` and `inline-edit-typography` (the last four only to prove the F edits).

**MUTATION (MUST-RUN, privacy/IA):** in BottomNav add back `...(isAdmin ? [admin] : [])` → `navigation.spec` "bottom nav order for an admin" fails. The spec asserts the exact array, so a fifth link changes it.

**MUTATION (not run):** remove the `*` route → `redesign-shell` (3) fails.

**Commits:**
- `feat(web): app shell, page patterns, 404, monochrome logo`
- `feat(i18n): seed redesign wording in all locales`
- `test(e2e): shell, theme and back-closes-overlay coverage`

Each commit uses explicit paths.

### Task F6: Foundation gate and merge request

- Gates U, G and the E list from F5 are green at the pushed `redesign/foundation`.
- Screenshots S: `{m,d}-{light,dark}-{landing,login,dashboard,settings,notfound}`. Pages look like un-migrated content inside the new shell, which is expected.
- Report to the coordinator: sha, gate `EXIT=` lines, mutation output, `git diff --name-only schautrack-redesign...redesign/foundation`.
- The coordinator merges into `schautrack-redesign`, and only then are L1–L5 cut.

---

## Lane tasks (parallel; each lane branches from `schautrack-redesign` after F)

Every lane does the same at its end:
- Its owned files contain no `components/legacy` import and pass the colour self-check.
- Gates U and G are green.
- E is green for its owned specs.
- S screenshots exist for its pages: `{m|d}-{light|dark}-<page>[-<state>]`, including the loading (Skeleton), empty and error states. Force the error state with `page.route('**/api/<endpoint>', r => r.fulfill({ status: 500, body: '{"error":"boom"}' }))`.
- Its MUST-RUN mutations are red in one w0 call.
- The coordinator views the screenshots before merging.

### Task L1.1: dashboard URL state, header, view switcher

**Files:** `useDashboardParams.ts`, `useDashboardParams.test.tsx`, `DayHeader.tsx`, `ViewSwitcher.tsx`, `Dashboard.tsx`, `Dashboard.test.tsx`, `stores/dashboardStore.ts`, `hooks/useDayRollover.ts`, `hooks/useDayRollover.test.tsx`, `viewLabel.ts`, `e2e/day-boundary.spec.ts`, `e2e/dashboard-state.spec.ts`

**Contract:**
```ts
export function useDashboardParams(todayStr: string | undefined, selfId: number | undefined, sharedUserIds: number[]): {
  date: string;              // ?date if /^\d{4}-\d{2}-\d{2}$/ and a real calendar date, else todayStr
  userId: number | undefined;// ?user if it is selfId or in sharedUserIds, else selfId (unknown/foreign ids fall back silently)
  isSelf: boolean;
  setDate(d: string): void;  // setSearchParams with { replace: true }; omits ?date when d === todayStr
  setUser(id: number): void; // replace: true; omits ?user when id === selfId; keeps ?date
};
```
- `dashboardStore` keeps only the range preset/start/end, which stay persisted. `selectedDate`, `currentUserId`, `currentLabel` and `canEdit` are removed, and every reader moves to the hook: `canEdit` = `isSelf`; the label comes from the matching shared view.
- The day rollover (`followToday`) calls `setDate`.

**DayHeader:**
- `PageHeader` title "Today" (`nav.today`). In `actions`:
  - `‹` and `›` icon Buttons (`dayHeader.previousDay` / `nextDay`).
  - A Popover trigger showing "Today" or the short date (`dayHeader.pickDate`), opening a Calendar.
  - A `ghost` "Back to today" when not on today.
- At `lg` it also has the solid "Add food" button, which opens the dialog. The FAB is `lg:hidden`, so only one "Add food" button is ever visible.
- `›` is disabled on today and future dates. The Calendar disables future dates too.

**ViewSwitcher:**
- Renders only if `sharedViews` contains any user other than self.
- A Select (`viewSwitcher.label`) with "You" plus each linked user. When viewing someone else it adds `Badge` "Read-only" and a `ghost` "Back to me".
- Lives in `PageHeader` `children`.

**Tests:**
- `useDashboardParams.test.tsx` (MemoryRouter):
  - `?date=2026-02-30` → today.
  - `?date=2026-12-01` → that date.
  - `?user=999` (not linked) → self and `isSelf` true.
  - `?user=<linked>` → linked and `isSelf` false.
  - `setDate(today)` removes `date` from the URL.
  - `setUser(self)` keeps `?date`.
- `Dashboard.test.tsx`:
  - With `?user=<linked>`: no "Add food" button, a "Read-only" badge, and "Back to me" returns to self.
  - Reload-equivalent: rendering at `/dashboard?date=2026-12-01` requests `getDayEntries(self,'2026-12-01')`.
- `day-boundary.spec.ts`: drive the day with the `‹ ›` buttons and the Calendar instead of the `header input[type=date]`.
- `dashboard-state.spec.ts`: deep link `/dashboard?date=<yesterday>` survives a reload.

**MUTATION (MUST-RUN, privacy):** in `useDashboardParams`, return `Number(params.get('user'))` without the membership check → "`?user=999` → self" fails. With the mutation `userId` is 999 and `isSelf` false; nothing downstream re-validates.

**MUTATION (MUST-RUN, data):** render the "Add food" button regardless of `isSelf` → the Dashboard "no Add food button when viewing a linked user" case fails.

**Commit:** `feat(web): dashboard date and viewed user in the URL, day header, view switcher`

### Task L1.2: summary, entries, day cards, timeline, layout

**Files:** `TodayPanel.tsx`, `TodayPanel.test.tsx`, `EntryList.tsx`, `EntryList*.test.tsx`, `DayDot.tsx`, `DayDot.test.tsx`, `Timeline.tsx`, `Timeline.test.tsx`, `ShareCard.tsx`, `TodoList.tsx`, `NoteEditor.tsx`, `WeightRow.tsx`, `WeightRow.test.tsx`, `PlanCard.tsx`, `GoalPromptCard.tsx`, `GoalPromptCard.test.tsx`, `DashboardSkeleton.tsx`, `Dashboard.tsx`, `lib/macros.ts`, `lib/macros.test.ts`, and the remaining L1 specs

**Behaviour:**
- **Order and layout:**
  - Mobile: header, goal prompt, summary, entries, todos, weight, note, history (Collapsible, collapsed by default), weight goal.
  - At `lg`: `grid lg:grid-cols-12 gap-6`. The left column (`lg:col-span-7`) holds summary and entries; the right column (`lg:col-span-5`) holds todos, weight, note, history (expanded) and weight goal.
- **Loading and empty states:**
  - Loading → `DashboardSkeleton`, whose blocks match the layout.
  - Error → `ErrorState`.
  - Empty own day → `EmptyState` (`UtensilsCrossed`, `emptyDay.*`, action "Add your first food" opening the dialog).
  - Empty friend day → muted `emptyDay.friend`.
- **TodayPanel:**
  - Ring uses `ringStroke` and `data-status`. The delta text gets a status icon and colour from `STATUS_TEXT`.
  - Macro rows: label, `Progress`-style bar from `STATUS_BAR`, and the value `x / goal g`.
  - Remove the rgba over-goal hatch and use `bg-hatch`.
  - For a linked user, a macro not in their shares renders `ui.notShared` muted text instead of a bar.
- **EntryList:**
  - One row per entry: name (or muted `entryRow.untitled`), time, and kcal on the right (`data-testid="entry-calories"` kept).
  - Below that, one muted `text-xs` line with only the macros that have values (`P 12 · C 70 · F 8`, `data-testid="entry-macro-<key>"` kept).
  - A row `DropdownMenu` (`entryRow.actions`) holds Edit, Save as quick-add and Delete. Delete keeps the accessible name "Delete entry" (menu item) and the undo toast, with no confirm.
  - Inline edit on tapping the name or a value is kept.
- **DayDot:** `DOT_CLASS`, `data-status`, and the today/selected encoding from Decided question 6. Keep the 44px button and the aria-label.
- **Timeline/ShareCard:**
  - One compact strip per person with 44px buttons spread full width (the spec pins this), inside the History Collapsible.
  - Range controls are a ToggleGroup plus native date inputs.
- **TodoList:**
  - shadcn Checkbox per row, with the accessible name "Check <name>" kept and a done row `text-muted-foreground line-through`.
  - Streak is a `Badge variant="secondary"`.
  - "Manage todos" opens a `ResponsiveDialog` with the add/edit/remove editor; radios become a RadioGroup. TimePicker comes from F.
- **WeightRow:**
  - A row with the value, or `dayCards.weightNone` + `dayCards.weightLast`, and an Edit/Add Button opening a `ResponsiveDialog`.
  - The dialog has the input, body fat if enabled, an explicit Save, and Delete as `ghost` destructive with an `AlertDialog`.
- **NoteEditor:** a row with the first line of the note. Edit opens a `ResponsiveDialog` with a Textarea (placeholder "Write a note" kept) and Save. Autosave is removed in favour of the explicit Save.
- **GoalPromptCard:** solid "Set goal" → `/settings#goals` via `Link`, and `ghost` "Not now". The test ids are kept.
- **macro-colors / macro-threshold specs:** assert `data-status` (`success` / `warning` / `danger`). For `danger`, also assert the computed `background-color` equals the computed colour of an element with `bg-destructive`. No literal rgb for green.
- **desktop-shell:** at 1280 the FAB is `lg:hidden`; its cases drive the header "Add food" button instead (same accessible name). `data-fab` stays on the FAB only; "the undo toast clears the FAB" becomes "the toast does not cover the header Add food button".
- **mobile-touch-targets:**
  - Keep every assertion and add the row menu trigger to the 44px list.
  - The "8px gap between save-as-quick-add and delete" case is retired, since both are now inside one menu.
  - The dashboard targets list is updated to the new controls: `‹`, `›`, the date trigger, row menu, checkbox, Edit weight.

**Tests:**
- `TodayPanel.test.tsx`:
  - Statuses map to `data-status`.
  - A linked view without the `carbs` share shows "Not shared" and no `0 /`.
  - Remove the `style.left` and `backgroundImage` assertions.
- `EntryList.test.tsx`:
  - A nameless entry shows "Untitled".
  - An entry with only protein renders exactly one `entry-macro-*`.
  - Delete from the menu calls `deleteEntry` and shows an Undo toast.
- `WeightRow.test.tsx`: Save calls `upsertWeight` once with the typed value; Cancel calls nothing.
- `DayDot.test.tsx`: `over_threshold` → `data-status="danger"`.

**MUTATION (MUST-RUN, privacy):** in TodayPanel, render shared-or-not macros the same way (drop the shares filter) → the "Not shared" test fails. The bar with `0 / 250 g` appears and no other code prints `ui.notShared`.

**MUTATION (not run):** map `over_threshold` to `bg-foreground` → `macro-threshold.spec` "over threshold → danger" fails.

**Commit:** `feat(web): redesigned Today: summary, compact entries, day cards, history strip`

### Task L2.1: one Add food dialog with in-dialog views

**Files:** `AddFoodDrawer.tsx`, `AddFoodDrawer.test.tsx`, `EntryForm.tsx`, `EntryForm.test.tsx`, `SavedFoodsRow.tsx`, `SavedFoodsRow.test.tsx`, `SavedFoodsModal.tsx`, `SavedFoodsModal*.test.tsx`, `AIPhotoModal.tsx`, `BarcodeScanModal.tsx`, and the L2 specs

**Contract:**
```ts
type AddFoodView = 'log' | 'scan' | 'photo' | 'manage';
// AddFoodDrawer keeps AddFoodDrawerProps (F5) unchanged.
// The scanners and the manager become panels; Settings keeps using the default export of SavedFoodsModal unchanged:
export function BarcodePanel(p: { onResult: (r: ScanResult) => void; onBack: () => void; enabledMacros: string[] }): JSX.Element;
export function AIPhotoPanel(p: { onResult: (r: ScanResult) => void; onBack: () => void; enabledMacros: string[]; providerName: string | null }): JSX.Element;
export function SavedFoodsManager(p: { onBack?: () => void }): JSX.Element;
export default function SavedFoodsModal(p: { isOpen: boolean; onClose: () => void }): JSX.Element; // ResponsiveDialog wrapping SavedFoodsManager
type ScanResult = { calories: number; name: string; macros?: Record<string, number> };
```

**Behaviour:**
- **One `ResponsiveDialog` titled "Add food".**
  - View `log`, in this order:
    1. The methods row (`addFood.methods`, a group of three labelled outline Buttons: Scan barcode, Photo, Saved foods). Scan is hidden when `!barcodeEnabled`, Photo when `!hasAiEnabled`.
    2. The quick-add chips.
    3. The form.
    4. The sticky footer with a full-width solid "Track". While disabled it shows `addFood.trackHint` under it.
  - The form stays mounted (`hidden`) while another view shows, so typed values survive.
  - Other views replace the body. `headerStart` shows a `ui.back` icon Button, and the body container carries `data-modal-layer="scanner"` (scan and photo) or `"saved-foods"` (manage).
  - `onEscapeKeyDown` in a non-`log` view: `preventDefault` and go back to `log`.
  - Phone Back in a non-`log` view goes back to `log`: the view switch opens a nested `useOverlayHistory(view !== 'log', () => setView('log'))`.
- **Results:** a scan or photo result fills the form fields and returns to `log`, the same as today's `onResult`.
- **Quick-add chips:** tap tracks at quantity 1 with Undo (unchanged). Long-press or the chip's `⋯` opens a Popover with QuantityStepper + Track, replacing the hand-rolled `role=dialog` popover.
- **Saved-foods manager:**
  - A list with a per-row DropdownMenu (Edit / Delete). Delete goes through an `AlertDialog` or the existing undo, whichever exists today; keep it.
  - "+ New" opens the editor inline in the panel.
  - "Save as quick-add" exists only in the entry row menu (L1) and the manager. The form's icon becomes a labelled Checkbox "Save as quick-add", kept only if the existing flow already saves on Track.
- **Camera views:**
  - The camera area is `aspect-[4/3] bg-muted rounded-lg`.
  - A camera error is an `Alert variant="destructive"` at the top, not red text at the bottom.
  - Upload uses a Button that triggers a hidden file input.
  - Close buttons are `ghost` icon buttons, never destructive.
- **EntryForm:**
  - shadcn Form fields with sentence-case labels.
  - The date stays a native date input, under a Collapsible "Date".
  - The calorie input keeps `inputmode="tel"`.

**Spec rewrites:**
- `mobile-shell` "barcode scanner opens on top of the add sheet" and "managing quick foods opens on top" become two assertions each:
  1. `[data-modal-layer="scanner"]` is visible inside `getByRole('dialog',{name:'Add food'})`.
  2. After Escape (and, in a second case, `page.goBack()`), the scanner is gone, the dialog is still visible, and the Name field still holds the typed text. A second Escape closes the dialog.
- The z-index comparisons are deleted.
- New case: at 390px, open Add food (log view), `page.goBack()`; the dialog is hidden and the URL is still `/dashboard`.

**Tests:** `AddFoodDrawer.test.tsx`:
- (a) Type a name, open Scan, press Escape → the dialog is open, the view is `log`, and the name is kept.
- (b) With `barcodeEnabled` false, no "Scan barcode" button.
- (c) A scan result fills calories and returns to `log`.
- (d) Track disabled → the hint text is visible.

Also port the existing EntryForm, SavedFoodsRow and SavedFoodsModal tests, and drop the class assertions `toHaveClass('absolute')` and the paddingRight calc.

**MUTATION (MUST-RUN, data):** remove `e.preventDefault()` from the non-`log` Escape handler → (a) fails: the dialog closes and the typed name is lost. No other handler intercepts Escape, and ResponsiveDialog's default closes.

**MUTATION (not run):** unmount the form while in another view → (a) fails on the kept name.

**Commit:** `feat(web): Add food as one dialog with scan, photo and saved-food views`

### Task L3.1: Settings as a grouped page

**Files:** `client/src/pages/Settings/{Settings,MacroSettings,MacroSettings.test,PreferencesSettings,AISettings,LinkSettings,TodoSettings,NoteSettings,BodyFatSettings,SavedFoodsSettings,OnboardingSettings}.tsx`, plus `settings`, `settings-extra`, `macros-settings`, `language-switch`, `account-linking` and `link-sharing` specs

**Behaviour:**
- **Page frame:**
  - `PageHeader` "Settings" (`nav.settings`) + `sections.description`, with `data-testid="settings-page"` kept on the root.
  - Five sections with ids `goals`, `preferences`, `sharing`, `ai` and `help`, in that order.
  - Section nav: a horizontally scrollable row of `ghost` Button links on mobile, and a sticky left column at `lg` (`lg:grid-cols-[12rem_1fr]`).
  - On mount with a hash, the page scrolls to it. This is needed for `/settings#goals`.
- **Goals & tracking:**
  - Calories and macros render as a grid with one row per macro: Switch (enabled), number Input with unit, and ToggleGroup Limit|Target.
  - The threshold row becomes a normal row with a label and help text. The formula is muted help text under the grid.
  - Then the Switch rows Todos, Notes and Body fat. The `settings.spec` card-button toggles become `getByRole('switch', { name })`.
- **Preferences:**
  - `ThemeToggle` (from F), then `sections.languageRegion` (language, units, timezone; ids `#pref-weight-unit`/`#pref-timezone` kept).
- **Sharing:** LinkSettings with per-category share Checkboxes and the pending-request count as a Badge.
- **AI:** AISettings (`ai-settings-card` kept) and SavedFoodsSettings ("Manage saved foods" opens `SavedFoodsModal` from L2, whose API is unchanged).
- **Help & about:** "Show the tour" and `<AboutLinks variant="settings" />`.
- **Feedback:**
  - Server feedback (`linkFeedback`, `aiFeedback`, …) moves to `addToast`; persistent errors stay as an inline `Alert variant="destructive"`.
  - Loading → `PageSkeleton variant="form"`; error → `ErrorState`. `['settings']` is fetched once per page.

**Tests:**
- `MacroSettings.test.tsx` uses roles (`switch`, `spinbutton`, `radio` within ToggleGroup).
- `macros-settings.spec.ts` `input[type="checkbox"]` → `getByRole('switch', { name: <macro> })`.
- `settings-extra.spec.ts` adds "`/settings#goals` scrolls the goals section into view" (`toBeInViewport`).

**MUTATION (not run):** drop the hash scroll → that case fails.
**Commit:** `feat(web): Settings as one grouped page with section nav and theme toggle`

### Task L3.2: Account, security dialogs, delete flow

**Files:** `client/src/pages/Account/Account.tsx`, `client/src/pages/Settings/{EmailSettings,PasswordSettings,TwoFactorSettings,PasskeySettings,OIDCSettings,ApiTokenSettings,ReportIssueCard}.tsx`, `client/src/pages/Delete/DeleteAccount.tsx`, `client/src/pages/VerifyEmailChange/VerifyEmailChange.tsx`, plus the L3 security/data specs

**Behaviour:**
- **Page frame:** `PageHeader` "Account" + `accountSections.description`, with `data-testid="account-page"` kept.
- **Sections in order:** Profile (email), Security (password, two-factor, passkeys, single sign-on), Developer (API tokens), Your data (export, import), Support (report an issue), Administration (admins only: a `Link` "Open the admin panel" to `/admin`), Danger zone, then "Log out" (outline, full width).
- **Rows:** each row shows its label and current state on the right ("Off", "2", "Linked"). Tapping a row opens a `ResponsiveDialog` with that form.
  - 2FA setup runs as steps inside the dialog: QR code on a `bg-white p-3 rounded-lg` tile (QR must stay dark-on-light to scan; this is the one allowed `bg-white`, marked with a `// QR must be dark-on-light` comment that the Final guard allowlists by file), then the code, then the backup codes.
  - API token create (15 scopes as Checkboxes in a ScrollArea) runs in the dialog too.
- **Unchanged flows:** step-up still opens first for passkey/2FA/email changes, with the dialog name /confirm it's you/. `?error`/`?success` still become toasts.
- **OIDC unlink** goes through an `AlertDialog` (`confirmUnlink.*`) instead of `confirm()`.
- **Import confirmation** uses an `AlertDialog`.
- **Delete account:**
  - The "Delete account" danger row is a `Link` to `/delete`, not `<a href>`.
  - `/delete` is a centred Card with the checkbox, `auth:deleteFlow.hint` under the disabled button, a destructive "Delete my account" (existing key), and a `ghost` Cancel `Link` back to `/account`.
- **`/settings/email/verify`:** a centred Card in the same style.

**Tests:**
- `delete-account.spec.ts` adds "Cancel returns to /account and the account still logs in".
- `api-tokens.spec.ts` checks its checkbox selectors (`getByRole('checkbox')` keeps working with Radix).
- `two-factor.spec.ts` and `passkey.spec.ts` are adapted to rows → dialogs.
- `settings-extra.spec.ts` adds "admin sees Open the admin panel on Account; a normal user does not".
- New unit test `client/src/pages/Settings/OIDCSettings.test.tsx`: the unlink AlertDialog's Cancel calls nothing; Confirm calls the unlink API once.

**MUTATION (MUST-RUN, security):** wire the AlertDialog Cancel to the unlink handler → the OIDCSettings "Cancel calls nothing" case fails. `unlink` is mocked and counted, and no other path calls it.

**MUTATION (MUST-RUN, data):** in DeleteAccount, drop `disabled={!confirmed}` → `delete-account.spec` "button disabled until confirmed" fails. Add that case to the spec if it does not already assert `toBeDisabled()` before the box is ticked.

**Commit:** `feat(web): Account as grouped rows with dialog flows; AlertDialog replaces confirm()`

### Task L4.1: Plan

**Files:** `client/src/pages/Plan/{Plan,Plan.test,GoalForm,GoalForm.test,MetricsForm,PlanChart,PlanChart.test,PlanSetupCard}.tsx`, `client/src/lib/chartScale.ts`, `client/src/lib/chartScale.test.ts`, `e2e/plan.spec.ts`

**Behaviour:**
- **Header:** `PageHeader` "Plan".
- **Missing details:** if any of height, weight or goal is missing, `PlanSetupCard` (`planSetup.*`) comes first with MetricsForm open, and the chart and progress are hidden.
- **Otherwise, in order:** status summary (Badges in `secondary`, never green), chart, goal & budget (with "Apply as my calorie goal" and a `planSetup.goalsLink` `Link` to `/settings#goals`), and details in a Collapsible (Edit).
- **PlanChart** is rebuilt on shadcn `ChartContainer` + recharts `ComposedChart`:
  - Actual: `Line` `var(--chart-1)`, width 2, `dot={false}`, with an `activeDot` and a single `ReferenceDot` on the latest point.
  - Plan: `Line` `var(--chart-2)` with `strokeDasharray="6 4"`.
  - Target: `ReferenceLine` `var(--chart-3)` with `strokeDasharray="2 4"`.
  - Healthy range: `ReferenceArea` with `fill="var(--muted)"`.
  - The legend says what each line style means.
  - `chartScale.ts` keeps providing domains and ticks.
- **Status:** the BMI "Normal" and "On track" Badges are `variant="secondary"` with an icon, not green.
- **Target date:** stays native (`label:text-is("Target Date") + input[type="date"]` in `plan.spec` must still match, so keep the label/input adjacency).

**Tests:**
- `PlanChart.test.tsx` is rewritten. Mock `ResizeObserver` and set fixed `width`/`height` props on `ChartContainer` so recharts renders in jsdom.
  - Assert that one path exists per series via `.recharts-line` count = 2.
  - Assert that the latest-point marker exists exactly once (`.recharts-reference-dot` count = 1).
  - Assert that the legend text names the series.
- `Plan.test.tsx`: with no metrics, the setup card renders and no chart.

**MUTATION (not run):** `dot` → `true` on Actual → the "one marker" count fails.
**Commit:** `feat(web): Plan leads with setup or progress; recharts monochrome chart`

### Task L4.2: Admin as tabs and a table

**Files:** `client/src/pages/Admin/Admin.tsx`, `client/src/pages/Admin/Admin.test.tsx`, plus new `client/src/pages/Admin/{AdminUsers,AdminInvites,AdminSettings}.tsx`, `e2e/admin.spec.ts`, `e2e/admin-last-login.spec.ts`, `e2e/invite-code.spec.ts`

**Behaviour:**
- **Access:** a non-admin is still redirected to `/dashboard`, now with an error toast (existing `errors.*` key if one fits; otherwise ask the coordinator).
- **Header:** `PageHeader` "Admin".
- **Tabs:** Users | Invites | Settings (`adminTabs.*`). The URL hash `#users`/`#invites`/`#settings` selects the tab. Default Users.
- **Users:**
  - At `md` and up, a Table of email, created, last login and role, with a row DropdownMenu (Delete). Below `md`, a list of Cards. Both carry `data-testid="admin-user-row"`.
  - Search uses a Command input with placeholder "Search by email..." (kept). Sort uses a ToggleGroup (replacing SegmentedControl).
  - Delete goes through an `AlertDialog` (`confirmDeleteUser.*`) instead of `confirm()`.
- **Settings:** the 11 former cards render as a Tabs-internal list of Cards with sentence-case titles. Env-locked fields get `Badge variant="outline"` "ENV"; "Restart required" gets `Badge variant="secondary"`; "Dangerous" gets `Badge variant="destructive"`. All emoji go.

**Tests:**
- `Admin.test.tsx`:
  - Delete → AlertDialog: Cancel calls nothing; Confirm calls `deleteUser(id)` once.
  - The `#invites` hash opens the Invites tab.
  - Remove `toHaveClass('hidden','sm:inline')`.

**MUTATION (MUST-RUN, data):** call `deleteUser` in the AlertDialog `onOpenChange(false)` path → "Cancel calls nothing" fails. The mock counts calls, and the confirm path is the only other caller.

**Commit:** `feat(web): Admin in tabs with a users table and AlertDialog deletes`

### Task L5.1: Landing, auth and legal pages

**Files:** all L5 pages, `public/google-play-badge.png` (delete), `client/src/pages/Landing/{Landing.test,LandingImages.test}.tsx`, L5 specs

**Behaviour:**
- **Landing:**
  - Black/white hero with a plain `text-4xl/5xl font-semibold` headline (no gradient), a solid "Get started" and an outline "View source".
  - Feature cards use `bg-card border` with lucide icons in `bg-muted` tiles.
  - The Google Play link is an outline Button `about.googlePlay`. Delete the PNG and update `LandingImages.test.tsx`.
- **Auth pages** (Login, Register, Forgot, Reset, VerifyEmail): a centred `Card` `max-w-sm`, `CardHeader` title + description, shadcn Form fields with sentence-case labels and `FormMessage` per field.
  - **Login:** solid "Log In" (existing copy), then a Separator "or", then an outline passkey button, then the OIDC button outline. The error is an `Alert variant="destructive"` with `AlertCircle` placed above the fields.
  - **Register:** the disabled "Continue" shows `auth:registerFlow.hint`; the consent checkboxes are Radix Checkbox with their labels.
  - **Captcha:** the image sits in a `bg-white` tile only if the SVG is dark-on-transparent; check it in both themes on the screenshot. If needed, add the same allowlisted comment as the QR code.
- **Legal:** `max-w-3xl` prose with headings in the type scale, inside whichever shell is active.

**Tests:**
- `register.spec.ts`: the checkbox selectors become `getByRole('checkbox', { name })`; assert the hint is visible while disabled.
- `auth.spec.ts`: the login error has `role="alert"`.
- `two-factor.spec.ts` login-step selectors are owned by L3. L5 keeps the Login 2FA step's accessible names unchanged.

**MUTATION (not run):** remove `role="alert"` from the Login error → the `auth.spec` case fails.
**Commit:** `feat(web): monochrome landing, centred auth cards, legal typography`

---

## Task Final: remove the bridge, guards on, whole gate, PR

**Files:** `client/src/components/legacy/**` (delete), `client/src/styles/global.css` (remove the three aliases), `internal/ui/client_controls_test.go`, `e2e/a11y.spec.ts`, `scripts/screenshots.ts`, `docs/screenshots/*.png`

**Guards** (added to `client_controls_test.go`, reusing `stripComments` and the WalkDir pattern):
```go
// TestClientHasNoLegacyImports: no file under client/src imports "@/components/legacy".
// TestClientIsMonochrome: outside client/src/components/ui/ and client/src/styles/, no match of
var hueLiteral = regexp.MustCompile(
  `#[0-9a-fA-F]{6}(?:[0-9a-fA-F]{2})?\b|\[#[0-9a-fA-F]{3,4}\]|rgba?\(|` +
  `\b(?:bg|text|border|ring|fill|stroke|from|via|to|outline|shadow|decoration)-` +
  `(?:white|black|slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)\b|` +
  `\bfont-display\b|\bsurface\b|\b(?:bg|text|border|ring|fill|stroke)-(?:success|warning|macro-[a-z]+)\b`)
// allowlist (file → reason): client/src/lib/theme.ts (theme-color #ffffff/#000000),
// client/src/pages/Settings/TwoFactorSettings.tsx (QR must be dark-on-light), and Register/Login only if L5 added the captcha tile.
```
- Table tests for the regex. Must match: `bg-[#0ea5e9]`, `'#a855f7'`, `rgba(0,0,0,.4)`, `text-green-400`, `bg-success`, `font-display`, `className="surface p-4"`. Must not match: `'macro-stat--success'`, `'#goals'`, `href="#root"`, `bg-foreground`, `text-destructive`, `bg-hatch`, `surfaceArea`.
- Remove `--font-display`, the `--color-success`/`--color-warning`/`--color-macro-*` aliases and `.surface` from `global.css`.

**Whole gate (Final port digit 9):**
- [ ] U and G (`go test ./internal/ui/...`), then `go test ./...` in the same golang container.
- [ ] Docker image builds: `docker build -t st-redesign .` on w0, then `EXIT=0`.
- [ ] Full E: `npx playwright test` (all specs, `--workers=2`), including `a11y.spec.ts`. Fix `a11y.spec.ts:109-120`, which concerns the date input focus, against the new DayHeader: the focus must never land on a hidden date input.
- [ ] `client/tests/i18nBundleSplit.test.ts` is green; it is part of U, but confirm that the sonner/theme code did not pull locale chunks into the entry chunk.
- [ ] S full matrix: every route, light and dark, at 390 and 1280. Plus these states: dashboard loading, empty (new user `empty@test.com`), error, friend view, Add food (log / scan / saved), weight dialog, todos dialog, settings, account, 2FA dialog, plan empty and filled, admin tabs, landing, login with error, register, 404.
  - Compare against the baseline `auditvis-shots`.
  - The coordinator views every shot and rules on any page that does not read as black-on-white / white-on-black.
- [ ] Regenerate `docs/screenshots/*.png` with `scripts/screenshots.ts` (update its selectors for the new shell) and check the README references still resolve.
- [ ] Colour self-check over all of `client/src` prints only allowlisted lines.

**PR checklist** (coordinator opens `schautrack-redesign` → `main`; the owner merges):
- [ ] `gh pr diff <n> --name-only`: only `client/**`, `e2e/**`, `public/**`, `internal/ui/**`, `scripts/screenshots.ts`, `docs/screenshots/**`, `docs/plans/schautrack-redesign.md`, `CLAUDE.md`. No Go handler, Helm or workflow changes.
- [ ] CI on the PR is green. `build.yml` runs test, lint, contract and e2e on PRs into `main`.
- [ ] Mutation table: every MUST-RUN mutation listed with its red output (F4 ×2, F5, L1.1 ×2, L1.2, L2.1, L3.2 ×2, L4.2, Final); the rest are "not run".
- [ ] Screenshots attached for dashboard, add food, settings and account (light and dark, 390 and 1280).
- [ ] PR body ends with the Claude Code attribution line.

**MUTATION (MUST-RUN, guard):** re-add `className="surface p-4"` to `Dashboard.tsx` → `TestClientIsMonochrome` fails with that file and line.
**Commit:** `refactor(web): drop the legacy bridge; monochrome and legacy guards on`
