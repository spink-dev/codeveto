# Design digest: calm, professional marketing + docs site for a strict code-review CLI
Stack: Astro (static) + React islands + TS + GSAP + Lenis + Lottie. Researched 2026-11-28.

Source tags: [IMP] impeccable (pbakaus, local v3.9.1 SKILL.md + reference/brand.md, animate.md, typeset.md) | [EMIL] emilkowalski/skills (local emil-design-eng SKILL.md + ui-cheatsheet.md + performance-cheatsheet.md) | [JK] jakubkrehel/skills (raw better-motion/ui/typography/colors SKILL.md) | [UXP] ui-ux-pro-max-skill (README, SKILL.md, quick-reference.md) | [REACT] millionco/react-doctor skills/improve-react (AUDIT.md; the ui-skills.com page only summarizes it) | [CPD] local calm-precision-web-design skill (a synthesis of the above, ranked toward the erichkeller.com reference) | [RB] React Bits | [GSAP] [LENIS] [DOTL] = library docs/READMEs/package inspection.
Not all sources agree. [IMP] brand register pushes "committed, distinctive POV, go big". [CPD] pushes extreme restraint (one typeface, regular weight, no reveals). For a strict dev-tool, take [CPD]'s motion/scroll discipline and [IMP]'s "have a POV, name your reference" rule. The look must be earned by real content (real CLI output), not by effects.

---------------------------------------------------------------------------------------------------
## 1. Recurring principles

### Surface modes [CPD]
- Landing = Persuade (composition/type/real artifacts, max ONE authored motion moment). Docs = Read (measure, rhythm, stability, zero motion beyond state feedback). Do not apply landing tricks to docs.
- First viewport answers: what is it, for whom, one action (copy install command). [CPD]

### Typography
- One family, optionally one mono for code. Pair only on a contrast axis (e.g. grotesk + mono), never two similar sans. [IMP][JK]
- Reflex-reject fonts (training-data defaults): Inter, DM Sans, Space Grotesk/Mono, IBM Plex *, Fraunces, Newsreader, Playfair, Cormorant, Syne, Outfit, Plus Jakarta, Instrument Sans/Serif, Lora, Crimson. [IMP] Pick by 3 physical-object words (e.g. "terminal manual, receipt, label"), browse a real catalog (Pangram Pangram, Klim, ABC Dinamo, Fontshare, Google Fonts), self-host WOFF2. [IMP][CPD]
- Scale: modular, ratio >=1.25 for marketing headings via clamp(); docs/app UI fixed rem with 1.125-1.2 ratio. Flat scales read as uncommitted. [IMP]
- Role table [CPD] (rem): page title clamp(2.5rem,1.33rem+5vw,6rem) lh 1.0 tracking -0.01em; section h2 clamp(2.5rem,2rem+1.6vw,3.5rem) lh 1.05; sub-heading 27-40px lh 1.1; lead 20-24px lh 1.5; body clamp(1rem,.94rem+.2vw,1.125rem) lh 1.5; small 0.875rem; caption 0.75-0.8125rem.
- HARD CEILINGS: display <= 96px (6rem); display tracking >= -0.02em ([CPD]) / never tighter than -0.04em ([IMP]); body tracking 0; uppercase labels <= 14px take +0.05em and appear a handful of times per site. [IMP][CPD][JK]
- Line-height unitless: display 1.0-1.1, headings 1.2-1.3, body 1.5-1.6; anything wrapping to 3+ lines >= 1.4. Light-on-dark text: +0.05-0.1 line-height. [JK][IMP]
- Weight: below 18px use 400+; 100-300 only >= 28px. Max 3 weights. Headings may stay 400/500 (hierarchy via size+space). [JK][CPD]
- Measure 60-75ch (docs prose 65ch). `text-wrap: balance` on h1-h3/short blocks (never paragraphs), `text-wrap: pretty` on paragraphs. [JK][IMP]
- `font-variant-numeric: tabular-nums` on any number that changes/aligns (versions, counts, timings, tables). Typographic punctuation (curly quotes, en dash ranges, real ellipsis). Antialiasing set once on root. Inputs >= 16px on mobile. Sizes in rem. [JK][EMIL][CPD]
- Code font: mono ~0.875-0.9em, line-height 1.6, `font-variant-ligatures: none` on CLI output so `--flag` and `->` stay literal. (author recommendation)
- Fonts: WOFF2, subset, only used weights, `font-display: swap`, metric-matched fallback. [CPD][JK]

### Spacing / grid
- Spacing scale 4/8/12/16/24/32/48/64/96/128; sections 128px apart desktop, 64px mobile; group with space first, then background, then hairline; gap between groups >= 2x gap within. [CPD][UXP: 4/8pt system]
- Real column grid (6 cols >=700px, 3 below), gutter 32px, container max 1800px (for a docs site cap content ~1200px + 65ch prose). Compositions from column spans (4+2, 2+4) not equal cards. [CPD]
- Vary spacing for rhythm; fluid clamp() spacers. [IMP]
- Hero ~86svh so next section peeks; use svh/dvh, never 100vw. [CPD]
- Semantic z-index scale (base, sticky, dropdown, overlay, modal, toast); never 999. [IMP][UXP][CPD]
- Nested radius: outer = inner + padding (+ border). Cards <= 12-16px; pills only for chips/tags. [JK][IMP]

### Color
- Strategy first (Restrained / Committed / Full / Drenched). For a strict dev tool: Restrained = tinted-or-pure neutrals + ONE accent on <10% of any view, used only for meaning (primary action, severity). [IMP][CPD]
- Name a real reference ("Vercel pure black monochrome", "Linear restrained") before choosing; unnamed ambition becomes beige. [IMP]
- OKLCH; one neutral ramp, one accent ramp, only status ramps actually rendered (error/warn/pass for review severities). Semantic tokens (text, text-secondary, surface, hairline, action) used only in their role; primitives never in components. [JK][IMP]
- Contrast measured on the rendered pair: text 4.5:1, large 3:1, control borders + focus rings 3:1. No gray-on-gray; secondary text = ink at 60% on light / white 70% on dark (5.7:1 on white). Never gray text on a colored surface (use darker shade of that hue). [IMP][CPD][JK]
- One filled (accent) button per view; color on the background, not the label. One color = one meaning. Color is never the only cue (pair severity with icon/label). [JK]
- Dark vs light is never a default: write one scene sentence (who, where, ambient light). Dev-tool dark is acceptable only if the sentence forces it (terminal-native). Dark mode = designed (desaturated accent, wider dark steps), not inverted. [IMP][JK][UXP]
- Cream/sand/beige body bg is the saturated 2026 AI default: avoid. Tokens named paper/cream/sand/bone/ivory are tells. [IMP]
- Theme the unseen: `::selection`, focus ring, `caret-color`, scrollbar. Suppress transitions during theme switch. [CPD][JK]

### Layout / hierarchy
- Order by importance; DOM order = visual order; one primary action per view. [CPD][JK]
- Cards only for discrete clickable objects; never nested. Flex for 1D, grid for 2D. `repeat(auto-fit,minmax(280px,1fr))` when cards are right. [IMP]
- Text never overflows: `overflow-wrap:break-word`, `min-width:0` on grid/flex children, `minmax(0,1fr)` tracks; test a 40-letter word at 320px. [CPD]
- Breakpoints follow content (700/1100), 375 / 768 / 1024 / 1440 for verification. [CPD][UXP]
- Dropdowns inside overflow containers get clipped: use native `<dialog>`/popover API or portal. [IMP]

### Copy tone for dev tools
- Specific claims, real artifacts: show actual CLI invocation and real output, real exit codes, real rule IDs. Never invented testimonials/numbers/awards/logos. [CPD][UXP]
- Verb-first buttons ("Install", "Read the docs", not "Get started now!"); links say where they lead; sentence case. [CPD][JK]
- Errors/empty states: say how to fix, no "Oops", no blame. [CPD][JK]
- Avoid meta-criticism copy ("not another linter") and strawman framing; make the specific claim instead. [IMP]
- Plain nouns/verbs over hype ("blocks the merge when a rule fails" > "supercharge your workflow").

---------------------------------------------------------------------------------------------------
## 2. AI-slop tells and anti-patterns (be ruthless)

Absolute bans per [IMP] (match-and-refuse):
1. Side-stripe borders: `border-left/right` >1px colored accent on cards/callouts/alerts (docs callouts included: use full hairline + bg tint or leading icon).
2. Gradient text (`background-clip:text`).
3. Glassmorphism as default (blur cards). Backdrop blur only on sticky chrome. [CPD]
4. Hero-metric template (big number, small label, gradient accent).
5. Identical icon + heading + text card grids repeated.
6. Tiny uppercase tracked eyebrow above every section ("FEATURES", "HOW IT WORKS"). One deliberate wayfinding label in a fixed position is OK.
7. Numbered section markers "01 / 02 / 03" as scaffolding (OK only for a true ordered sequence, e.g. a real 3-step install).
8. Text overflow on tablet/mobile from oversized clamp headings.

Further tells from [IMP] "Codex defects" + [CPD]:
- `border:1px` + wide soft shadow (blur >=16px) on same element ("ghost card"). One depth cue per box.
- Radius 24-40px on cards/inputs/sections.
- Hand-drawn/sketchy SVG illustrations; `feTurbulence` paper grain; `repeating-linear-gradient` stripe backgrounds.
- Decorative grid/dot-grid backgrounds (unless the surface is a real canvas/blueprint). Use product structure or a plain surface.
- Cream/sand backgrounds; purple/blue-to-pink gradients; neon; "AI purple/pink gradients" [UXP]; gradient orbs/blobs, glows, shimmer, pulsing badges, animated backgrounds behind text. [CPD]
- Emoji as icons or bullets [UXP][CPD]. One SVG icon library, one stroke weight (1.5px beside 400 text, 2.5px beside 700), `currentColor`. [JK]
- Generic hero copy; invented testimonials, stats, logo walls, awards, stock Lottie as decoration. [CPD]
- Reveal-on-scroll fade-up on every section (the uniform reflex is the tell, not stagger within one list). Parallax on ordinary images, count-up numbers, magnetic buttons, custom cursors, tilt cards, hover lift with growing shadow, image zoom on hover, preloaders, scroll-jacking, pinned horizontal scroll, Lenis default (lerp 0.1 / ~1s) floatiness. [IMP][CPD]
- `transition: all`, `ease-in` on UI, bounce/elastic curves, `scale(0)` entrances, animating width/height/top/left/margin/padding. [EMIL][JK][CPD][REACT: no-transition-all, no-layout-property-animation]
- Content that starts hidden waiting for JS to show it (blank sections when script fails or tab is hidden). [IMP][CPD]
- Second-order lane reflex: "dev tool that isn't SaaS-cream -> editorial serif + mono labels + ruled columns" is itself saturated ("editorial-typographic" lane in [IMP]). Brutalist-utility and acid-maximalism are next to saturate. Pick a lane you can justify by the product (e.g. a literal terminal/diff aesthetic with real output), and describe the page the way a competitor would; if that sentence fits the modal dev-tool page, restart. [IMP]
- Meta-criticism / ironic-modifier copy. [IMP]
- Vague button labels ("Submit", "Click here"). [REACT: design-no-vague-button-label]

---------------------------------------------------------------------------------------------------
## 3. Motion

### The gate (every animation answers in order) [EMIL][CPD]
1. Frequency: keyboard-initiated or 100+/day -> never animate. Tens/day (hover, tabs, list rows) -> opacity/color <=150-200ms. Occasional (menu, dialog, accordion) -> standard. Rare (first visit, success) -> only place for delight.
2. Purpose: feedback, state, spatial origin, softening abruptness, explaining how it works. "Looks nice" is not a purpose.
3. Within budget (table below). 4. Page loses meaning without it? If no, delete.
- Marketing may carry ONE authored moment (e.g. hero headline entrance, or one scroll-linked terminal demo). Docs: none. [CPD][IMP]
- Motion is never the only feedback channel; every animated state change also has a static cue. [JK]

### Values
| Use | Duration | Easing |
|---|---|---|
| Hover/color/opacity | 150-200ms | `ease` (single property) [CPD][EMIL] |
| Button press | 100-160ms (JK: 150ms) | ease-out; `scale(0.96)` [JK] / `0.97` [EMIL]; pick ONE per project; never on disabled |
| Tooltip/small popover | 125-200ms | ease-out; scale from 0.96-0.97 [EMIL][JK] |
| Dropdown/menu/accordion | 150-250ms | `cubic-bezier(0.23,1,0.32,1)` |
| Dialog/drawer/mobile nav | 240-450ms (modal 350-450 [JK]) | `cubic-bezier(0.32,0.72,0,1)`; modal enters from scale 0.98-0.99 |
| On-screen movement | by distance | `cubic-bezier(0.77,0,0.175,1)` |
| Crossfade media | 500-600ms | ease |
| Authored hero moment | 600-1800ms | `cubic-bezier(0.17,0.67,0.23,0.94)` or expo-out `cubic-bezier(0.16,1,0.3,1)` [IMP] |
| Marquee/progress/loader | 20-80s loop / linear | linear |
- Ease-out family [IMP]: quart `(0.25,1,0.5,1)`, quint `(0.22,1,0.36,1)`, expo `(0.16,1,0.3,1)`. Built-in CSS easings are too weak. [EMIL]
- CSS can't do springs; stand-in `cubic-bezier(0.2,0,0,1)`. Springs only for drag/weighty things, `bounce: 0`. [JK]
- UI animations stay < 300ms; 180ms dropdown feels faster than 400ms. [EMIL]
- Enter/exit asymmetry: exits ~2/3 of enter (dropdown in 250 / out 150); exits smaller (opacity + 4px blur + fixed -12px translateY, 150ms). Slow where the user decides (press-and-hold 2s linear), instant where the system responds (release 200ms ease-out). [JK][EMIL][UXP: 60-70%]
- Entrance scale: 0.96-0.98 + opacity 0, never 0. Popovers `transform-origin` at trigger (Radix `--radix-popover-content-transform-origin`, Base UI `--transform-origin`); modals stay centered. [EMIL][JK]
- Travel is short: 4px text swap, 8px page transition, 8-20/32px elements, sheets up to own size. [JK][CPD]
- Stagger only for lists appearing as lists on rarely-seen surfaces: 30-80ms steps (JK 100ms for title/description/actions chunks), total <300ms (cap: 10 items x 50ms = 500ms max [IMP]), one entrance per container, never parent and children both. Never stagger routine interactions. [EMIL][JK][IMP]
- Icon swap (copy -> check): cross-fade, scale 0.25->1, opacity 0->1, blur 4px->0, 300ms `cubic-bezier(0.2,0,0,1)`. [JK]
- Blur masks imperfect crossfades: `filter: blur(2px)` while transitioning; keep < 20px. [EMIL]
- Transitions (retargetable) for interactive state; keyframes only for run-once sequences; `@starting-style` for CSS entry. [EMIL][JK]
- `will-change` only after you SEE a 1px jump; name the property (`transform`), never `all`. [JK][EMIL]
- Hover gated: `@media (hover:hover) and (pointer:fine)`. [EMIL][JK][CPD]

### What to animate / never
- Animate: `transform`, `opacity`, `clip-path`, `filter` (<20px). Height only for accordions (measure inner wrapper). [EMIL][JK][CPD]
- Never: layout properties, `transition:all`, anything keyboard-triggered, CSS vars on large parents per frame, React state per frame (write `ref.current.style`). [EMIL][CPD][REACT]
- Hover vocabulary (pick from this, don't invent per component) [CPD]: filled button opacity .85; text link underline or opacity .7; arrow link moves arrow 4px; list row bg #fafafa-equivalent; siblings dim to .25-.5; image teaser: no zoom, arrow moves.
- Autoplaying loops pause on hover/focus/offscreen/hidden-tab, expose a pause control if >5s, stop under reduced motion. [CPD][UXP]
- Tooltip toolbar: delay once, then open instantly (no animation) for neighbors. [EMIL]

### Reduced motion
- Reduced = gentler, not broken: keep opacity/color; remove translate/scale/blur/parallax/autoplay. Write movement inside `@media (prefers-reduced-motion: no-preference)`. Default DOM state is final/visible; script only enhances, never un-hides. [CPD][EMIL][JK]
- Replay at 1/10 speed and reverse mid-flight before calling it done. [JK][EMIL][CPD]

### CSS tokens
```css
:root{
  --ease-out: cubic-bezier(0.23,1,0.32,1);
  --ease-in-out: cubic-bezier(0.77,0,0.175,1);
  --ease-drawer: cubic-bezier(0.32,0.72,0,1);
  --ease-expo: cubic-bezier(0.16,1,0.3,1);
  --dur-hover: 200ms; --dur-press: 150ms; --dur-menu: 200ms; --dur-dialog: 350ms;
}
.btn{ transition: transform var(--dur-press) ease-out, opacity var(--dur-hover) ease; }
.btn:not(:disabled):active{ transform: scale(0.97); }
@media (hover:hover) and (pointer:fine){ .btn--filled:hover{ opacity:.85; } }
```

### GSAP (current: 3.15.1; ALL plugins incl. ScrollTrigger/SplitText are in the free npm package) [GSAP]
Rules [CPD]: GSAP only for (a) the single scroll-linked moment CSS scroll-driven animations can't do, (b) real timeline sequencing, (c) SplitText on the one hero headline. Not for hovers/press/anything CSS does. Use CSS `position:sticky` for dwell, not `pin`. Never `pin`+horizontal track, never page `snap`, never batch reveals.

React (verified from gsap.com/resources/React):
```tsx
// HeroHeadline.tsx  (Astro: <HeroHeadline client:load /> ; text is SSR'd and readable without JS)
import { useRef } from 'react';
import gsap from 'gsap';
import { SplitText } from 'gsap/SplitText';
import { useGSAP } from '@gsap/react';
gsap.registerPlugin(useGSAP, SplitText);

export default function HeroHeadline({ children }: { children: string }) {
  const ref = useRef<HTMLHeadingElement>(null);
  useGSAP(() => {
    const mm = gsap.matchMedia();
    mm.add('(prefers-reduced-motion: no-preference)', () => {
      const split = SplitText.create(ref.current!, { type: 'lines', mask: 'lines', autoSplit: true,
        onSplit: (self) => gsap.from(self.lines, { yPercent: 100, duration: 0.6, ease: 'expo.out', stagger: 0.06 }) });
      return () => split.revert();               // matchMedia cleanup
    });
    return () => mm.revert();
  }, { scope: ref });                              // useGSAP also reverts its context on unmount
  return <h1 ref={ref}>{children}</h1>;
}
```
(Set start states only inside the matchMedia block so no-JS / reduced-motion shows the final state. `contextSafe()` for handlers created after the hook runs; `dependencies` + `revertOnUpdate:true` for re-sync; `ScrollTrigger.refresh()` after fonts/images settle. SplitText `autoSplit/onSplit` pattern is from GSAP 3.13+ docs; confirm API on install.)

Scroll-linked moment sketch (only if native `animation-timeline: view()` is insufficient; see CSS version in [CPD]): `ScrollTrigger.create({ trigger, start:'top top', end:'+=100%', scrub:true })` inside the same matchMedia block, with the pin done by CSS sticky.

### Lenis (package `lenis` 1.3.29, MIT; old `@studio-freight/lenis` is deprecated) [LENIS]
- DEFAULT: do not add it. Native scroll is correct; a code-review CLI site has no scroll film. Add only if the single scroll-linked moment benefits or the user asks. [CPD]
- If used: `lerp` 0.3-0.5 (0.4 reads native with edges taken off), NOT the default 0.1 / 1.2s duration; leave touch native; `respectReducedMotion` defaults true (forces lerp 1, instant programmatic scroll). [CPD][LENIS]
- `anchors: true` is REQUIRED for anchor links to work (otherwise Lenis blocks them while scrolling); set `scroll-margin-top`/`scroll-padding-top` for sticky header. Back/forward restore. [LENIS][CPD]
- Nested scrollers (code blocks, sideways native scrollers, dialogs, docs TOC): `data-lenis-prevent` (or `allowNestedScroll: true`; auto-detect costs perf). Lenis does NOT support CSS scroll-snap on its scroller. Import `lenis/dist/lenis.css`. Stop it while a modal is open; destroy on unmount. [LENIS][CPD]
- DON'T use on docs pages (Read mode), on pages with nested scroll-heavy UI, or with `position:sticky` doubts untested.
```ts
// src/scripts/scroll.ts (client script in Layout, NOT a React island; one global instance)
import Lenis from 'lenis';
import 'lenis/dist/lenis.css';
import gsap from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
gsap.registerPlugin(ScrollTrigger);

const mm = gsap.matchMedia();
mm.add('(prefers-reduced-motion: no-preference)', () => {
  const lenis = new Lenis({ lerp: 0.4, smoothWheel: true, anchors: true });   // no autoRaf when GSAP drives the loop
  lenis.on('scroll', ScrollTrigger.update);
  const tick = (t: number) => lenis.raf(t * 1000);
  gsap.ticker.add(tick);
  gsap.ticker.lagSmoothing(0);
  return () => { gsap.ticker.remove(tick); lenis.destroy(); };
});
```
Without GSAP: `new Lenis({ lerp: 0.4, autoRaf: true, anchors: true })`. For Astro view transitions, re-init on `astro:after-swap` (or skip ClientRouter to keep it simple).

### Native scroll-driven fallback [CPD]
Sticky stage + `animation-timeline: view()` with `view-timeline-inset: 0`, wrapped in `@media (prefers-reduced-motion: no-preference){ @supports (animation-timeline: view()) {...} }`; fallback is an ordinary section.

---------------------------------------------------------------------------------------------------
## 4. Interaction polish
- Focus: visible `:focus-visible` ring 2px + 2px offset, >=3:1 contrast, never clipped by sticky chrome (`scroll-padding-top`); never `outline:none` without replacement. [CPD][UXP][REACT: no-outline-none]
- Targets: 44x44px touch (24px absolute floor), >=8px spacing; extend small marks with a pseudo-element. `cursor:pointer` on clickable. `touch-action: manipulation` on controls; `-webkit-tap-highlight-color: transparent` when you draw your own pressed state. [CPD][UXP][JK]
- Press feedback on pointer-down via `:active` (scale 0.96-0.97 for app-like UI; opacity for brand). Feedback visible < 100ms. [EMIL][UXP][CPD]
- Copy-to-clipboard (the key dev-tool interaction): `navigator.clipboard.writeText` in try/catch with fallback; swap icon copy -> check with the 300ms cross-fade above; text status via `role="status"` ("Copied"), revert after ~1.5-2s; button keeps same width (no layout shift); never rely on color alone; don't animate on keyboard repeat; button label "Copy install command" for icon-only. [JK][CPD]
- Code blocks: horizontally scrollable, `tabindex=0` + label, `overscroll-behavior-x: contain`, line numbers non-selectable only if gutter, shell prompt `$` non-selectable (`user-select:none` only there). [JK][CPD]
- Tabs (npm/pnpm/bun/brew installs): arrow-key roving focus; indicator may travel; content switch instant or <=150ms opacity; remember choice (localStorage in try/catch). [JK][EMIL]
- `tabular-nums` on changing/aligned numbers. Pluralize via `Intl.PluralRules`; absolute dates once timestamp >1 week (changelog). [EMIL][CPD]
- Outline content images 1px inset in pure black/white at 10% (`oklch(0 0 0 / .1)` light, `oklch(1 0 0 / .1)` dark), never a tinted neutral. Shadows only for floating layers (`0 12px 32px rgb(0 0 0 / .12)`); keep `border:1px solid transparent` under shadow rings for forced-colors. [JK][CPD]
- Optical alignment: 2px less padding on icon side of buttons; fix asymmetric glyphs. Avatar `flex-shrink:0`. [JK][EMIL]
- `overscroll-behavior: contain` on dialogs/menus/drawers. [JK]
- Native first: `<button>`, `<a href>`, `<dialog>`, popover API; headless primitives (Base UI/Radix) over hand-rolled menus; Sonner toasts must not steal focus (`aria-live=polite`). [CPD][UXP]
- Landmarks, one `<main>`, skip link, one h1, `lang` on html, 200% zoom/320px no horizontal scroll, never disable zoom; `role="status"` for async results. [CPD][REACT: no-disabled-zoom]
- Forms (newsletter/contact if any): visible label, `autocomplete`, validate on blur/submit, `aria-invalid` + `aria-describedby`, focus first invalid, errors state the fix. [CPD][UXP]
- Eased gradient fades (extra stops on an ease curve) to avoid visible edges on scroll-fade masks. [EMIL]
- Theme switch: disable transitions for one frame. [JK]
- Touch hover latching: all `:hover` inside `@media (hover:hover)`. [JK][EMIL]
- Images: width/height or aspect-ratio, srcset, lazy below fold, `fetchpriority=high` on LCP image, meaningful alt (decorative alt=""). Budgets: LCP <2.5s, INP <200ms, CLS <0.1. [CPD]

---------------------------------------------------------------------------------------------------
## 5. React rules relevant to small islands [REACT AUDIT.md; fix recipe per rule at https://www.react.doctor/prompts/rules/<plugin>/<rule>.md or `npx react-doctor@latest rules explain <rule>`]
Correctness:
- Keys: no array index (`no-array-index-as-key`), no random (`no-random-key`), always present (`jsx-key`).
- `exhaustive-deps`: complete dependency arrays (stale closure). Don't write effects that set their own dependency (`no-self-updating-effect`). No setState during render. `rendering-conditional-render`: `{n && <X/>}` renders a stray 0; use `n > 0 ? ... : null`.
- Effects only to sync with external systems (GSAP, observers, clipboard timers, matchMedia); event logic in handlers (`no-event-handler`); derive data during render; don't mirror props into state (`no-mirror-prop-effect`).
- Clean up every listener/observer/ticker/animation on unmount (GSAP: useGSAP does it; Lenis: destroy; dotLottie: destroy()).
Performance (judge by frequency x fan-out; don't optimize cold paths):
- Stable context values (`jsx-no-constructed-context-values`); avoid new object/array/function props into `memo` children; no premature useMemo/memo on a marketing island.
- No React state per animation frame; write `ref.current.style`; avoid `no-layout-property-animation`, `no-transition-all`.
- Island hygiene (Astro): ship as little JS as possible; `client:visible` for below-fold, `client:load` only for the hero island; prefer plain Astro + CSS for static things; no animation library for a fade. [CPD]
Maintainability:
- Never define a component inside another (`no-nested-component-definition`); variants not piles of boolean props (`no-many-boolean-props`); module-scope static values/pure helpers (`prefer-module-scope-*`); small single-job components (`no-giant-component`).
- Error + Suspense boundaries around async subtrees; no `dangerouslySetInnerHTML` with untrusted HTML (Shiki output at build time is fine); no secrets in client code; `target=_blank` with `rel=noopener`.
Accessibility (React-lint flavored): `alt-text`, `control-has-associated-label`, `click-events-have-key-events`, `no-static-element-interactions`, prefer native tags over `role`, no `autoFocus`.
Tool: if tools allow, run `npx react-doctor@latest` read-only and rank findings by user impact x frequency.

---------------------------------------------------------------------------------------------------
## 6. React Bits (reactbits.dev, DavidHDev/react-bits) [RB]
Catalog (216 per README): Text Animations 33, Animations 38, Components 48, Micro 34, Backgrounds 63. Four flavors per component by suffix: `-JS-CSS`, `-JS-TW`, `-TS-CSS`, `-TS-TW`.
License: "MIT + Commons Clause" (c) 2026 David Haz. Free for personal/commercial use inside an app/website/product; you may NOT sell, sublicense or redistribute the components themselves (alone, bundled or ported). Keep the copyright notice. Fine for a product marketing site; not fine to publish them in your own component library/template pack.
Per [CPD]: use at most one or two per page, only those that pass the motion gate; restyle to your tokens; add reduced-motion + hover gating.

Suited to a restrained dev-tool site (deps verified from https://reactbits.dev/r/<Name>-TS-TW.json):
1. SplitText (gsap, @gsap/react; imports gsap/SplitText + ScrollTrigger) - hero headline line entrance, once. It has a reduced-motion branch in source.
2. TextType (gsap) - typed CLI command in a terminal demo; real command text; pause after complete; reduced motion -> static final text.
3. BlurText (motion) - alternative hero entrance by word if you don't want a GSAP SplitText dependency; keep <=600ms.
4. GradualBlur (no deps) - progressive edge blur at scroll-container edges (code block overflow, changelog list); no reduced-motion branch needed (static). 
5. LogoLoop (no deps) - "works with" integration strip (real integrations only: GitHub, GitLab, CI); pause on hover; stops under reduced motion (has a branch). Marquee loops are allowed only if paused offscreen/hover. Skip if you have no real logos.
6. Counter (no deps) / CountUp (motion) - ONLY for a value that really changes (live rule count from build data). [CPD] bans count-up-on-load decoration; use Counter for a genuine ticking value, else plain number.
7. ShinyText (no deps) - tiny "New in v1.x" badge, subtle; or skip. Use at most once.
8. ScrollStack (no deps) - only if you want a deliberate stacked "how a review runs" sequence and it is the page's one scroll moment; otherwise skip (it is a scroll-linked effect).
Prefer dependency-free ones (GradualBlur, LogoLoop, Counter, ShinyText) to keep bundle small. Several (Stepper, AnimatedList, MagicBento, CardSwap) pull `@hugeicons/*` icon packages: avoid.

Avoid (gimmicky or contradict the gate): all Backgrounds (Aurora, Silk, Particles, Orb, Threads, LiquidEther, Ribbons, Galaxy, Beams...) - decorative animated backgrounds behind text; cursor effects (SplashCursor, ClickSpark, Magnet, BlobCursor, TargetCursor); TiltedCard, glare/tilt cards; GlitchText, DecryptedText, FuzzyText, ASCIIText; Lanyard/3D (three); MagicBento, SpotlightCard, StarBorder, BorderGlow, CardSwap; ScrollFloat, ScrollReveal, AnimatedContent, FadeContent (reveal-on-scroll = slop tell); Dock; Stepper/AnimatedList (hugeicons deps).

Install into Astro + React + TS + Tailwind v4 (commands from README; I did not run an install, verify once):
```bash
# one-time: Astro integration + shadcn init (creates components.json; needs "@/*" path alias in tsconfig.json)
npx astro add react
npx astro add tailwind            # or manually: npm i tailwindcss @tailwindcss/vite and add the vite plugin
npx shadcn@latest init            # choose TS, Tailwind v4 CSS file path, alias "@/components"
# per component (shadcn CLI)
npx shadcn@latest add @react-bits/SplitText-TS-TW
# alternatives
npx jsrepo@latest add https://reactbits.dev/r/SplitText-TS-TW     # jsrepo
# or open the component's Code tab on reactbits.dev, pick TS + CSS/TW, copy-paste the .tsx (+ .css) files
```
`@react-bits` registry must be in `components.json` for the shadcn command: `"registries": { "@react-bits": "https://reactbits.dev/r/{name}.json" }` (README: "add the @react-bits registry to components.json"). Files land under e.g. `src/components/SplitText/SplitText.tsx` (registry path `SplitText/SplitText.tsx`); dependencies (gsap, @gsap/react, motion) are added by the CLI or install manually. Use in Astro with an island directive: `<SplitText client:visible text="..." />` (props are serializable only; no function props from .astro). If you choose `-CSS` flavor, no Tailwind needed. After install: swap hard-coded easings/colors to your tokens, wrap motion in reduced-motion gate, verify gzip impact.

---------------------------------------------------------------------------------------------------
## 7. Lottie
Recommendation for a small inline icon animation (success check, brand mark, one explanatory mechanism): [CPD][DOTL]
- Default answer: don't use Lottie. For a tiny icon, an inline SVG + CSS/WAAPI animation (stroke-dashoffset draw, 200-300ms) is smaller, SSR-able, and respects reduced motion for free. Use Lottie only when a designer hands you a real vector animation that explains/identifies something. Never as decoration, never stock.
- If you do: prefer `.lottie` (dotLottie, zip-compressed, typically much smaller than JSON) with `@lottiefiles/dotlottie-web` (0.83.2, MIT; canvas renderer, WASM core; `@lottiefiles/dotlottie-react` 0.22.3 wraps it, peer react 17-19). Use `lottie-web` 5.13.0 (SVG/canvas, JSON) only for plain JSON or when you cannot afford WASM.
- Size reality (measured gzip from unpkg, 2026-11): dotlottie-web JS ~31KB + WASM ~490KB gz (fetched at runtime, default from jsdelivr/unpkg CDN: set `DotLottie.setWasmUrl('/dotlottie-player.wasm')` to self-host/CSP-safe; package exports `./dotlottie-player.wasm`) vs lottie-web `lottie_light` ~47KB gz / full `lottie.min` ~77KB gz. So for ONE small icon, lottie_light is lighter than the dotLottie WASM; dotLottie wins for several animations, small `.lottie` files, and rendering perf. Lazy-load either way.
- Setup (React island, lazy, in-view, reduced-motion still frame):
```tsx
import { useEffect, useRef } from 'react';
export default function CheckLottie({ src }: { src: string }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    let player: import('@lottiefiles/dotlottie-web').DotLottie | undefined;
    const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
    (async () => {
      const { DotLottie } = await import('@lottiefiles/dotlottie-web');   // lazy chunk
      DotLottie.setWasmUrl('/dotlottie-player.wasm');                        // self-host
      player = new DotLottie({ canvas: canvas.current!, src, autoplay: !reduce, loop: false,
        renderConfig: { autoResize: true, freezeOnOffscreen: true } });     // freezeOnOffscreen defaults true
      if (reduce) player.addEventListener('load', () => player!.setFrame(player!.totalFrames - 1)); // final still frame
    })();
    return () => player?.destroy();                                         // frees WASM memory
  }, [src]);
  return <canvas ref={canvas} width={96} height={96} aria-hidden="true" style={{ width: 48, height: 48 }} />;
}
// <CheckLottie client:visible src="/check.lottie" />
```
(Check the exact `setFrame`/`totalFrames` API at install; reserve the box size to avoid CLS; loop only loaders; `aria-hidden` when decorative, text alternative when it carries meaning; check each asset's licence on LottieFiles.)

---------------------------------------------------------------------------------------------------
## 8. Current versions (npm registry `latest`, queried 2026-11-28)
| Package | Version | License |
|---|---|---|
| astro | 7.4.13 | MIT |
| @astrojs/react | 7.1.9 | MIT |
| react / react-dom | 19.3.1 | MIT |
| gsap | 3.15.1 | GSAP Standard "no charge" license (free; includes ScrollTrigger, SplitText, etc.) |
| @gsap/react | 2.1.2 | GSAP Standard license (see gsap.com/standard-license) |
| lenis | 1.3.29 | MIT |
| @lottiefiles/dotlottie-web | 0.83.2 | MIT |
| @lottiefiles/dotlottie-react | 0.22.3 | MIT |
| lottie-web | 5.13.0 | MIT |
| tailwindcss | 4.3.5 | MIT |
| @tailwindcss/vite | 4.3.5 | MIT |
| React Bits | n/a (copy-in) | MIT + Commons Clause |
Notes: GSAP license legal text permits any website/app use; prohibited use = tools that let users build visual animations without code that compete with Webflow. The page's plain-English summary also mentions "end users not charged a fee" (that line is in an HTML comment; legal text above does not contain that restriction): fine for a free CLI marketing site; recheck if the site ever gates paid content behind GSAP-driven UI. GSAP gzip: core ~28KB, ScrollTrigger ~18KB, SplitText ~4KB; lenis ~6KB gz. Astro 7 / React 19.3: pin versions; confirm `@astrojs/react` peer ranges at install.

---------------------------------------------------------------------------------------------------
## 9. If you only remember 15 rules
1. Static first: the page is complete, readable and navigable with JS off and motion off; default DOM state is the final visible state. [CPD][IMP]
2. No reveal-on-scroll, no parallax, no count-ups, no scroll-jacking, no pinned horizontal scroll; at most ONE authored motion moment on the landing page; docs have none. [CPD][IMP]
3. Show the product: real CLI output, real rule IDs, real exit codes in a real-looking terminal/diff. Never invented stats, logos, testimonials. [CPD]
4. One restrained palette: neutrals + one accent on <10% of a view; measured contrast 4.5:1 (3:1 for large text, borders, focus rings); no gradients-as-decoration, no cream, no purple. [IMP][CPD]
5. One non-reflex typeface (+ mono), display <= 96px, tracking >= -0.02em, 60-75ch measure, tabular-nums, balance/pretty wrapping. [IMP][JK][CPD]
6. A real grid and a spacing scale (4...128); space groups before boxes; cards only for clickable objects; never nested; radius <= 16px; never border + big soft shadow. [CPD][IMP]
7. Banned: eyebrow above every heading, 01/02/03 scaffolding, gradient text, glass cards, side-stripe borders, hero-metric rows, identical icon-card grids, emoji icons. [IMP]
8. Motion budget: hover 200ms ease single property; press 100-160ms scale 0.96-0.97; menus 150-250ms `cubic-bezier(0.23,1,0.32,1)`; dialogs 240-450ms `cubic-bezier(0.32,0.72,0,1)`; exits ~2/3 of enters; ease-out only; no bounce. [EMIL][JK][CPD]
9. Animate only transform/opacity/clip-path/filter; name transition properties (never `all`); transitions over keyframes for interactive state. [EMIL][JK]
10. Never animate keyboard-triggered or high-frequency actions; hover only inside `(hover:hover) and (pointer:fine)`. [EMIL][CPD]
11. Reduced motion is designed: wrap movement in `no-preference` / `gsap.matchMedia()`; opacity/color survive; Lenis `respectReducedMotion` stays on. [CPD][LENIS][JK]
12. Native scroll by default; Lenis only if justified, `lerp` ~0.4 not 0.1, `anchors:true`, `data-lenis-prevent` on nested scrollers, single shared loop with GSAP (`lenis.on('scroll', ScrollTrigger.update)` + `gsap.ticker.add` + `lagSmoothing(0)`). [CPD][LENIS]
13. GSAP only where CSS can't: use `useGSAP` with `scope`, `matchMedia`, revert on cleanup; Lottie only for real designer assets (else inline SVG); React Bits at most one or two restrained components, restyled to tokens. [GSAP][CPD][RB]
14. Interaction polish: 2px focus ring at 3:1, 44px targets, copy button with icon cross-fade + `role=status`, keyboard-complete tabs, `overscroll-behavior: contain`, 16px mobile inputs, theme-switch transition suppression. [CPD][JK][EMIL]
15. React islands stay small: `client:visible` by default, effects only for external sync with cleanup, no state-per-frame, stable keys/context values, no nested components; verify at 375/768/1440, scroll test, keyboard walk, reduced motion, JS off - report anything not verified. [REACT][CPD]
