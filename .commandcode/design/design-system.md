# Wolf Hunter design system

Extracted from the built interface in `web/src/app/globals.css`. Every token below is a
real CSS custom property consumed by components.

## Register

Product. Operator console for autonomous penetration-testing runs: task monitoring,
finding triage, graph inspection and traffic review. Calm, dense, keyboard-friendly.

## Color system

Dark theme only. Warm charcoal neutrals (hue tinted toward the ember accent) with one
accent doing the work; semantic tones are reserved for state. All tokens live in
`:root` in `web/src/app/globals.css`.

| Token | Value | Role |
| --- | --- | --- |
| `--bg` | `#12110f` | Page background |
| `--bg-raised` | `#191714` | Sidebar, panels, tables |
| `--bg-panel` | `#1d1a16` | Panel headers, table headers |
| `--bg-input` | `#151310` | Input and textarea wells |
| `--bg-hover` | `#24201b` | Row hover, active nav, skeletons |
| `--border` | `#2e2a24` | Hairline dividers |
| `--border-strong` | `#4a4337` | Secondary controls, emphasis borders |
| `--text` | `#f2ede4` | Primary text |
| `--text-muted` | `#d2c9b9` | Body secondary text |
| `--text-faint` | `#bdb4a4` | Labels, metadata (APCA-checked) |
| `--accent` | `#e7a855` | Ember: primary action, active tab, focus ring |
| `--accent-hover` | `#f3b96c` | Primary hover |
| `--accent-ink` | `#1a1205` | Text on accent |
| `--ok` | `#8fbe93` | Done, proven, fact |
| `--info` | `#8fb0c4` | Running, active, goal, intent |
| `--warn` | `#e0c879` | Pending, paused, timeout, hint |
| `--danger` | `#f5ab99` | Failed, critical findings, cancel |
| `--tone-ok-bg` | `rgba(143, 190, 147, 0.12)` | Badge/alert surface |
| `--tone-info-bg` | `rgba(143, 176, 196, 0.12)` | Badge surface |
| `--tone-warn-bg` | `rgba(224, 200, 121, 0.12)` | Badge surface |
| `--tone-danger-bg` | `rgba(240, 154, 134, 0.12)` | Badge, alert, error surface |
| `--tone-neutral-bg` | `rgba(182, 173, 157, 0.08)` | Neutral badge surface |

State is never carried by color alone: status and severity badges always show text
(and a dot shape on status badges).

## Typography

- Body: `--font-sans` — system stack (`-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif`).
- Data: `--font-mono` — `ui-monospace, "SFMono-Regular", Menlo, Consolas, "Liberation Mono", monospace` for IDs, URLs, headers, bodies, tokens.

Scale in use (raw values, see note):

| Role | Size / weight | Where |
| --- | --- | --- |
| Page title | 24px / 650 | `h1` |
| Metric value | 22px / 650, tabular | `.metric dd` |
| Section heading | 16px / 650 | `.section > h2` |
| Panel heading | 14px / 650 | `.panel-head h2/h3` |
| Row/finding title | 13–14px / 600–650 | `.row-title`, `.finding-title` |
| Body | 14px / 400, line-height 1.5 | `body` |
| Secondary | 13px / 400 | `.page-sub`, `.row-desc`, form labels |
| Meta / captions | 12px | table headers, badges, hints |
| Micro | 11–11.5px | sidebar sub, mono IDs, code |

**Not yet tokenized:** font sizes, weights, and line-heights are raw literals in
`globals.css`; they are documented here for a later typography token pass.

## Spacing scale

Base unit 4px; all layout spacing uses these tokens:

| Token | Value |
| --- | --- |
| `--space-1` | 4px |
| `--space-2` | 8px |
| `--space-3` | 12px |
| `--space-4` | 16px |
| `--space-6` | 24px |
| `--space-9` | 36px |

Layout constants: `--sidebar-width: 224px`; main column max-width 1180px; body measure
capped at 64–78ch for prose.

## Component tokens

| Token | Value | Role |
| --- | --- | --- |
| `--radius-control` | 4px | Buttons, inputs, nav rows, code blocks |
| `--radius-panel` | 8px | Panels, tables, split view, empty states |
| `--radius-badge` | 3px | Status and severity badges |

- **Elevation:** none. Depth comes from 1px borders and surface contrast.
- **Focus ring:** `:focus-visible` → `2px dashed var(--accent)` with `2px` offset, global.
- **Icons:** 16px stroke set, 1.6 stroke width, currentColor, `aria-hidden`.
- **Hit targets:** 34px minimum control height; 44px minimum on coarse pointers.
- **Mobile:** sidebar collapses to a top bar at 900px; forms and activity rows stack at
  640px; inputs become 16px on small screens to avoid iOS zoom.
- **Reduced motion:** all animation/transition durations collapse under
  `prefers-reduced-motion: reduce`.

## Button system

| Variant | Spec |
| --- | --- |
| Primary `.btn-primary` | `--accent` fill, `--accent-ink` text, 13px/600, 4px radius, 34px min height; hover `--accent-hover` |
| Secondary `.btn-secondary` | transparent, 1px `--border-strong`, `--text`; hover `--bg-hover` |
| Danger `.btn-danger` | transparent, 1px danger border, `--danger` text; hover `--tone-danger-bg` |
| Quiet `.btn-quiet` | text only, `--text-muted`; hover `--bg-hover` + `--text` |

All buttons use sentence-case verbs ("Start task", "Pause", "Cancel task"), show
disabled at 0.55 opacity, and carry a busy label while a request is in flight.

## Motion

- Color/background/border transitions: `0.15s ease-out`.
- Loading skeleton pulse: `1.4s ease-in-out infinite`.
- No entrance animations, no scroll reveals, no layout-property animation.

## Anti-references

Must not look or feel like: purple-to-blue gradients, glassmorphism, neon/cyber glows,
pill-shaped everything, nested cards, uniform icon tiles, floating stat cards, emoji in
UI copy, uppercase section eyebrow labels, marketing hero composition, hacker-terminal
monospace body text. Monospace is reserved for data (IDs, URLs, headers, tokens).
