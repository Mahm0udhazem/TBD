# TBD interface

The mark is two solid blocks, an amber crossbar over an ice stem, on the dark
tile. The interface takes three things from it and nothing else: the tile
colour is the app background, amber is the only saturated colour and it always
means attention, and ice is the ink. Every value below lives in
`ui/qml/Theme.qml`; the screens read tokens, never hex.

## Colour

| token | dark | light | where |
| --- | --- | --- | --- |
| `bg` | `#0b0e14` | `#f4f6f9` | window, page background |
| `surface` | `#10151d` | `#ffffff` | cards, header, sidebar |
| `surfaceAlt` | `#161d28` | `#eef1f6` | rows, secondary buttons, inputs |
| `surfaceHi` | `#1b2431` | `#e4e9f0` | hover on a row or a secondary button |
| `border` | `#1e2836` | `#dce2ea` | every hairline |
| `borderStrong` | `#2c3849` | `#c6cfdb` | hover border, dividers that must read |
| `text` | `#e9eff9` | `#101720` | body and titles |
| `muted` | `#93a0b4` | `#5a6577` | secondary text, labels |
| `faint` | `#64708a` | `#8a94a6` | section labels, version, hints |
| `accent` | `#f5b301` | `#a96f00` | amber as text, border or icon |
| `accentFill` | `#f5b301` | `#f5b301` | amber as a fill: primary button, switch on |
| `accentSoft` | `#2a2007` | `#fdf3d6` | selection tint, amber badge |
| `accentLine` | `#5c4608` | `#f0dca6` | border on an amber tint |
| `green` / `greenSoft` | `#3fb950` / `#122a18` | `#1f883d` / `#e6f6ea` | protected, enabled, clean |
| `amber` / `amberSoft` | `#f5b301` / `#2a2007` | `#9a6700` / `#fdf3d6` | attention, not yet decided |
| `red` / `redSoft` | `#f85149` / `#361315` | `#cf222e` / `#ffe9ea` | a real threat, a destructive action |
| `info` / `infoSoft` | `#4c8dff` / `#16233a` | `#1f6feb` / `#e3ecff` | information and links, never state |

Rules that keep it calm:

- One amber region per screen. A filled amber button and a filled amber switch
  in the same view are already two.
- Amber text or tint means "look here". Red is reserved for a threat or an
  action that destroys something. Green only ever means protected or enabled.
  Links are `accent` too: one brand colour beats a second one nobody asked for.
  `info` blue exists for a tone that has to read as neither brand nor alarm,
  and no screen uses it yet.
- `accentFill` is the same amber in both themes because it is a fill; `accent`
  darkens in light so amber words keep contrast on white.
- No shadows. On `#0b0e14` they read as dirt. Separation comes from one
  hairline plus a surface step.

## Type

System UI family, no italics, no weights under regular.

| token | px | use |
| --- | --- | --- |
| `fontMicro` | 10 | sidebar section labels, letterSpacing 0.8 |
| `fontSmall` | 11 | pills, row detail, hints |
| `fontMeta` | 12 | card subtitle, stat label |
| `fontBody` | 13 | default body |
| `fontTitle` | 15 | card title, bold |
| `fontPage` | 20 | page heading, bold |
| `fontHero` | 28 | stat value, the page verdict |

## Space

A 4px base: 4, 8, 12, 16 (`padTight`), 24 (`pad`), 32. Cards pad 24, tight
cards and stats pad 16, 16 between cards, 12 inside a card stack. A row is
never shorter than 44.

## Shape

`radiusSmall` 6, `radius` 10 for inputs, buttons and rows, `radiusCard` 14 for
cards and panels. One hairline on every surface edge, 1px.

## Components

**Card.** `surface`, `radiusCard`, hairline border. Optional 3x16 amber bar
before the title. Title 15 bold, subtitle 12 muted, body 13. Cards are not
clickable, so they have no hover state.

**Button, primary.** `accentFill` fill, `onBrand` ink, radius 10, height 36,
16 horizontal padding. Hover raises to `#ffc21f`, pressed dims 88%, disabled
is `surfaceAlt` with `faint` ink. One per view.

**Button, secondary.** `surfaceAlt` fill, hairline, `text` ink; hover moves the
border to `borderStrong` and the fill to `surfaceHi`.

**Button, destructive.** `redSoft` fill, `red` ink, `red` border at 35%. Never
filled solid red: the confirm step is where solid red belongs.

**Badge.** Height 24, 20 when small, radius height/2, tone tint fill, tone ink,
tone border at 35%. Tones: `neutral`, `ok`, `warn`, `bad`, `accent`.

**Row.** Minimum 44 high, `surfaceAlt`, radius 10, 8px status dot, 13 bold
title, 11 muted detail, trailing control or action. Hover `surfaceHi`.

**Empty state.** Centred, 24px `faint` glyph, one 13px `muted` line, and one
action when there is a real one. Never an empty card with a title only.

**Focus.** 1px `accent` border on the control. Keyboard only.

**Switch.** Track 40x22, on is `accentFill` with an `onBrand` knob, off is
`surfaceAlt` with a `muted` knob.

## Density

These screens are read while something is wrong. Verdict first, numbers
second, prose third. One verdict per page, one primary action per page. No
motion except the toast and the busy spinner; nothing animates that the user
did not just touch.

## Dark and light

Both are first-class. Dark is the default because the window sits next to a
terminal. Light is chosen for contrast on white, not derived by inverting dark.

## Amber in light, decided

Amber text only ever appears as a label on an amber tint, as a badge, or as a
border. It is never body copy. Body copy is `text` or `muted`, at every size.

In light that means `accent` is `#a96f00`, which is amber dark enough to be
read at 11-13px on white, and it is only used for those labels and borders.
Fills keep `#f5b301` with `onBrand` ink on top, so a filled amber control looks
identical in both themes. If a piece of text needs amber to be noticed and it
is not a label on a tint, the element is wrong, not the colour.

## Right to left

- The window sets `LayoutMirroring` from `bridge.isRTL`, so the sidebar moves
  to the right, cards and rows mirror, and the switch sits on the trailing
  edge without any per-screen work.
- Numbers, ports, paths, hashes and shell commands stay LTR inside an RTL
  frame. They are never mirrored or reversed.
- Arabic takes one extra pixel on every type step below the page heading. The
  theme does that itself when `rtl` is true, so a screen never hardcodes it.
- A sentence in a label that fills its row must set `horizontalAlignment`
  explicitly, even to `Text.AlignLeft`. Left unset, Qt leaves the text on the
  physical left in Arabic; set, the value is mirrored for you, so one plain
  `Text.AlignLeft` is correct in both directions. Log lines are where this
  shows.

## The components, as they exist in `ui/qml`

| file | what it is |
| --- | --- |
| `Btn.qml` | the only button: `primary`, `secondary`, `quiet`, `danger`, `small` |
| `PageHeader.qml` | page title, one subtitle, actions on the far end |
| `Card.qml` | surface, hairline, optional 3x16 amber bar, title and subtitle |
| `Stat.qml` | one 28px number with a 12px label and an optional hint |
| `Pill.qml` | badge, tones `neutral`, `strong`, `ok`, `warn`, `bad`, `accent` |
| `Empty.qml` | glyph, title, one line, optional action |
| `Divider.qml` | the one hairline separator |
| `Field.qml`, `Select.qml`, `NumberBox.qml` | inputs, 36 high, `borderStrong` at rest |
| `Check.qml`, `Toggle.qml` | selection and switch, drawn rather than glyph-based |

## What each screen settled on

- **Overview.** Verdict first at 28px with the shield glyph, then four
  counters, then the shields list, host load and the response card. The
  destructive action appears once, in the response card; the verdict row no
  longer repeats it.
- **Network.** Firewall state and one destructive action, then the rule list,
  then the add-rule form. A rule's action is a `strong` badge, not a red one:
  a block rule is the product working, not a threat. Delete is quiet until the
  confirm dialog.
- **Scanner.** Page heading, one card for the file row and the three actions,
  then verdict and findings side by side with real empty states.
- **Processes.** Dense table, one quiet action pair per row. A process table is
  read in bulk, so the rows stay 30px and the actions stop competing.
- **Activity.** Filter and two actions in the header, one row per event with
  the time in tabular position, a tone tag, and the message filling the row.
- **Quarantine.** Empty state with a mark and a title; rows carry file, threat,
  original path, time and size, with restore as `secondary` and delete as
  `danger`.
- **Settings.** One `Save` primary per page, reset as quiet text, and a hairline
  under every option row so a long card reads as a list.
- **About and onboarding.** The mark rather than the wordmark in a system font;
  one filled primary action at the end.
