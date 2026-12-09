pragma Singleton
import QtQuick

QtObject {
    // Two palettes, one interface. Values are plain colours so the Basic
    // controls style can be restyled without loading an effects stack.
    // The system behind these tokens is docs/design.md; keep them in step.
    readonly property bool dark: bridge ? bridge.dark : true

    // ---- surfaces --------------------------------------------------------
    readonly property color bg: dark ? "#0b0e14" : "#f4f6f9"
    readonly property color surface: dark ? "#10151d" : "#ffffff"
    readonly property color surfaceAlt: dark ? "#161d28" : "#eef1f6"
    readonly property color surfaceHi: dark ? "#1b2431" : "#e4e9f0"
    readonly property color border: dark ? "#1e2836" : "#dce2ea"
    readonly property color borderStrong: dark ? "#2c3849" : "#c6cfdb"

    // ---- ink -------------------------------------------------------------
    readonly property color text: dark ? "#e9eff9" : "#101720"
    readonly property color muted: dark ? "#93a0b4" : "#5a6577"
    readonly property color faint: dark ? "#64708a" : "#8a94a6"
    readonly property color onBrand: "#0b0e14"

    // ---- brand -----------------------------------------------------------
    // Amber is the brand and it is also the product's word for "look here".
    // Filled amber is the primary action, tinted amber is selection.
    readonly property color accent: dark ? "#f5b301" : "#a96f00"
    readonly property color accentSoft: dark ? "#2a2007" : "#fdf3d6"
    readonly property color accentLine: dark ? "#5c4608" : "#f0dca6"
    // Fills stay the brand amber in both themes; the text token above darkens
    // in light so amber words keep their contrast on white.
    readonly property color accentFill: "#f5b301"
    // A switch in the on state is a state, not a call to action, so it carries
    // a deeper amber than the primary button.
    readonly property color switchOn: dark ? "#c99200" : "#e5a700"

    // ---- status ----------------------------------------------------------
    readonly property color green: dark ? "#3fb950" : "#1f883d"
    readonly property color greenSoft: dark ? "#122a18" : "#e6f6ea"
    readonly property color amber: dark ? "#f5b301" : "#9a6700"
    readonly property color amberSoft: dark ? "#2a2007" : "#fdf3d6"
    readonly property color red: dark ? "#f85149" : "#cf222e"
    readonly property color redSoft: dark ? "#361315" : "#ffe9ea"
    readonly property color info: dark ? "#4c8dff" : "#1f6feb"
    readonly property color infoSoft: dark ? "#16233a" : "#e3ecff"

    // ---- shape -----------------------------------------------------------
    readonly property int radiusSmall: 6
    readonly property int radius: 10
    readonly property int radiusCard: 14
    readonly property int pad: 24
    readonly property int padTight: 16
    readonly property int gap: 16
    readonly property int hairline: 1
    readonly property int narrowBreakpoint: 900
    readonly property int tinyBreakpoint: 520

    // ---- type ------------------------------------------------------------
    // Arabic sits lower than Latin at the same pixel size, so the RTL build
    // takes one extra pixel on every step below the page heading.
    readonly property bool rtl: bridge ? bridge.isRTL : false
    readonly property int fontMicro: rtl ? 11 : 10
    readonly property int fontSmall: rtl ? 12 : 11
    readonly property int fontMeta: rtl ? 13 : 12
    readonly property int fontBody: rtl ? 14 : 13
    readonly property int fontTitle: rtl ? 16 : 15
    readonly property int fontPage: 20
    readonly property int fontHero: 28
}
