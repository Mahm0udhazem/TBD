pragma Singleton
import QtQuick

QtObject {
    // Two palettes, one interface. Values are plain colours so the Basic
    // controls style can be restyled without loading an effects stack.
    readonly property bool dark: bridge ? bridge.dark : true

    readonly property color bg: dark ? "#0b0e14" : "#f4f6f9"
    readonly property color surface: dark ? "#121722" : "#ffffff"
    readonly property color surfaceAlt: dark ? "#1a2030" : "#eef1f6"
    readonly property color border: dark ? "#212a38" : "#dbe1ea"
    readonly property color text: dark ? "#e8ecf1" : "#161b23"
    readonly property color muted: dark ? "#8a94a6" : "#5c6677"
    readonly property color faint: dark ? "#5c6677" : "#8b95a5"

    readonly property color accent: dark ? "#4c8dff" : "#1f6feb"
    readonly property color accentSoft: dark ? "#1b2b4a" : "#e3ecff"
    readonly property color green: dark ? "#3fb950" : "#1f883d"
    readonly property color greenSoft: dark ? "#13301c" : "#e6f6ea"
    readonly property color amber: dark ? "#d29922" : "#9a6700"
    readonly property color amberSoft: dark ? "#33260b" : "#fdf3d6"
    readonly property color red: dark ? "#f85149" : "#cf222e"
    readonly property color redSoft: dark ? "#3a1517" : "#ffe9ea"

    readonly property int radius: 12
    readonly property int radiusSmall: 8
    readonly property int pad: 20
    readonly property int gap: 14
    readonly property int narrowBreakpoint: 900
    readonly property int tinyBreakpoint: 520

    readonly property int fontSmall: 11
    readonly property int fontBody: 13
    readonly property int fontTitle: 15
    readonly property int fontHero: 22
}
