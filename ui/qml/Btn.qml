import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

// The one button. Hand-styled Buttons had drifted: some amber, some the raw
// Basic grey slab, four different radii. Anything that acts is this, with a
// variant, and a page overrides only what genuinely differs.
Button {
    id: btn
    property string variant: "secondary"   // primary | secondary | quiet | danger
    property bool small: false

    implicitHeight: small ? 30 : 36
    leftPadding: small ? 10 : 14
    rightPadding: small ? 10 : 14
    font.pixelSize: small ? Theme.fontSmall : Theme.fontBody
    hoverEnabled: true

    readonly property var styles: ({
        primary:   [Theme.accentFill, "#ffc21f", Theme.onBrand, "transparent"],
        secondary: [Theme.surfaceAlt, Theme.surfaceHi, Theme.text, Theme.borderStrong],
        quiet:     ["transparent", Theme.surfaceAlt, Theme.muted, "transparent"],
        danger:    [Theme.redSoft, Qt.rgba(Theme.red.r, Theme.red.g, Theme.red.b, 0.18), Theme.red,
                    Qt.rgba(Theme.red.r, Theme.red.g, Theme.red.b, 0.35)]
    })

    readonly property var style: styles[variant] || styles.secondary

    background: Rectangle {
        radius: Theme.radius
        color: btn.down ? Qt.darker(btn.style[0], 1.15) : (btn.hovered && btn.enabled ? btn.style[1] : btn.style[0])
        border.width: btn.style[3] === "transparent" ? 0 : 1
        border.color: btn.style[3]
        opacity: btn.enabled ? 1 : 0.45
        Behavior on color { ColorAnimation { duration: 90 } }
    }

    contentItem: Label {
        text: btn.text
        color: btn.style[2]
        font.pixelSize: btn.font.pixelSize
        font.bold: btn.variant === "primary" || btn.variant === "danger"
        horizontalAlignment: Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
        elide: Text.ElideRight
    }
}
