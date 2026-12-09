import QtQuick
import QtQuick.Controls
import "."

// Text field on the app palette. The Basic style ships a light field, which
// looks wrong inside a dark panel, so the colours are set here once.
TextField {
    id: field
    color: Theme.text
    placeholderTextColor: Theme.faint
    selectionColor: Theme.accent
    selectedTextColor: "#ffffff"
    font.pixelSize: Theme.fontBody
    leftPadding: 10
    rightPadding: 10
    implicitHeight: 36
    background: Rectangle {
        radius: Theme.radius
        color: Theme.surfaceAlt
        border.width: 1
        border.color: field.activeFocus ? Theme.accent : Theme.borderStrong
    }
}
