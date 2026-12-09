import QtQuick
import QtQuick.Controls
import "."

CheckBox {
    id: control
    spacing: 8
    font.pixelSize: Theme.fontBody

    indicator: Rectangle {
        x: control.leftPadding
        y: (control.height - height) / 2
        implicitWidth: 18
        implicitHeight: 18
        radius: 6
        color: control.checked ? Theme.accentFill : Theme.surfaceAlt
        border.width: 1
        border.color: control.checked ? Theme.accentFill : Theme.border

        // A drawn tick, not a glyph: at 18px the text checkmark rasterised
        // into something that read like an exclamation mark.
        Item {
            anchors.centerIn: parent
            width: 12
            height: 12
            visible: control.checked
            Rectangle {
                width: 5.7
                height: 2
                radius: 1
                x: -0.8
                y: 7
                rotation: 45
                color: Theme.onBrand
            }
            Rectangle {
                width: 11.3
                height: 2
                radius: 1
                x: 2.4
                y: 5
                rotation: -45
                color: Theme.onBrand
            }
        }
    }

    contentItem: Label {
        text: control.text
        color: Theme.text
        font.pixelSize: Theme.fontBody
        leftPadding: control.indicator.width + control.spacing
        verticalAlignment: Text.AlignVCenter
    }
}
