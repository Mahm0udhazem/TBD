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
        radius: 5
        color: control.checked ? Theme.accent : Theme.surfaceAlt
        border.width: 1
        border.color: control.checked ? Theme.accent : Theme.border

        Label {
            anchors.centerIn: parent
            visible: control.checked
            text: "✓"
            color: "#ffffff"
            font.pixelSize: 11
            font.bold: true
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
