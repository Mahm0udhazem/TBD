import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

Switch {
    id: control
    implicitWidth: 40
    implicitHeight: 24
    leftPadding: 0
    rightPadding: 0
    Layout.preferredWidth: 40
    Layout.maximumWidth: 40
    Layout.alignment: Qt.AlignVCenter

    indicator: Rectangle {
        x: 0
        y: (control.height - height) / 2
        implicitWidth: 40
        implicitHeight: 22
        radius: 11
        color: control.checked ? Theme.switchOn : Theme.surfaceAlt
        border.width: 1
        border.color: control.checked ? Theme.switchOn : Theme.border

        Rectangle {
            x: control.checked ? parent.width - width - 3 : 3
            y: 3
            width: 16
            height: 16
            radius: 8
            color: control.checked ? "#ffffff" : Theme.faint
            Behavior on x { NumberAnimation { duration: 110 } }
        }
    }

    contentItem: Item { implicitWidth: 0; implicitHeight: 0 }
}
