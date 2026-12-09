import QtQuick
import QtQuick.Controls
import "."

SpinBox {
    id: control
    implicitHeight: 34
    editable: true

    contentItem: TextInput {
        text: control.textFromValue(control.value, control.locale)
        color: Theme.text
        font.pixelSize: Theme.fontBody
        leftPadding: 10
        rightPadding: 20
        verticalAlignment: TextInput.AlignVCenter
        readOnly: !control.editable
        validator: control.validator
        inputMethodHints: Qt.ImhFormattedNumbersOnly
        onEditingFinished: control.value = control.valueFromText(text, control.locale)
    }

    up.indicator: Item {
        x: control.width - 18
        height: control.height / 2
        width: 16
        Label {
            anchors.centerIn: parent
            text: "▴"
            color: Theme.muted
            font.pixelSize: 8
        }
    }

    down.indicator: Item {
        x: control.width - 18
        y: control.height / 2
        height: control.height / 2
        width: 16
        Label {
            anchors.centerIn: parent
            text: "▾"
            color: Theme.muted
            font.pixelSize: 8
        }
    }

    background: Rectangle {
        radius: Theme.radiusSmall
        color: Theme.surfaceAlt
        border.width: 1
        border.color: control.activeFocus ? Theme.accent : Theme.borderStrong
    }
}
