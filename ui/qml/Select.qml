import QtQuick
import QtQuick.Controls
import "."

ComboBox {
    id: control
    font.pixelSize: Theme.fontBody
    implicitHeight: 34

    contentItem: Label {
        leftPadding: 10
        rightPadding: 24
        text: control.displayText
        color: control.enabled ? Theme.text : Theme.faint
        font.pixelSize: Theme.fontBody
        verticalAlignment: Text.AlignVCenter
        elide: Text.ElideRight
    }

    indicator: Label {
        x: control.width - 18
        y: (control.height - 12) / 2
        text: "▾"
        color: Theme.muted
        font.pixelSize: 10
    }

    background: Rectangle {
        radius: Theme.radiusSmall
        color: Theme.surfaceAlt
        border.width: 1
        border.color: control.activeFocus ? Theme.accent : Theme.borderStrong
    }

    delegate: ItemDelegate {
        id: entry
        width: control.width
        implicitHeight: 30
        highlighted: control.highlightedIndex === index
        background: Rectangle {
            radius: 6
            color: entry.highlighted ? Theme.surfaceAlt : "transparent"
        }
        contentItem: Label {
            leftPadding: 8
            text: modelData !== undefined ? modelData : ""
            color: Theme.text
            font.pixelSize: Theme.fontSmall
            verticalAlignment: Text.AlignVCenter
            elide: Text.ElideRight
        }
    }

    popup: Popup {
        y: control.height + 4
        width: control.width
        implicitHeight: Math.min(contentItem.implicitHeight + 8, 260)
        padding: 4
        contentItem: ListView {
            clip: true
            implicitHeight: contentHeight
            model: control.popup.visible ? control.delegateModel : null
            currentIndex: control.highlightedIndex
            boundsBehavior: Flickable.StopAtBounds
        }
        background: Rectangle {
            radius: Theme.radiusSmall
            color: Theme.surface
            border.width: 1
            border.color: Theme.border
        }
    }
}
