import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

// A panel with an optional title and one line of explanation.
Rectangle {
    id: card
    property string title: ""
    property string subtitle: ""
    property string accent: ""
    default property alias content: body.data

    color: Theme.surface
    radius: Theme.radiusCard
    border.color: Theme.border
    border.width: 1
    implicitHeight: layout.implicitHeight + Theme.pad * 2

    ColumnLayout {
        id: layout
        anchors.fill: parent
        anchors.margins: Theme.pad
        spacing: Theme.gap

        ColumnLayout {
            visible: card.title !== ""
            Layout.fillWidth: true
            spacing: 2
            RowLayout {
                Layout.fillWidth: true
                spacing: 8
                Rectangle {
                    visible: card.accent !== ""
                    width: 3
                    height: 16
                    radius: 2
                    color: card.accent
                }
                Label {
                    text: card.title
                    color: Theme.text
                    font.pixelSize: Theme.fontTitle
                    font.bold: true
                    Layout.fillWidth: true
                    elide: Text.ElideRight
                }
            }
            Label {
                visible: card.subtitle !== ""
                text: card.subtitle
                color: Theme.muted
                font.pixelSize: Theme.fontSmall
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
        }

        ColumnLayout {
            id: body
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 10
        }
    }
}
