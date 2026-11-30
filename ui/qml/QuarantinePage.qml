import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

Item {
    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.pad
        spacing: 12
        RowLayout {
            Layout.fillWidth: true
            Label { text: bridge.strings.quarantine_title || "Quarantine vault"; color: Theme.text; font.pixelSize: 14; font.bold: true; Layout.fillWidth: true }
            Button { text: bridge.strings.btn_refresh_vault || "Refresh"; onClicked: bridge.refreshQuarantine(); background: Rectangle { radius: 8; color: Theme.accentDark } }
        }
        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            radius: Theme.radius
            color: Theme.surface
            border.color: Theme.border
            ListView {
                anchors.fill: parent
                anchors.margins: 10
                clip: true
                model: bridge.quarantineItems
                delegate: Rectangle {
                    width: ListView.view.width
                    height: 66
                    color: "transparent"
                    RowLayout {
                        anchors.fill: parent
                        anchors.margins: 8
                        ColumnLayout {
                            Layout.fillWidth: true
                            Label { text: modelData.filename; color: Theme.text; font.pixelSize: 12; font.bold: true }
                            Label { text: modelData.threat_name + "  |  " + modelData.timestamp; color: Theme.muted; font.pixelSize: 10; elide: Text.ElideRight; Layout.fillWidth: true }
                        }
                        Button {
                            text: "Restore"
                            onClicked: bridge.restoreFile(modelData.id)
                            background: Rectangle { radius: 8; color: "#2b8a3e" }
                        }
                        Button {
                            text: "Delete"
                            onClicked: bridge.deleteFile(modelData.id)
                            background: Rectangle { radius: 8; color: Theme.red }
                        }
                    }
                }
            }
        }
    }
}
