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
            Label { text: bridge.strings.logs_title || "Event logs"; color: Theme.text; font.pixelSize: 14; font.bold: true; Layout.fillWidth: true }
            Button { text: bridge.strings.btn_clear_logs || "Clear"; onClicked: bridge.clearLogs(); background: Rectangle { radius: 8; color: Theme.surfaceAlt } }
        }
        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            radius: Theme.radius
            color: Theme.bg
            border.color: Theme.border
            ListView {
                anchors.fill: parent
                anchors.margins: 10
                clip: true
                model: bridge.logs
                delegate: Label {
                    width: ListView.view.width
                    text: modelData
                    color: Theme.green
                    font.family: "Consolas"
                    font.pixelSize: 11
                    wrapMode: Text.WordWrap
                    padding: 2
                }
            }
        }
    }
}
