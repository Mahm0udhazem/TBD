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
            Label { text: bridge.strings.proc_title || "Running processes"; color: Theme.text; font.pixelSize: 14; font.bold: true; Layout.fillWidth: true }
            Button { text: bridge.strings.btn_refresh_proc || "Refresh"; onClicked: bridge.refreshProcesses(); background: Rectangle { radius: 8; color: Theme.accentDark } }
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
                model: bridge.processes
                header: RowLayout {
                    width: ListView.view.width
                    Label { text: "PID"; color: Theme.accent; font.bold: true; Layout.preferredWidth: 80 }
                    Label { text: "NAME"; color: Theme.accent; font.bold: true; Layout.fillWidth: true }
                    Label { text: "CPU"; color: Theme.accent; font.bold: true; Layout.preferredWidth: 70 }
                    Label { text: "RISK"; color: Theme.accent; font.bold: true; Layout.preferredWidth: 90 }
                }
                delegate: RowLayout {
                    width: ListView.view.width
                    Label { text: modelData.pid; color: Theme.muted; Layout.preferredWidth: 80; font.pixelSize: 11 }
                    Label { text: modelData.name; color: Theme.text; Layout.fillWidth: true; elide: Text.ElideRight; font.pixelSize: 11 }
                    Label { text: modelData.cpu + "%"; color: Theme.muted; Layout.preferredWidth: 70; font.pixelSize: 11 }
                    Label {
                        text: modelData.score
                        color: modelData.score >= 70 ? Theme.red : (modelData.score >= 35 ? Theme.amber : Theme.green)
                        Layout.preferredWidth: 90
                        font.pixelSize: 11
                        font.bold: true
                    }
                }
            }
        }
    }
}
