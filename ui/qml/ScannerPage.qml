import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Dialogs
import "."

Item {
    FileDialog {
        id: fileDialog
        title: "TBD"
        onAccepted: pathField.text = selectedFile.toString().replace("file:///", "")
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.pad
        spacing: 14

        Rectangle {
            Layout.fillWidth: true
            radius: Theme.radius
            color: Theme.surface
            border.color: Theme.border
            Flow {
                anchors.fill: parent
                anchors.margins: 14
                spacing: 10
                TextField {
                    id: pathField
                    width: Math.min(520, parent.width - 240)
                    placeholderText: bridge.strings.scan_placeholder || "Select a file"
                    color: Theme.text
                    background: Rectangle { radius: 8; color: Theme.bg; border.color: Theme.border }
                }
                Button {
                    text: bridge.strings.btn_browse || "Browse"
                    onClicked: fileDialog.open()
                    background: Rectangle { radius: 8; color: Theme.accentDark }
                }
                Button {
                    text: bridge.strings.btn_scan || "Deep scan"
                    onClicked: bridge.scan(pathField.text)
                    background: Rectangle { radius: 8; color: "#2b8a3e" }
                }
                Button {
                    text: "Quick offline scan"
                    onClicked: bridge.quickScan()
                    background: Rectangle { radius: 8; color: Theme.accentDark }
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Rectangle {
                radius: 10
                color: bridge.verdictColor
                Label {
                    anchors.margins: 12
                    anchors.fill: parent
                    verticalAlignment: Text.AlignVCenter
                    text: bridge.verdictText
                    color: Theme.bg
                    font.bold: true
                    font.pixelSize: 13
                }
            }
            Item { Layout.fillWidth: true }
            Button {
                enabled: bridge.canQuarantine
                text: bridge.strings.btn_quarantine_scan || "Quarantine threat"
                onClicked: bridge.quarantineCurrent()
                background: Rectangle { radius: 8; color: enabled ? Theme.red : Theme.surfaceAlt }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            radius: Theme.radius
            color: Theme.bg
            border.color: Theme.border
            Flickable {
                anchors.fill: parent
                anchors.margins: 12
                clip: true
                contentHeight: resultText.implicitHeight
                TextArea {
                    id: resultText
                    width: parent.width
                    readOnly: true
                    text: bridge.scanResult
                    color: Theme.text
                    font.family: "Consolas"
                    font.pixelSize: 12
                    background: null
                }
            }
        }
    }
}
