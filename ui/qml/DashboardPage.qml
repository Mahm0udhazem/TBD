import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

Item {
    readonly property int cols: width > 1000 ? 4 : (width > 620 ? 2 : 1)

    Flickable {
        anchors.fill: parent
        clip: true
        contentHeight: content.implicitHeight + 40
        ColumnLayout {
            id: content
            width: parent.width
            anchors.margins: Theme.pad
            spacing: 16

            GridLayout {
                Layout.fillWidth: true
                columns: cols
                Repeater {
                    model: [
                        { label: bridge.strings.kpi_threats || "Threats blocked", value: bridge.threats, color: Theme.red },
                        { label: bridge.strings.kpi_canaries || "Canary decoys", value: bridge.canaries, color: Theme.accent },
                        { label: bridge.strings.kpi_processes || "Processes monitored", value: bridge.processCount, color: Theme.green },
                        { label: bridge.strings.kpi_quarantine || "Quarantined files", value: bridge.quarantined, color: Theme.amber }
                    ]
                    delegate: Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredHeight: 96
                        radius: Theme.radius
                        color: Theme.surface
                        border.color: Theme.border
                        Column {
                            anchors.centerIn: parent
                            spacing: 6
                            Label { text: modelData.label; color: Theme.muted; font.pixelSize: 11; font.bold: true }
                            Label { text: modelData.value; color: modelData.color; font.pixelSize: 28; font.bold: true }
                        }
                    }
                }
            }

            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: width > 620 ? 200 : 310
                radius: Theme.radius
                color: Theme.surface
                border.color: Theme.border
                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: Theme.pad
                    spacing: 10
                    Label { text: bridge.strings.shields_title || "Active shields"; color: Theme.text; font.pixelSize: 14; font.bold: true }

                    GridLayout {
                        Layout.fillWidth: true
                        columns: parent.width > 620 ? 2 : 1
                        Repeater {
                            model: [
                                { key: "behavioral", name: bridge.strings.sh_behavioral_title || "Behavioral", desc: bridge.strings.sh_behavioral_desc || "" },
                                { key: "ransomware", name: bridge.strings.sh_ransomware_title || "Ransomware", desc: bridge.strings.sh_ransomware_desc || "" },
                                { key: "network", name: bridge.strings.sh_network_title || "Network", desc: bridge.strings.sh_network_desc || "" },
                                { key: "persistence", name: bridge.strings.sh_persistence_title || "Persistence", desc: bridge.strings.sh_persistence_desc || "" },
                                { key: "live", name: "Live File Guard", desc: "Watches your folders in real time, offline, and quarantines threats as they appear." }
                            ]
                            delegate: RowLayout {
                                Layout.fillWidth: true
                                Switch {
                                    checked: true
                                    onToggled: bridge.setShield(modelData.key, checked)
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 2
                                    Label { text: modelData.name; color: Theme.text; font.pixelSize: 13; font.bold: true }
                                    Label { text: modelData.desc; color: Theme.muted; font.pixelSize: 10; wrapMode: Text.WordWrap; Layout.fillWidth: true }
                                }
                            }
                        }
                    }
                }
            }

            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: width > 620 ? 120 : 165
                radius: Theme.radius
                color: Theme.surface
                border.color: Theme.border
                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: Theme.pad
                    spacing: 12
                    Label { text: bridge.strings.actions_title || "Emergency controls"; color: Theme.text; font.pixelSize: 14; font.bold: true }
                    Flow {
                        Layout.fillWidth: true
                        spacing: 10
                        Button {
                            text: bridge.strings.btn_isolate || "Isolate host"
                            onClicked: bridge.isolate()
                            background: Rectangle { radius: 10; color: Theme.red }
                        }
                        Button {
                            text: bridge.strings.btn_restore || "Restore network"
                            onClicked: bridge.restore()
                            background: Rectangle { radius: 10; color: "#2b8a3e" }
                        }
                        Button {
                            text: bridge.strings.btn_refresh_canaries || "Refresh decoys"
                            onClicked: bridge.refreshCanaries()
                            background: Rectangle { radius: 10; color: Theme.accentDark }
                        }
                    }
                }
            }
        }
    }
}
