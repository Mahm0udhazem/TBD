import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

Item {
    id: page

    ScrollView {
        anchors.fill: parent
        contentWidth: availableWidth
        clip: true

        ColumnLayout {
            width: page.width - Theme.pad * 2
            spacing: Theme.gap
            anchors.margins: Theme.pad
            x: Theme.pad
            y: Theme.pad

            // ---- hero ----------------------------------------------------
            Rectangle {
                Layout.fillWidth: true
                implicitHeight: hero.implicitHeight + Theme.pad * 2
                radius: Theme.radius
                color: Theme.surface
                border.width: 1
                border.color: bridge.statusKey === "protected" ? Theme.border : Theme.red

                RowLayout {
                    id: hero
                    anchors.fill: parent
                    anchors.margins: Theme.pad
                    spacing: 18

                    Rectangle {
                        width: 54
                        height: 54
                        radius: 27
                        color: bridge.statusKey === "protected" ? Theme.greenSoft
                             : bridge.statusKey === "alert" ? Theme.redSoft : Theme.amberSoft
                        border.width: 1
                        border.color: bridge.statusKey === "protected" ? Theme.green
                                    : bridge.statusKey === "alert" ? Theme.red : Theme.amber
                        Label {
                            anchors.centerIn: parent
                            text: bridge.statusKey === "protected" ? "✓"
                                : bridge.statusKey === "alert" ? "!" : "‖"
                            color: bridge.statusKey === "protected" ? Theme.green
                                 : bridge.statusKey === "alert" ? Theme.red : Theme.amber
                            font.pixelSize: 24
                            font.bold: true
                        }
                    }

                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 2
                        Label {
                            text: bridge.statusText
                            color: Theme.text
                            font.pixelSize: Theme.fontHero
                            font.bold: true
                        }
                        Label {
                            text: bridge.strings.dash_subtitle
                            color: Theme.muted
                            font.pixelSize: Theme.fontBody
                            elide: Text.ElideRight
                            Layout.fillWidth: true
                        }
                        RowLayout {
                            spacing: 8
                            Pill {
                                text: bridge.adminText
                                tone: bridge.admin ? "ok" : "warn"
                                small: true
                            }
                            Pill {
                                text: bridge.uptimeText
                                tone: "neutral"
                                small: true
                            }
                            Pill {
                                text: bridge.strings.kpi_threats + ": " + bridge.threats
                                tone: bridge.threats > 0 ? "bad" : "neutral"
                                small: true
                                visible: page.width > 620
                            }
                        }
                    }

                    ColumnLayout {
                        spacing: 8
                        visible: page.width > 760
                        Button {
                            text: bridge.strings.btn_isolate
                            onClicked: isolateDialog.open()
                            background: Rectangle {
                                radius: Theme.radiusSmall
                                color: Theme.redSoft
                                border.color: Theme.red
                            }
                            contentItem: Label {
                                text: parent.text
                                color: Theme.red
                                font.pixelSize: Theme.fontBody
                                font.bold: true
                                horizontalAlignment: Text.AlignHCenter
                            }
                        }
                        Button {
                            text: bridge.strings.btn_restore_network
                            onClicked: bridge.restoreNetwork()
                            background: Rectangle {
                                radius: Theme.radiusSmall
                                color: Theme.surfaceAlt
                                border.color: Theme.border
                            }
                            contentItem: Label {
                                text: parent.text
                                color: Theme.text
                                font.pixelSize: Theme.fontBody
                                horizontalAlignment: Text.AlignHCenter
                            }
                        }
                    }
                }
            }

            // ---- counters ------------------------------------------------
            GridLayout {
                Layout.fillWidth: true
                columns: page.width > 980 ? 4 : (page.width > 560 ? 2 : 1)
                columnSpacing: Theme.gap
                rowSpacing: Theme.gap

                Stat {
                    Layout.fillWidth: true
                    label: bridge.strings.kpi_threats
                    value: String(bridge.threats)
                    tone: bridge.threats > 0 ? "bad" : "neutral"
                }
                Stat {
                    Layout.fillWidth: true
                    label: bridge.strings.kpi_canaries
                    value: String(bridge.canaries)
                    tone: "ok"
                }
                Stat {
                    Layout.fillWidth: true
                    label: bridge.strings.kpi_quarantined
                    value: String(bridge.quarantined)
                }
                Stat {
                    Layout.fillWidth: true
                    label: bridge.strings.kpi_processes
                    value: String(bridge.processCount)
                }
            }

            // ---- shields and load ---------------------------------------
            GridLayout {
                Layout.fillWidth: true
                columns: page.width > 760 ? 2 : 1
                columnSpacing: Theme.gap
                rowSpacing: Theme.gap

                Card {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 2
                    Layout.alignment: Qt.AlignTop
                    title: bridge.strings.shields_title
                    subtitle: bridge.strings.shields_hint
                    accent: Theme.accent

                    Repeater {
                        model: bridge.shields
                        delegate: Rectangle {
                            id: shieldRow
                            required property var modelData
                            Layout.fillWidth: true
                            implicitHeight: shieldLayout.implicitHeight + 20
                            radius: Theme.radiusSmall
                            color: Theme.surfaceAlt

                            RowLayout {
                                id: shieldLayout
                                anchors.fill: parent
                                anchors.margins: 10
                                spacing: 12

                                Rectangle {
                                    width: 8
                                    height: 8
                                    radius: 4
                                    color: shieldRow.modelData.enabled ? Theme.green : Theme.faint
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 1
                                    Label {
                                        text: shieldRow.modelData.name
                                        color: Theme.text
                                        font.pixelSize: Theme.fontBody
                                        font.bold: true
                                    }
                                    Label {
                                        text: shieldRow.modelData.desc
                                        color: Theme.muted
                                        font.pixelSize: Theme.fontSmall
                                        wrapMode: Text.WordWrap
                                        Layout.fillWidth: true
                                    }
                                }
                                Toggle {
                                    checked: shieldRow.modelData.enabled
                                    onToggled: bridge.setShield(shieldRow.modelData.key, checked)
                                }
                            }
                        }
                    }
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 1
                    Layout.alignment: Qt.AlignTop
                    spacing: Theme.gap

                    Card {
                        Layout.fillWidth: true
                        title: bridge.strings.telemetry_title
                        accent: Theme.green

                        Repeater {
                            model: [
                                { key: "cpu", label: bridge.strings.telemetry_cpu },
                                { key: "ram", label: bridge.strings.telemetry_ram },
                                { key: "disk", label: bridge.strings.telemetry_disk }
                            ]
                            delegate: ColumnLayout {
                                required property var modelData
                                Layout.fillWidth: true
                                spacing: 4

                                RowLayout {
                                    Layout.fillWidth: true
                                    Label {
                                        text: modelData.label
                                        color: Theme.muted
                                        font.pixelSize: Theme.fontSmall
                                        Layout.fillWidth: true
                                    }
                                    Label {
                                        text: (bridge.telemetry[modelData.key] || 0) + "%"
                                        color: Theme.text
                                        font.pixelSize: Theme.fontSmall
                                        font.bold: true
                                    }
                                }
                                Rectangle {
                                    Layout.fillWidth: true
                                    height: 6
                                    radius: 3
                                    color: Theme.surfaceAlt
                                    Rectangle {
                                        width: parent.width * Math.min(1, (bridge.telemetry[modelData.key] || 0) / 100)
                                        height: parent.height
                                        radius: 3
                                        color: (bridge.telemetry[modelData.key] || 0) > 85 ? Theme.red
                                             : (bridge.telemetry[modelData.key] || 0) > 60 ? Theme.amber
                                             : Theme.green
                                        Behavior on width { NumberAnimation { duration: 300 } }
                                    }
                                }
                            }
                        }
                    }

                    Card {
                        Layout.fillWidth: true
                        title: bridge.strings.quick_title
                        subtitle: bridge.strings.quick_hint

                        Button {
                            Layout.fillWidth: true
                            text: bridge.strings.btn_refresh_canaries
                            onClicked: bridge.refreshCanaries()
                            background: Rectangle {
                                radius: Theme.radiusSmall
                                color: Theme.surfaceAlt
                                border.color: Theme.border
                            }
                            contentItem: Label {
                                text: parent.text
                                color: Theme.text
                                font.pixelSize: Theme.fontBody
                                horizontalAlignment: Text.AlignHCenter
                            }
                        }
                        Button {
                            Layout.fillWidth: true
                            text: bridge.strings.btn_isolate
                            onClicked: isolateDialog.open()
                            background: Rectangle {
                                radius: Theme.radiusSmall
                                color: Theme.redSoft
                                border.color: Theme.red
                            }
                            contentItem: Label {
                                text: parent.text
                                color: Theme.red
                                font.pixelSize: Theme.fontBody
                                font.bold: true
                                horizontalAlignment: Text.AlignHCenter
                            }
                        }
                    }
                }
            }

            // ---- recent activity ----------------------------------------
            Card {
                Layout.fillWidth: true
                title: bridge.strings.recent_title
                accent: Theme.amber

                Label {
                    visible: bridge.logs.length === 0
                    text: bridge.strings.recent_empty
                    color: Theme.muted
                    font.pixelSize: Theme.fontBody
                }
                Repeater {
                    model: Math.min(6, bridge.logs.length)
                    delegate: RowLayout {
                        required property int index
                        Layout.fillWidth: true
                        spacing: 10
                        Label {
                            text: bridge.logs[index].time
                            color: Theme.faint
                            font.pixelSize: Theme.fontSmall
                            font.family: "monospace"
                        }
                        Label {
                            text: bridge.logs[index].category
                            color: Theme.accent
                            font.pixelSize: Theme.fontSmall
                            font.bold: true
                            width: 96
                            elide: Text.ElideRight
                        }
                        Label {
                            text: bridge.logs[index].message
                            color: Theme.text
                            font.pixelSize: Theme.fontSmall
                            Layout.fillWidth: true
                            elide: Text.ElideRight
                        }
                    }
                }
                Button {
                    visible: bridge.logs.length > 0
                    text: bridge.strings.view_all
                    onClicked: bridge.requestPage("activity")
                    background: Rectangle {
                        radius: Theme.radiusSmall
                        color: "transparent"
                        border.color: Theme.border
                    }
                    contentItem: Label {
                        text: parent.text
                        color: Theme.accent
                        font.pixelSize: Theme.fontSmall
                        horizontalAlignment: Text.AlignHCenter
                    }
                }
            }
        }
    }

    Dialog {
        id: isolateDialog
        anchors.centerIn: parent
        modal: true
        title: bridge.strings.btn_isolate
        standardButtons: Dialog.Ok | Dialog.Cancel
        width: Math.min(460, page.width - 40)
        onAccepted: bridge.isolate()
        contentItem: Item {
            implicitWidth: 420
            implicitHeight: isolateText.implicitHeight + 28
            Label {
                id: isolateText
                x: 14
                y: 14
                width: parent.width - 28
                text: bridge.strings.quick_hint
                color: Theme.text
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }
        }
        background: Rectangle {
            color: Theme.surface
            radius: Theme.radius
            border.color: Theme.border
        }
    }
}
