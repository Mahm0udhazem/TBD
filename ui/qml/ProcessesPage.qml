import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

Item {
    id: page
    property int selectedPid: 0
    property string selectedName: ""
    property string selectedAction: ""

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.pad
        spacing: Theme.gap

        RowLayout {
            Layout.fillWidth: true
            spacing: 10
            ColumnLayout {
                spacing: 0
                Layout.fillWidth: true
                Label {
                    text: bridge.strings.proc_title
                    color: Theme.text
                    font.pixelSize: Theme.fontTitle
                    font.bold: true
                }
                Label {
                    text: bridge.strings.proc_subtitle
                    color: Theme.muted
                    font.pixelSize: Theme.fontSmall
                }
            }
            Field {
                id: filterField
                Layout.preferredWidth: Math.min(260, page.width * 0.35)
                placeholderText: bridge.strings.proc_filter
            }
            Button {
                text: bridge.strings.btn_refresh
                onClicked: bridge.refreshProcesses()
                background: Rectangle {
                    radius: Theme.radiusSmall
                    color: Theme.surfaceAlt
                    border.color: Theme.border
                }
                contentItem: Label {
                    text: parent.text
                    color: Theme.text
                    font.pixelSize: Theme.fontSmall
                    horizontalAlignment: Text.AlignHCenter
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            radius: Theme.radius
            color: Theme.surface
            border.color: Theme.border
            border.width: 1

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 12
                spacing: 0

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    Label {
                        text: bridge.strings.proc_pid
                        color: Theme.faint
                        font.pixelSize: Theme.fontSmall
                        font.bold: true
                        width: 60
                    }
                    Label {
                        text: bridge.strings.proc_name
                        color: Theme.faint
                        font.pixelSize: Theme.fontSmall
                        font.bold: true
                        Layout.fillWidth: true
                    }
                    Label {
                        text: bridge.strings.proc_cpu
                        color: Theme.faint
                        font.pixelSize: Theme.fontSmall
                        font.bold: true
                        width: 56
                        horizontalAlignment: Text.AlignRight
                        visible: page.width > 640
                    }
                    Label {
                        text: bridge.strings.proc_mem
                        color: Theme.faint
                        font.pixelSize: Theme.fontSmall
                        font.bold: true
                        width: 56
                        horizontalAlignment: Text.AlignRight
                        visible: page.width > 760
                    }
                    Label {
                        text: bridge.strings.proc_risk
                        color: Theme.faint
                        font.pixelSize: Theme.fontSmall
                        font.bold: true
                        width: 78
                        horizontalAlignment: Text.AlignRight
                    }
                    Item { width: 150 }
                }
                Rectangle {
                    Layout.fillWidth: true
                    height: 1
                    color: Theme.border
                }

                ListView {
                    id: processList
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    clip: true
                    model: bridge.processes
                    boundsBehavior: Flickable.StopAtBounds
                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

                    delegate: Rectangle {
                        id: row
                        required property var modelData
                        required property int index
                        width: processList.width
                        height: 40
                        color: rowMouse.containsMouse ? Theme.surfaceAlt : "transparent"
                        visible: filterField.text === ""
                              || row.modelData.name.toLowerCase().indexOf(filterField.text.toLowerCase()) >= 0
                              || String(row.modelData.pid).indexOf(filterField.text) >= 0

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 0
                            anchors.rightMargin: 4
                            spacing: 8
                            Label {
                                text: row.modelData.pid
                                color: Theme.faint
                                font.pixelSize: Theme.fontSmall
                                font.family: "monospace"
                                width: 60
                            }
                            Label {
                                text: row.modelData.name
                                color: Theme.text
                                font.pixelSize: Theme.fontSmall
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }
                            Label {
                                text: row.modelData.cpu + "%"
                                color: Theme.muted
                                font.pixelSize: Theme.fontSmall
                                width: 56
                                horizontalAlignment: Text.AlignRight
                                visible: page.width > 640
                            }
                            Label {
                                text: row.modelData.mem + "%"
                                color: Theme.muted
                                font.pixelSize: Theme.fontSmall
                                width: 56
                                horizontalAlignment: Text.AlignRight
                                visible: page.width > 760
                            }
                            Rectangle {
                                width: 52
                                height: 6
                                radius: 3
                                color: Theme.surfaceAlt
                                Rectangle {
                                    width: parent.width * Math.min(1, row.modelData.score / 100)
                                    height: parent.height
                                    radius: 3
                                    color: row.modelData.score >= 70 ? Theme.red
                                         : row.modelData.score >= 35 ? Theme.amber : Theme.green
                                }
                            }
                            Label {
                                text: row.modelData.score
                                color: row.modelData.score >= 70 ? Theme.red
                                     : row.modelData.score >= 35 ? Theme.amber : Theme.muted
                                font.pixelSize: Theme.fontSmall
                                font.bold: true
                                width: 26
                                horizontalAlignment: Text.AlignRight
                            }
                            RowLayout {
                                spacing: 4
                                width: 150
                                visible: page.width > 900
                                Button {
                                    text: bridge.strings.btn_block
                                    enabled: !row.modelData.blocked
                                    onClicked: {
                                        page.selectedPid = row.modelData.pid
                                        page.selectedName = row.modelData.name
                                        page.selectedAction = "block"
                                        confirmDialog.open()
                                    }
                                    background: Rectangle {
                                        radius: 6
                                        color: Theme.surfaceAlt
                                        border.color: Theme.border
                                    }
                                    contentItem: Label {
                                        text: row.modelData.blocked ? "✓" : parent.text
                                        color: row.modelData.blocked ? Theme.green : Theme.muted
                                        font.pixelSize: Theme.fontSmall - 1
                                        horizontalAlignment: Text.AlignHCenter
                                    }
                                }
                                Button {
                                    text: bridge.strings.btn_terminate
                                    onClicked: {
                                        page.selectedPid = row.modelData.pid
                                        page.selectedName = row.modelData.name
                                        page.selectedAction = "terminate"
                                        confirmDialog.open()
                                    }
                                    background: Rectangle {
                                        radius: 6
                                        color: Theme.redSoft
                                        border.color: Theme.red
                                    }
                                    contentItem: Label {
                                        text: parent.text
                                        color: Theme.red
                                        font.pixelSize: Theme.fontSmall - 1
                                        horizontalAlignment: Text.AlignHCenter
                                    }
                                }
                            }
                        }
                        MouseArea {
                            id: rowMouse
                            anchors.fill: parent
                            hoverEnabled: true
                            acceptedButtons: Qt.NoButton
                        }
                    }
                }

                Label {
                    visible: bridge.processes.length === 0
                    Layout.fillWidth: true
                    Layout.alignment: Qt.AlignHCenter
                    text: bridge.strings.proc_empty
                    color: Theme.muted
                    font.pixelSize: Theme.fontBody
                    horizontalAlignment: Text.AlignHCenter
                    topPadding: 20
                }
            }
        }
    }

    Dialog {
        id: confirmDialog
        anchors.centerIn: parent
        modal: true
        title: page.selectedAction === "terminate" ? bridge.strings.btn_terminate
                                                   : bridge.strings.btn_block
        standardButtons: Dialog.Ok | Dialog.Cancel
        width: Math.min(440, page.width - 40)
        onAccepted: {
            if (page.selectedAction === "terminate") {
                bridge.terminateProcess(page.selectedPid)
            } else {
                bridge.blockProcess(page.selectedPid)
            }
        }
        contentItem: Item {
            implicitWidth: 400
            implicitHeight: processText.implicitHeight + 28
            Label {
                id: processText
                x: 14
                y: 14
                width: parent.width - 28
                text: page.selectedName + "  (" + page.selectedPid + ")\n\n"
                      + (page.selectedAction === "terminate"
                         ? bridge.strings.proc_terminate_confirm
                         : bridge.strings.proc_block_confirm)
                color: Theme.text
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }
        }
        background: Rectangle { color: Theme.surface; radius: Theme.radius; border.color: Theme.border }
    }
}
