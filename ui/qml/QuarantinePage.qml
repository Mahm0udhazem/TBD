import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

Item {
    id: page
    property string pendingId: ""
    property string pendingName: ""
    property string pendingAction: ""

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.pad
        spacing: Theme.gap

        PageHeader {
            title: bridge.strings.q_title
            subtitle: bridge.strings.q_subtitle
            Btn {
                text: bridge.strings.btn_refresh
                variant: "secondary"
                onClicked: bridge.refreshQuarantine()
            }
        }
Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            radius: Theme.radius
            color: Theme.surface
            border.color: Theme.border
            border.width: 1

            ListView {
                id: vaultList
                anchors.fill: parent
                anchors.margins: 12
                clip: true
                model: bridge.quarantineItems
                boundsBehavior: Flickable.StopAtBounds
                spacing: 6
                ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

                delegate: Rectangle {
                    id: item
                    required property var modelData
                    width: vaultList.width
                    height: rowLayout.implicitHeight + 18
                    radius: Theme.radiusSmall
                    color: Theme.surfaceAlt

                    RowLayout {
                        id: rowLayout
                        anchors.fill: parent
                        anchors.margins: 9
                        spacing: 10

                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 2
                            Label {
                                text: item.modelData.filename
                                color: Theme.text
                                font.pixelSize: Theme.fontBody
                                font.bold: true
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }
                            Label {
                                text: bridge.strings.q_threat + ": " + item.modelData.threat_name
                                color: Theme.muted
                                font.pixelSize: Theme.fontSmall
                                elide: Text.ElideMiddle
                                Layout.fillWidth: true
                            }
                            Label {
                                text: item.modelData.original_path
                                color: Theme.faint
                                font.pixelSize: Theme.fontSmall - 1
                                elide: Text.ElideMiddle
                                Layout.fillWidth: true
                                visible: page.width > 620
                            }
                        }
                        ColumnLayout {
                            spacing: 2
                            Label {
                                text: item.modelData.timestamp
                                color: Theme.muted
                                font.pixelSize: Theme.fontSmall
                                horizontalAlignment: Text.AlignRight
                            }
                            Label {
                                text: (item.modelData.file_size / 1024).toFixed(1) + " KB"
                                color: Theme.faint
                                font.pixelSize: Theme.fontSmall
                                horizontalAlignment: Text.AlignRight
                            }
                        }
                        Btn {
                            text: bridge.strings.btn_restore
                            onClicked: {
                                page.pendingId = item.modelData.id
                                page.pendingName = item.modelData.filename
                                page.pendingAction = "restore"
                                confirmDialog.open()
                            }
                            variant: "secondary"
                            small: true
                        }
                        Btn {
                            text: bridge.strings.btn_delete
                            onClicked: {
                                page.pendingId = item.modelData.id
                                page.pendingName = item.modelData.filename
                                page.pendingAction = "delete"
                                confirmDialog.open()
                            }
                            variant: "danger"
                            small: true
                        }
                    }
                }
            }

            Empty {
                visible: bridge.quarantineItems.length === 0
                anchors.centerIn: parent
                width: Math.min(parent.width - 48, 420)
                glyph: "\u25c8"
                title: bridge.strings.q_empty
            }
        }
    }

    Dialog {
        id: confirmDialog
        anchors.centerIn: parent
        modal: true
        title: page.pendingAction === "delete" ? bridge.strings.btn_delete : bridge.strings.btn_restore
        standardButtons: Dialog.Ok | Dialog.Cancel
        width: Math.min(460, page.width - 40)
        onAccepted: {
            if (page.pendingAction === "delete") {
                bridge.deleteFile(page.pendingId)
            } else {
                bridge.restoreFile(page.pendingId)
            }
        }
        contentItem: Item {
            implicitWidth: 420
            implicitHeight: vaultText.implicitHeight + 28
            Label {
                id: vaultText
                x: 14
                y: 14
                width: parent.width - 28
                text: page.pendingName + "\n\n"
                      + (page.pendingAction === "delete"
                         ? bridge.strings.q_delete_confirm : bridge.strings.q_restore_confirm)
                color: Theme.text
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }
        }
        background: Rectangle { color: Theme.surface; radius: Theme.radius; border.color: Theme.border }
    }
}
