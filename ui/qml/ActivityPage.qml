import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

Item {
    id: page

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.pad
        spacing: Theme.gap

        PageHeader {
            title: bridge.strings.act_title
            subtitle: bridge.strings.act_subtitle
            Field {
                id: filterField
                Layout.preferredWidth: Math.min(240, page.width * 0.32)
                placeholderText: bridge.strings.act_filter
            }
            Btn {
                text: bridge.strings.btn_export
                variant: "secondary"
                onClicked: bridge.exportLogs()
            }
            Btn {
                text: bridge.strings.btn_clear
                variant: "quiet"
                onClicked: bridge.clearLogs()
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
                id: logList
                anchors.fill: parent
                anchors.margins: 12
                clip: true
                model: bridge.logs
                boundsBehavior: Flickable.StopAtBounds
                ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

                delegate: Rectangle {
                    id: entry
                    required property var modelData
                    required property int index
                    width: logList.width
                    height: Math.max(30, messageLabel.implicitHeight + 12)
                    color: index % 2 === 0 ? "transparent" : Theme.surfaceAlt
                    visible: filterField.text === ""
                          || modelData.message.toLowerCase().indexOf(filterField.text.toLowerCase()) >= 0
                          || modelData.category.toLowerCase().indexOf(filterField.text.toLowerCase()) >= 0

                    RowLayout {
                        anchors.fill: parent
                        anchors.leftMargin: 6
                        anchors.rightMargin: 6
                        spacing: 10
                        Label {
                            text: entry.modelData.time
                            color: Theme.faint
                            font.pixelSize: Theme.fontSmall
                            font.family: "monospace"
                            width: 64
                            Layout.alignment: Qt.AlignTop
                            topPadding: 3
                        }
                        Label {
                            text: entry.modelData.category
                            color: entry.modelData.category === "ERROR" ? Theme.red : Theme.accent
                            font.pixelSize: Theme.fontSmall
                            font.bold: true
                            width: 96
                            elide: Text.ElideRight
                            Layout.alignment: Qt.AlignTop
                            topPadding: 3
                        }
                        Label {
                            id: messageLabel
                            text: entry.modelData.message
                            color: Theme.text
                            font.pixelSize: Theme.fontSmall
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                            topPadding: 3
                            horizontalAlignment: Theme.rtl ? Text.AlignRight : Text.AlignLeft
                        }
                    }
                }
            }

            Empty {
                visible: bridge.logs.length === 0
                anchors.centerIn: parent
                width: Math.min(parent.width - 48, 420)
                glyph: "\u2261"
                title: bridge.strings.act_empty
            }
        }
    }
}
