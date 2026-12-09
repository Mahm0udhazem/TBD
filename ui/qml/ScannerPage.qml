import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Dialogs
import "."

Item {
    id: page

    FileDialog {
        id: fileDialog
        title: bridge.strings.scan_title
        onAccepted: {
            targetField.text = selectedFile.toString().replace("file://", "")
            bridge.scan(targetField.text)
        }
    }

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

            PageHeader {
                title: bridge.strings.scan_title
                subtitle: bridge.strings.scan_subtitle
            }

            Card {
                Layout.fillWidth: true
                accent: Theme.accent

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    Field {
                        id: targetField
                        Layout.fillWidth: true
                        placeholderText: bridge.strings.scan_placeholder
                        text: bridge.scanPath
                        onAccepted: bridge.scan(text)
                    }
                    Btn {
                        text: bridge.strings.btn_browse
                        onClicked: fileDialog.open()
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
                    Btn {
                        text: bridge.strings.btn_scan
                        enabled: !bridge.scanning
                        onClicked: bridge.scan(targetField.text)
                        background: Rectangle {
                            radius: Theme.radiusSmall
                            color: Theme.accentSoft
                            border.color: Theme.accent
                        }
                        contentItem: Label {
                            text: parent.text
                            color: Theme.accent
                            font.pixelSize: Theme.fontSmall
                            font.bold: true
                            horizontalAlignment: Text.AlignHCenter
                        }
                    }
                    Btn {
                        text: bridge.strings.scan_quick
                        enabled: !bridge.scanning
                        onClicked: bridge.quickScan()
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

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 10
                    visible: bridge.scanMeta.length > 0 || bridge.scanFindings.length > 0 || bridge.canQuarantine
                    Rectangle {
                        radius: Theme.radiusSmall
                        color: Qt.rgba(bridge.scanColor.r, bridge.scanColor.g, bridge.scanColor.b, 0.16)
                        border.width: 1
                        border.color: Qt.rgba(bridge.scanColor.r, bridge.scanColor.g, bridge.scanColor.b, 0.5)
                        implicitWidth: verdictLabel.implicitWidth + 26
                        implicitHeight: 34
                        Label {
                            id: verdictLabel
                            anchors.centerIn: parent
                            text: bridge.scanVerdict
                            color: bridge.scanColor
                            font.pixelSize: Theme.fontBody
                            font.bold: true
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        text: bridge.scanError
                        color: Theme.red
                        font.pixelSize: Theme.fontSmall
                        elide: Text.ElideRight
                    }
                    Btn {
                        visible: bridge.canQuarantine
                        text: bridge.strings.scan_quarantine
                        onClicked: bridge.quarantineCurrent()
                        background: Rectangle {
                            radius: Theme.radiusSmall
                            color: Theme.redSoft
                            border.color: Theme.red
                        }
                        contentItem: Label {
                            text: parent.text
                            color: Theme.red
                            font.pixelSize: Theme.fontSmall
                            font.bold: true
                            horizontalAlignment: Text.AlignHCenter
                        }
                    }
                }
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: Theme.gap

                Card {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 1
                    Layout.alignment: Qt.AlignTop
                    Layout.minimumHeight: 150
                    title: bridge.strings.scan_verdict
                    accent: Theme.green

                    Repeater {
                        model: bridge.scanMeta
                        delegate: RowLayout {
                            required property var modelData
                            Layout.fillWidth: true
                            Label {
                                text: modelData.label
                                color: Theme.muted
                                font.pixelSize: Theme.fontSmall
                                width: 110
                            }
                            Label {
                                text: modelData.value
                                color: Theme.text
                                font.pixelSize: Theme.fontSmall
                                font.family: "monospace"
                                Layout.fillWidth: true
                                elide: Text.ElideMiddle
                            }
                        }
                    }
                    Empty {
                        visible: bridge.scanMeta.length === 0
                        Layout.fillWidth: true
                        Layout.topMargin: 4
                        glyph: "\u25ce"
                        title: bridge.strings.scan_idle
                        detail: bridge.strings.scan_placeholder
                    }
                }

                Card {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 2
                    Layout.alignment: Qt.AlignTop
                    Layout.minimumHeight: 150
                    title: bridge.strings.scan_findings
                    accent: Theme.amber

                    Empty {
                        visible: bridge.scanFindings.length === 0
                        Layout.fillWidth: true
                        Layout.topMargin: 4
                        glyph: bridge.scanMeta.length === 0 ? "\u25cc" : "\u2713"
                        title: bridge.scanMeta.length === 0
                               ? bridge.strings.scan_waiting : bridge.strings.scan_no_findings
                    }
                    Repeater {
                        model: bridge.scanFindings
                        delegate: RowLayout {
                            required property var modelData
                            Layout.fillWidth: true
                            spacing: 8
                            Rectangle {
                                width: 5
                                height: 5
                                radius: 3
                                color: Theme.amber
                                Layout.alignment: Qt.AlignTop
                                Layout.topMargin: 7
                            }
                            Label {
                                text: modelData
                                color: Theme.text
                                font.pixelSize: Theme.fontSmall
                                wrapMode: Text.WordWrap
                                Layout.fillWidth: true
                            }
                        }
                    }
                }
            }
        }
    }
}
