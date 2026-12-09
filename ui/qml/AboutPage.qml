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

            PageHeader {
                title: bridge.strings.nav_about
                subtitle: bridge.strings.app_tagline
            }

            Card {
                Layout.fillWidth: true
                title: "TBD"
                accent: Theme.accent

                RowLayout {
                    Layout.fillWidth: true
                    Label {
                        text: bridge.strings.about_version
                        color: Theme.muted
                        font.pixelSize: Theme.fontBody
                        width: 140
                    }
                    Label {
                        text: bridge.version
                        color: Theme.text
                        font.pixelSize: Theme.fontBody
                        font.bold: true
                    }
                }
                RowLayout {
                    Layout.fillWidth: true
                    Label {
                        text: bridge.strings.about_license
                        color: Theme.muted
                        font.pixelSize: Theme.fontBody
                        width: 140
                    }
                    Label {
                        text: "GPL-3.0"
                        color: Theme.text
                        font.pixelSize: Theme.fontBody
                    }
                }
                RowLayout {
                    Layout.fillWidth: true
                    Label {
                        text: bridge.strings.about_repo
                        color: Theme.muted
                        font.pixelSize: Theme.fontBody
                        width: 140
                    }
                    Label {
                        text: "github.com/Mahm0udhazem/TBD"
                        color: Theme.accent
                        font.pixelSize: Theme.fontBody
                        MouseArea {
                            anchors.fill: parent
                            cursorShape: Qt.PointingHandCursor
                            onClicked: Qt.openUrlExternally("https://github.com/Mahm0udhazem/TBD")
                        }
                    }
                }
                RowLayout {
                    Layout.fillWidth: true
                    Label {
                        text: bridge.strings.about_credits
                        color: Theme.faint
                        font.pixelSize: Theme.fontSmall
                    }
                }
            }

            Card {
                Layout.fillWidth: true
                title: bridge.strings.about_title
                accent: Theme.amber
                Label {
                    Layout.fillWidth: true
                    text: bridge.strings.about_disclaimer
                    color: Theme.text
                    font.pixelSize: Theme.fontBody
                    wrapMode: Text.WordWrap
                }
            }
        }
    }
}
