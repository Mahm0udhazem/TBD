import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

Rectangle {
    id: page
    color: Theme.bg
    property var cfg: JSON.parse(JSON.stringify(bridge.settings))

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Math.min(56, width * 0.08)
        spacing: 16

        Item { Layout.fillHeight: true; Layout.preferredHeight: 12 }

        ColumnLayout {
            Layout.fillWidth: true
            spacing: 10
            Image {
                visible: bridge.logoPath !== ""
                source: bridge.logoPath
                sourceSize.width: 76
                sourceSize.height: 76
                Layout.alignment: Qt.AlignHCenter
                Layout.preferredWidth: 76
                Layout.preferredHeight: 76
            }
            Label {
                Layout.fillWidth: true
                text: "TBD"
                color: Theme.text
                font.pixelSize: Theme.fontHero
                font.bold: true
                horizontalAlignment: Text.AlignHCenter
            }
        }
        Label {
            Layout.fillWidth: true
            text: bridge.strings.ob_intro
            color: Theme.muted
            font.pixelSize: Theme.fontBody
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.maximumWidth: 640
            Layout.alignment: Qt.AlignHCenter
            implicitHeight: inner.implicitHeight + Theme.pad * 2
            radius: Theme.radius
            color: Theme.surface
            border.color: Theme.border

            ColumnLayout {
                id: inner
                anchors.fill: parent
                anchors.margins: Theme.pad
                spacing: 14

                Label {
                    text: bridge.strings.ob_profile
                    color: Theme.text
                    font.pixelSize: Theme.fontBody
                    font.bold: true
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 10
                    Repeater {
                        model: [
                            { key: "desktop", label: bridge.strings.ob_profile_desktop },
                            { key: "server", label: bridge.strings.ob_profile_server }
                        ]
                        delegate: Rectangle {
                            required property var modelData
                            Layout.fillWidth: true
                            implicitHeight: 62
                            radius: Theme.radiusSmall
                            color: page.cfg.profile === modelData.key ? Theme.accentSoft : Theme.surfaceAlt
                            border.width: 1
                            border.color: page.cfg.profile === modelData.key ? Theme.accent : Theme.border
                            Label {
                                anchors.fill: parent
                                anchors.margins: 10
                                text: modelData.label
                                color: page.cfg.profile === modelData.key ? Theme.text : Theme.muted
                                font.pixelSize: Theme.fontSmall
                                wrapMode: Text.WordWrap
                                verticalAlignment: Text.AlignVCenter
                            }
                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: page.cfg.profile = modelData.key
                            }
                        }
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    Label {
                        text: bridge.strings.set_language
                        color: Theme.muted
                        font.pixelSize: Theme.fontBody
                        Layout.fillWidth: true
                    }
                    Select {
                        Layout.preferredWidth: 180
                        model: ["English", "العربية"]
                        currentIndex: page.cfg.language === "ar" ? 1 : 0
                        onActivated: page.cfg.language = index === 1 ? "ar" : "en"
                    }
                }
                RowLayout {
                    Layout.fillWidth: true
                    Label {
                        text: bridge.strings.set_theme
                        color: Theme.muted
                        font.pixelSize: Theme.fontBody
                        Layout.fillWidth: true
                    }
                    Select {
                        Layout.preferredWidth: 180
                        model: [bridge.strings.set_theme_dark, bridge.strings.set_theme_light,
                                bridge.strings.set_theme_system]
                        currentIndex: Math.max(0, ["dark", "light", "system"].indexOf(page.cfg.theme))
                        onActivated: page.cfg.theme = ["dark", "light", "system"][index]
                    }
                }
                RowLayout {
                    Layout.fillWidth: true
                    Label {
                        Layout.fillWidth: true
                        text: bridge.strings.set_autostart
                        color: Theme.muted
                        font.pixelSize: Theme.fontBody
                        wrapMode: Text.WordWrap
                    }
                    Toggle {
                        checked: page.cfg.auto_start === true
                        onToggled: page.cfg.auto_start = checked
                    }
                }
                Divider { Layout.topMargin: 6 }
                Label {
                    Layout.fillWidth: true
                    Layout.topMargin: 2
                    text: bridge.strings.ob_protection_title
                    color: Theme.text
                    font.pixelSize: Theme.fontBody
                    font.bold: true
                }
                Label {
                    Layout.fillWidth: true
                    text: bridge.strings.ob_protection
                    color: Theme.muted
                    font.pixelSize: Theme.fontSmall
                    wrapMode: Text.WordWrap
                }
                Label {
                    Layout.fillWidth: true
                    text: bridge.strings.ob_note
                    color: Theme.muted
                    font.pixelSize: Theme.fontSmall
                    wrapMode: Text.WordWrap
                }
            }
        }

        Btn {
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: 240
            text: bridge.strings.ob_finish
            variant: "primary"
            Layout.preferredHeight: 40
            onClicked: bridge.completeOnboarding(JSON.stringify(page.cfg))
        }

        Item { Layout.fillHeight: true; Layout.preferredHeight: 12 }
    }
}
