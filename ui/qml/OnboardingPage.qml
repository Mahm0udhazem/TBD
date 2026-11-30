import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

Rectangle {
    id: onboarding
    color: Theme.bg

    property var cfg: JSON.parse(JSON.stringify(bridge.settings))

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Math.min(48, width * 0.08)
        spacing: 18

        Label {
            Layout.fillWidth: true
            text: "TBD"
            color: Theme.accent
            font.pixelSize: 36
            font.bold: true
            horizontalAlignment: Text.AlignHCenter
        }
        Label {
            Layout.fillWidth: true
            text: bridge.strings.app_subtitle || ""
            color: Theme.muted
            font.pixelSize: 13
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
        }
        Label {
            Layout.fillWidth: true
            text: "Choose how TBD should run on this device. You can change all of this later in Settings."
            color: Theme.text
            font.pixelSize: 14
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.maximumWidth: 720
            Layout.alignment: Qt.AlignHCenter
            radius: Theme.radius
            color: Theme.surface
            border.color: Theme.border
            SettingsForm {
                anchors.fill: parent
                anchors.margins: Theme.pad
                cfg: onboarding.cfg
            }
        }

        Button {
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: 220
            text: "Finish setup"
            onClicked: bridge.completeOnboarding(JSON.stringify(cfg))
            background: Rectangle { radius: 10; color: Theme.accentDark }
        }
    }
}
