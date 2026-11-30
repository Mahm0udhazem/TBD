import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

Item {
    id: settingsPage
    property var cfg: JSON.parse(JSON.stringify(bridge.settings))

    Connections {
        target: bridge
        function onSettingsChanged() { cfg = JSON.parse(JSON.stringify(bridge.settings)) }
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.pad
        spacing: 12

        Label { text: bridge.strings.settings_title || "Settings"; color: Theme.text; font.pixelSize: 16; font.bold: true }

        SettingsForm {
            Layout.fillWidth: true
            Layout.fillHeight: true
            cfg: settingsPage.cfg
        }

        RowLayout {
            Layout.fillWidth: true
            Button {
                Layout.fillWidth: true
                text: bridge.strings.btn_save_settings || "Save settings"
                onClicked: bridge.saveSettings(JSON.stringify(cfg))
                background: Rectangle { radius: 8; color: "#2b8a3e" }
            }
            Button {
                Layout.fillWidth: true
                text: bridge.strings.btn_reset_settings || "Reset to defaults"
                onClicked: bridge.resetSettings()
                background: Rectangle { radius: 8; color: Theme.surfaceAlt }
            }
        }
    }
}
