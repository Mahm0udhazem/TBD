import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

Flickable {
    id: form
    property var cfg: ({})
    clip: true
    contentHeight: column.implicitHeight
    contentWidth: width

    ColumnLayout {
        id: column
        width: form.width
        spacing: 12

        Rectangle {
            Layout.fillWidth: true
            implicitHeight: general.implicitHeight + 2 * Theme.pad
            radius: Theme.radius
            color: Theme.surface
            border.color: Theme.border
            ColumnLayout {
                id: general
                anchors.fill: parent
                anchors.margins: Theme.pad
                spacing: 12
                Label { text: bridge.strings.settings_section_general || "General"; color: Theme.accent; font.bold: true; font.pixelSize: 13 }

                RowLayout {
                    Layout.fillWidth: true
                    ColumnLayout {
                        Layout.fillWidth: true
                        Label { text: bridge.strings.settings_autostart || "Start with Windows"; color: Theme.text; font.pixelSize: 12 }
                        Label { text: bridge.strings.settings_autostart_desc || ""; color: Theme.muted; font.pixelSize: 10; wrapMode: Text.WordWrap; Layout.fillWidth: true }
                    }
                    Switch { checked: cfg.auto_start || false; onToggled: cfg.auto_start = checked }
                }

                RowLayout {
                    Layout.fillWidth: true
                    Label { text: bridge.strings.settings_language || "Language"; color: Theme.text; Layout.fillWidth: true }
                    ComboBox {
                        model: ["English", "العربية (Arabic)"]
                        currentIndex: cfg.language === "ar" ? 1 : 0
                        onActivated: cfg.language = index === 1 ? "ar" : "en"
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    Label { text: bridge.strings.settings_theme || "Theme"; color: Theme.text; Layout.fillWidth: true }
                    ComboBox {
                        model: ["Dark", "Light", "System"]
                        currentIndex: Math.max(0, ["Dark", "Light", "System"].indexOf(cfg.theme || "Dark"))
                        onActivated: cfg.theme = currentText
                    }
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            implicitHeight: defense.implicitHeight + 2 * Theme.pad
            radius: Theme.radius
            color: Theme.surface
            border.color: Theme.border
            ColumnLayout {
                id: defense
                anchors.fill: parent
                anchors.margins: Theme.pad
                spacing: 12
                Label { text: bridge.strings.settings_section_defense || "Defense"; color: Theme.accent; font.bold: true; font.pixelSize: 13 }

                RowLayout {
                    Layout.fillWidth: true
                    ColumnLayout {
                        Layout.fillWidth: true
                        Label { text: bridge.strings.settings_autokill || "Automatically terminate threats"; color: Theme.text; font.pixelSize: 12 }
                        Label { text: bridge.strings.settings_autokill_desc || ""; color: Theme.muted; font.pixelSize: 10; wrapMode: Text.WordWrap; Layout.fillWidth: true }
                    }
                    Switch { checked: cfg.auto_kill !== false; onToggled: cfg.auto_kill = checked }
                }

                RowLayout {
                    Layout.fillWidth: true
                    ColumnLayout {
                        Layout.fillWidth: true
                        Label { text: "Use offline signatures"; color: Theme.text; font.pixelSize: 12 }
                        Label { text: "Optional local hash and YARA layer. Signature-free detection stays active when off."; color: Theme.muted; font.pixelSize: 10; wrapMode: Text.WordWrap; Layout.fillWidth: true }
                    }
                    Switch { checked: cfg.use_signatures === true; onToggled: cfg.use_signatures = checked }
                }

                RowLayout {
                    Layout.fillWidth: true
                    ColumnLayout {
                        Layout.fillWidth: true
                        Label { text: "Block network per process"; color: Theme.text; font.pixelSize: 12 }
                        Label { text: "Offline firewall rule for any process that opens a suspicious connection."; color: Theme.muted; font.pixelSize: 10; wrapMode: Text.WordWrap; Layout.fillWidth: true }
                    }
                    Switch { checked: cfg.per_process_firewall !== false; onToggled: cfg.per_process_firewall = checked }
                }

                RowLayout {
                    Layout.fillWidth: true
                    Label { text: bridge.strings.settings_sensitivity || "Sensitivity"; color: Theme.text; Layout.fillWidth: true }
                    ComboBox {
                        model: ["Normal", "High", "Strict"]
                        currentIndex: Math.max(0, ["Normal", "High", "Strict"].indexOf(cfg.sensitivity || "Normal"))
                        onActivated: cfg.sensitivity = currentText
                    }
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            implicitHeight: canary.implicitHeight + 2 * Theme.pad
            radius: Theme.radius
            color: Theme.surface
            border.color: Theme.border
            ColumnLayout {
                id: canary
                anchors.fill: parent
                anchors.margins: Theme.pad
                spacing: 8
                Label { text: bridge.strings.settings_section_canary || "Canary decoys"; color: Theme.accent; font.bold: true; font.pixelSize: 13 }
                Repeater {
                    model: [
                        { key: "desktop", label: bridge.strings.canary_desktop || "Desktop" },
                        { key: "documents", label: bridge.strings.canary_documents || "Documents" },
                        { key: "downloads", label: bridge.strings.canary_downloads || "Downloads" },
                        { key: "pictures", label: bridge.strings.canary_pictures || "Pictures" }
                    ]
                    CheckBox {
                        text: modelData.label
                        checked: cfg.canary_locations && cfg.canary_locations[modelData.key] !== false
                        onToggled: {
                            var c = cfg.canary_locations || {}
                            c[modelData.key] = checked
                            cfg.canary_locations = c
                        }
                    }
                }
            }
        }
    }
}
