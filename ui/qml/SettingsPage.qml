import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

Item {
    id: page
    property var cfg: JSON.parse(JSON.stringify(bridge.settings))
    property var integrations: bridge.integrations

    Connections {
        target: bridge
        function onSettingsChanged() {
            page.cfg = JSON.parse(JSON.stringify(bridge.settings))
            page.integrations = bridge.integrations
        }
    }

    function save() {
        bridge.saveSettings(JSON.stringify(page.cfg))
    }

    // One settings row: label column, control on the far end, hairline under.
    component Row: Rectangle {
        property string title: ""
        property string description: ""
        // A third line for measured numbers, so a claim on this screen can be
        // checked instead of taken on trust.
        property string footnote: ""
        property bool divider: true
        default property alias content: inner.data

        Layout.fillWidth: true
        color: "transparent"
        implicitHeight: inner.implicitHeight + (divider ? 20 : 4)

        RowLayout {
            id: inner
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            spacing: 12
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 2
                Label {
                    text: parent.parent.parent.title
                    color: Theme.text
                    font.pixelSize: Theme.fontBody
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Label {
                    visible: parent.parent.parent.description !== ""
                    text: parent.parent.parent.description
                    color: Theme.muted
                    font.pixelSize: Theme.fontSmall
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Label {
                    visible: parent.parent.parent.footnote !== ""
                    text: parent.parent.parent.footnote
                    color: Theme.faint
                    font.pixelSize: Theme.fontSmall
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
            }
        }
        Rectangle {
            visible: parent.divider
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            height: 1
            color: Theme.border
        }
    }
ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.pad
        spacing: Theme.gap

        PageHeader {
            title: bridge.strings.set_title
            Btn {
                text: bridge.strings.btn_reset
                variant: "quiet"
                onClicked: bridge.resetSettings()
            }
            Btn {
                text: bridge.strings.btn_save
                variant: "primary"
                onClicked: page.save()
            }
        }
ScrollView {
            Layout.fillWidth: true
            Layout.fillHeight: true
            contentWidth: availableWidth
            clip: true

            ColumnLayout {
                width: page.width - Theme.pad * 2
                spacing: Theme.gap

                // ---- general ------------------------------------------
                Card {
                    Layout.fillWidth: true
                    title: bridge.strings.set_general
                    accent: Theme.accent

                    Row {
                        title: bridge.strings.set_language
                        Select {
                            Layout.preferredWidth: 190
                            model: ["English", "العربية"]
                            currentIndex: page.cfg.language === "ar" ? 1 : 0
                            onActivated: page.cfg.language = index === 1 ? "ar" : "en"
                        }
                    }
                    Row {
                        title: bridge.strings.set_theme
                        Select {
                            Layout.preferredWidth: 190
                            model: [bridge.strings.set_theme_dark, bridge.strings.set_theme_light,
                                    bridge.strings.set_theme_system]
                            currentIndex: Math.max(0, ["dark", "light", "system"].indexOf(page.cfg.theme))
                            onActivated: {
                                page.cfg.theme = ["dark", "light", "system"][index]
                                bridge.applyTheme(page.cfg.theme)
                            }
                        }
                    }
                    Row {
                        title: bridge.strings.set_autostart
                        description: bridge.strings.set_autostart_desc
                        Toggle {
                            checked: page.cfg.auto_start === true
                            onToggled: page.cfg.auto_start = checked
                        }
                    }
                    Row {
                        title: bridge.strings.set_minimized
                        Toggle {
                            checked: page.cfg.start_minimized === true
                            onToggled: page.cfg.start_minimized = checked
                        }
                    }
                }

                // ---- detection ----------------------------------------
                Card {
                    Layout.fillWidth: true
                    title: bridge.strings.set_detection
                    accent: Theme.green

                    Row {
                        title: bridge.strings.set_autokill
                        description: bridge.strings.set_autokill_desc
                        Toggle {
                            checked: page.cfg.auto_kill !== false
                            onToggled: page.cfg.auto_kill = checked
                        }
                    }
                    Row {
                        title: bridge.strings.set_sensitivity
                        Select {
                            Layout.preferredWidth: 190
                            model: [bridge.strings.set_sens_normal, bridge.strings.set_sens_high,
                                    bridge.strings.set_sens_strict]
                            currentIndex: Math.max(0, ["Normal", "High", "Strict"].indexOf(page.cfg.sensitivity))
                            onActivated: page.cfg.sensitivity = ["Normal", "High", "Strict"][index]
                        }
                    }
                    Row {
                        title: bridge.strings.set_signatures
                        description: bridge.strings.set_signatures_desc
                        Toggle {
                            checked: page.cfg.use_signatures === true
                            onToggled: page.cfg.use_signatures = checked
                        }
                    }
                    Row {
                        title: bridge.strings.set_model
                        description: bridge.strings.set_model_desc
                        // The reason wins over the numbers: a switch that is on
                        // and producing nothing has to say so here.
                        footnote: bridge.mlStatus !== "" ? bridge.mlStatus
                                                          : bridge.strings.set_model_numbers
                        Toggle {
                            checked: page.cfg.use_ml_model === true
                            onToggled: page.cfg.use_ml_model = checked
                        }
                    }
                    Row {
                        title: bridge.strings.set_live
                        description: bridge.strings.set_live_desc
                        Toggle {
                            checked: {
                                for (var i = 0; i < bridge.shields.length; i++) {
                                    if (bridge.shields[i].key === "live") return bridge.shields[i].enabled
                                }
                                return false
                            }
                            onToggled: bridge.setShield("live", checked)
                        }
                    }
                }

                // ---- canaries -----------------------------------------
                Card {
                    Layout.fillWidth: true
                    title: bridge.strings.set_canary
                    subtitle: bridge.strings.set_canary_desc
                    accent: Theme.amber

                    Flow {
                        Layout.fillWidth: true
                        spacing: 14
                        Repeater {
                            model: [
                                { key: "desktop", label: bridge.strings.canary_desktop },
                                { key: "documents", label: bridge.strings.canary_documents },
                                { key: "downloads", label: bridge.strings.canary_downloads },
                                { key: "pictures", label: bridge.strings.canary_pictures }
                            ]
                            delegate: Check {
                                required property var modelData
                                text: modelData.label
                                checked: page.cfg.canary_locations
                                         ? page.cfg.canary_locations[modelData.key] !== false : true
                                onToggled: {
                                    var map = page.cfg.canary_locations || {}
                                    map[modelData.key] = checked
                                    page.cfg.canary_locations = map
                                }
                            }
                        }
                    }
                    Row {
                        title: bridge.strings.set_canary_extra
                        description: bridge.strings.set_canary_extra_hint
                        Field {
                            Layout.preferredWidth: 240
                            text: (page.cfg.canary_extra_dirs || []).join(",")
                            onEditingFinished: page.cfg.canary_extra_dirs =
                                text.split(",").map(function (item) { return item.trim() })
                                    .filter(function (item) { return item !== "" })
                        }
                    }
                }

                // ---- performance --------------------------------------
                Card {
                    Layout.fillWidth: true
                    title: bridge.strings.set_performance
                    accent: Theme.accent

                    Row {
                        title: bridge.strings.set_lightweight
                        description: bridge.strings.set_lightweight_desc
                        Toggle {
                            checked: page.cfg.lightweight === true
                            onToggled: page.cfg.lightweight = checked
                        }
                    }
                    Row {
                        title: bridge.strings.set_poll
                        NumberBox {
                            Layout.preferredWidth: 130
                            from: 1
                            to: 10
                            value: Math.round((page.cfg.poll_seconds || 1.0) * 10) / 10
                            onValueModified: page.cfg.poll_seconds = value
                        }
                    }
                    Row {
                        title: bridge.strings.set_telemetry
                        NumberBox {
                            Layout.preferredWidth: 130
                            from: 1
                            to: 30
                            value: Math.round(page.cfg.telemetry_seconds || 2)
                            onValueModified: page.cfg.telemetry_seconds = value
                        }
                    }
                }

                // ---- integrations -------------------------------------
                Card {
                    Layout.fillWidth: true
                    title: bridge.strings.set_integrations
                    accent: Theme.red

                    Row {
                        title: bridge.strings.bf_title
                        description: bridge.strings.bf_desc
                        Toggle {
                            checked: page.cfg.brute_force && page.cfg.brute_force.enabled === true
                            onToggled: {
                                var block = page.cfg.brute_force || {}
                                block.enabled = checked
                                page.cfg.brute_force = block
                            }
                        }
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 10
                        Label {
                            text: bridge.strings.bf_threshold
                            color: Theme.muted
                            font.pixelSize: Theme.fontSmall
                            Layout.fillWidth: true
                        }
                        NumberBox {
                            from: 2
                            to: 50
                            value: page.cfg.brute_force ? (page.cfg.brute_force.threshold || 5) : 5
                            onValueModified: {
                                var block = page.cfg.brute_force || {}
                                block.threshold = value
                                page.cfg.brute_force = block
                            }
                        }
                        Label {
                            text: bridge.strings.bf_ban_minutes
                            color: Theme.muted
                            font.pixelSize: Theme.fontSmall
                        }
                        NumberBox {
                            from: 5
                            to: 1440
                            value: page.cfg.brute_force ? (page.cfg.brute_force.ban_minutes || 60) : 60
                            onValueModified: {
                                var block = page.cfg.brute_force || {}
                                block.ban_minutes = value
                                page.cfg.brute_force = block
                            }
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        text: bridge.strings.bf_source + ": " + (page.integrations.guard_source || "-")
                              + (page.integrations.guard_reason
                                 ? "  (" + page.integrations.guard_reason + ")" : "")
                        color: Theme.faint
                        font.pixelSize: Theme.fontSmall
                        wrapMode: Text.WordWrap
                    }

                    Rectangle {
                        Layout.fillWidth: true
                        height: 1
                        color: Theme.border
                    }

                    Row {
                        title: bridge.strings.set_telegram
                        description: bridge.strings.set_telegram_desc
                        Toggle {
                            checked: page.cfg.telegram && page.cfg.telegram.enabled === true
                            onToggled: {
                                var block = page.cfg.telegram || {}
                                block.enabled = checked
                                page.cfg.telegram = block
                            }
                        }
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 8
                        Field {
                            Layout.fillWidth: true
                            placeholderText: bridge.strings.set_telegram_token
                            text: page.cfg.telegram ? (page.cfg.telegram.token || "") : ""
                            echoMode: TextInput.Password
                            onEditingFinished: {
                                var block = page.cfg.telegram || {}
                                block.token = text
                                page.cfg.telegram = block
                            }
                        }
                        Field {
                            Layout.preferredWidth: 150
                            placeholderText: bridge.strings.set_telegram_chat
                            text: page.cfg.telegram ? (page.cfg.telegram.chat_id || "") : ""
                            onEditingFinished: {
                                var block = page.cfg.telegram || {}
                                block.chat_id = text
                                page.cfg.telegram = block
                            }
                        }
                        Btn {
                            text: bridge.strings.set_telegram_test
                            onClicked: bridge.telegramTest()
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
                        height: 1
                        color: Theme.border
                    }

                    Row {
                        title: bridge.strings.set_panel
                        description: bridge.strings.set_panel_desc
                        Toggle {
                            checked: page.integrations.panel_running === true
                            onToggled: bridge.panelToggle(checked)
                        }
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 8
                        visible: page.integrations.panel_running === true
                        Label {
                            Layout.fillWidth: true
                            text: bridge.strings.set_panel_running + ": "
                                  + (page.integrations.panel_url || "")
                            color: Theme.accent
                            font.pixelSize: Theme.fontSmall
                            elide: Text.ElideMiddle
                        }
                        Btn {
                            text: bridge.strings.set_panel_token_new
                            onClicked: bridge.panelRotateToken()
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
                        height: 1
                        color: Theme.border
                    }

                    Row {
                        title: bridge.strings.set_mobile
                        description: bridge.strings.set_mobile_desc
                        Toggle {
                            checked: page.integrations.mobile_running === true
                            onToggled: bridge.mobileToggle(checked)
                        }
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 8
                        visible: page.integrations.mobile_running === true
                        Label {
                            Layout.fillWidth: true
                            text: bridge.strings.set_mobile_running + ": "
                                  + (page.integrations.mobile_url || "")
                            color: Theme.accent
                            font.pixelSize: Theme.fontSmall
                            elide: Text.ElideMiddle
                        }
                        Btn {
                            text: bridge.strings.set_mobile_pair
                            onClicked: bridge.mobilePair()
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
                    Label {
                        Layout.fillWidth: true
                        visible: (page.integrations.mobile_code || "") !== ""
                        text: bridge.strings.set_mobile_code + ": "
                              + (page.integrations.mobile_code || "")
                        color: Theme.text
                        font.pixelSize: Theme.fontTitle
                        font.letterSpacing: 2
                    }
                    Label {
                        Layout.fillWidth: true
                        visible: (page.integrations.mobile_devices || []).length === 0
                        text: bridge.strings.set_mobile_none
                        color: Theme.faint
                        font.pixelSize: Theme.fontSmall
                        wrapMode: Text.WordWrap
                    }
                    Repeater {
                        model: page.integrations.mobile_devices || []
                        delegate: RowLayout {
                            required property var modelData
                            Layout.fillWidth: true
                            spacing: 8
                            Label {
                                Layout.fillWidth: true
                                text: (modelData.label || "phone") + "   " + (modelData.created || "")
                                color: Theme.faint
                                font.pixelSize: Theme.fontSmall
                            }
                            Btn {
                                text: bridge.strings.set_mobile_revoke
                                onClicked: bridge.mobileRevoke(modelData.id)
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
                    }
                    Rectangle {
                        Layout.fillWidth: true
                        height: 1
                        color: Theme.border
                    }

                    Row {
                        title: bridge.strings.set_feeds
                        description: bridge.strings.set_feeds_desc
                        Toggle {
                            checked: page.cfg.feeds && page.cfg.feeds.enabled === true
                            onToggled: {
                                var block = page.cfg.feeds || {}
                                block.enabled = checked
                                page.cfg.feeds = block
                            }
                        }
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 8
                        Label {
                            Layout.fillWidth: true
                            text: bridge.strings.set_feeds_last + ": "
                                  + (page.integrations.feeds_last || bridge.strings.set_feeds_never)
                                  + "   ·   " + bridge.strings.set_feeds_count + ": "
                                  + (page.integrations.feeds_count || 0)
                            color: Theme.faint
                            font.pixelSize: Theme.fontSmall
                        }
                        Btn {
                            text: bridge.strings.set_feeds_sync
                            onClicked: bridge.feedsSync()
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
                }

                Label {
                    Layout.fillWidth: true
                    text: bridge.strings.set_restart
                    color: Theme.faint
                    font.pixelSize: Theme.fontSmall
                    wrapMode: Text.WordWrap
                    bottomPadding: Theme.pad
                }
            }
        }
    }
}
