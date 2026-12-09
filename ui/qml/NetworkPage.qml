import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Dialogs
import "."

Item {
    id: page

    FileDialog {
        id: programDialog
        title: bridge.strings.fw_program
        onAccepted: programField.text = selectedFile.toString().replace("file://", "")
    }

    FileDialog {
        id: vpnDialog
        title: bridge.strings.vpn_import
        nameFilters: ["VPN profiles (*.conf *.ovpn)", "All files (*)"]
        onAccepted: bridge.vpnImport(selectedFile.toString().replace("file://", ""))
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

            // ---- firewall ------------------------------------------------
            Card {
                Layout.fillWidth: true
                title: bridge.strings.fw_title
                subtitle: bridge.strings.net_subtitle
                accent: Theme.accent

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 10
                    Pill {
                        text: bridge.firewallState.backend || "none"
                        tone: "neutral"
                        small: true
                    }
                    Pill {
                        text: bridge.firewallState.enabled ? bridge.strings.word_on : bridge.strings.word_off
                        tone: bridge.firewallState.enabled ? "ok" : "warn"
                        small: true
                    }
                    Label {
                        Layout.fillWidth: true
                        text: bridge.firewallState.detail || ""
                        color: Theme.muted
                        font.pixelSize: Theme.fontSmall
                        elide: Text.ElideRight
                    }
                    Btn {
                        visible: bridge.firewallState.backend !== "none"
                        text: bridge.firewallState.enabled ? bridge.strings.fw_disable
                                                            : bridge.strings.fw_enable
                        onClicked: {
                            if (bridge.firewallState.enabled) {
                                firewallOffDialog.open()
                            } else {
                                bridge.firewallSetEnabled(true)
                            }
                        }
                        background: Rectangle {
                            radius: Theme.radiusSmall
                            color: bridge.firewallState.enabled ? Theme.redSoft : Theme.greenSoft
                            border.color: bridge.firewallState.enabled ? Theme.red : Theme.green
                        }
                        contentItem: Label {
                            text: parent.text
                            color: bridge.firewallState.enabled ? Theme.red : Theme.green
                            font.pixelSize: Theme.fontSmall
                            font.bold: true
                            horizontalAlignment: Text.AlignHCenter
                        }
                    }
                }

                Label {
                    visible: (bridge.firewallState.warning || "") !== ""
                    Layout.fillWidth: true
                    text: bridge.strings.fw_warning + ": " + (bridge.firewallState.warning || "")
                    color: Theme.amber
                    font.pixelSize: Theme.fontSmall
                    wrapMode: Text.WordWrap
                }
                Label {
                    visible: !bridge.firewallState.can_edit
                    Layout.fillWidth: true
                    text: bridge.strings.fw_needs_root
                    color: Theme.amber
                    font.pixelSize: Theme.fontSmall
                    wrapMode: Text.WordWrap
                }
                Label {
                    visible: bridge.firewallState.backend === "none"
                    Layout.fillWidth: true
                    text: bridge.strings.fw_no_backend
                    color: Theme.muted
                    font.pixelSize: Theme.fontBody
                }
                Label {
                    visible: bridge.firewallState.backend === "iptables"
                          || bridge.firewallState.backend === "pf"
                    Layout.fillWidth: true
                    text: bridge.strings.fw_allow_unsupported
                    color: Theme.faint
                    font.pixelSize: Theme.fontSmall
                    wrapMode: Text.WordWrap
                }
                Label {
                    visible: bridge.firewallState.backend !== "none"
                          && bridge.firewallState.backend !== "powershell"
                    Layout.fillWidth: true
                    text: bridge.strings.fw_program_unsupported
                    color: Theme.faint
                    font.pixelSize: Theme.fontSmall
                    wrapMode: Text.WordWrap
                }
            }

            // ---- rules ---------------------------------------------------
            Card {
                Layout.fillWidth: true
                title: bridge.strings.fw_rules
                accent: Theme.green

                Label {
                    visible: bridge.firewallRules.length === 0
                    text: bridge.strings.fw_no_rules
                    color: Theme.muted
                    font.pixelSize: Theme.fontBody
                }

                Repeater {
                    model: bridge.firewallRules
                    delegate: Rectangle {
                        id: ruleRow
                        required property var modelData
                        Layout.fillWidth: true
                        implicitHeight: ruleLayout.implicitHeight + 18
                        radius: Theme.radiusSmall
                        color: Theme.surfaceAlt

                        RowLayout {
                            id: ruleLayout
                            anchors.fill: parent
                            anchors.margins: 9
                            spacing: 10

                            Pill {
                                text: ruleRow.modelData.action === "block"
                                      ? bridge.strings.fw_block : bridge.strings.fw_allow
                                tone: ruleRow.modelData.action === "block" ? "strong" : "ok"
                                small: true
                            }
                            Label {
                                text: ruleRow.modelData.direction === "in"
                                      ? bridge.strings.fw_in : bridge.strings.fw_out
                                color: Theme.muted
                                font.pixelSize: Theme.fontSmall
                                width: 62
                            }
                            Label {
                                Layout.fillWidth: true
                                text: {
                                    var parts = []
                                    if (ruleRow.modelData.program)
                                        parts.push(ruleRow.modelData.program)
                                    if (ruleRow.modelData.port)
                                        parts.push(ruleRow.modelData.protocol + "/" + ruleRow.modelData.port)
                                    if (ruleRow.modelData.address)
                                        parts.push(ruleRow.modelData.address)
                                    if (ruleRow.modelData.label)
                                        parts.push("(" + ruleRow.modelData.label + ")")
                                    return parts.join("  ")
                                }
                                color: Theme.text
                                font.pixelSize: Theme.fontSmall
                                elide: Text.ElideMiddle
                            }
                            Label {
                                text: ruleRow.modelData.id
                                color: Theme.faint
                                font.pixelSize: Theme.fontSmall - 1
                                font.family: "monospace"
                                visible: page.width > 700
                            }
                            Btn {
                                text: bridge.strings.btn_delete
                                onClicked: {
                                    pendingRuleId = ruleRow.modelData.id
                                    deleteRuleDialog.open()
                                }
                                variant: "quiet"
                                small: true
                            }
                        }
                    }
                }
            }

            // ---- add rule ------------------------------------------------
            Card {
                Layout.fillWidth: true
                title: bridge.strings.fw_add_title
                accent: Theme.accent

                GridLayout {
                    Layout.fillWidth: true
                    columns: page.width > 760 ? 2 : 1
                    columnSpacing: Theme.gap
                    rowSpacing: 10

                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 4
                        Label {
                            text: bridge.strings.fw_action
                            color: Theme.muted
                            font.pixelSize: Theme.fontSmall
                        }
                        Select {
                            id: actionBox
                            Layout.fillWidth: true
                            model: bridge.firewallState.allow_rules === true
                                   ? [bridge.strings.fw_block, bridge.strings.fw_allow]
                                   : [bridge.strings.fw_block]
                        }
                    }
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 4
                        Label {
                            text: bridge.strings.fw_direction
                            color: Theme.muted
                            font.pixelSize: Theme.fontSmall
                        }
                        Select {
                            id: directionBox
                            Layout.fillWidth: true
                            model: [bridge.strings.fw_in, bridge.strings.fw_out]
                            currentIndex: 1
                        }
                    }
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 4
                        Label {
                            text: bridge.strings.fw_program
                            color: Theme.muted
                            font.pixelSize: Theme.fontSmall
                        }
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 6
                            Field {
                                id: programField
                                Layout.fillWidth: true
                                placeholderText: bridge.strings.fw_program_hint
                                enabled: bridge.firewallState.program_rules === true
                            }
                            Btn {
                                text: bridge.strings.btn_browse
                                enabled: bridge.firewallState.program_rules === true
                                onClicked: programDialog.open()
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
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 4
                        Label {
                            text: bridge.strings.fw_port
                            color: Theme.muted
                            font.pixelSize: Theme.fontSmall
                        }
                        Field {
                            id: portField
                            Layout.fillWidth: true
                            placeholderText: bridge.strings.fw_port_hint
                        }
                    }
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 4
                        Label {
                            text: bridge.strings.fw_protocol
                            color: Theme.muted
                            font.pixelSize: Theme.fontSmall
                        }
                        Select {
                            id: protocolBox
                            Layout.fillWidth: true
                            model: ["tcp", "udp", "any"]
                        }
                    }
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 4
                        Label {
                            text: bridge.strings.fw_address
                            color: Theme.muted
                            font.pixelSize: Theme.fontSmall
                        }
                        Field {
                            id: addressField
                            Layout.fillWidth: true
                            placeholderText: bridge.strings.fw_address_hint
                        }
                    }
                    ColumnLayout {
                        Layout.fillWidth: true
                        Layout.columnSpan: page.width > 760 ? 2 : 1
                        spacing: 4
                        Label {
                            text: bridge.strings.fw_label
                            color: Theme.muted
                            font.pixelSize: Theme.fontSmall
                        }
                        Field {
                            id: labelField
                            Layout.fillWidth: true
                        }
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 10
                    Btn {
                        text: bridge.strings.btn_apply
                        enabled: bridge.firewallState.can_edit === true
                        onClicked: bridge.firewallAdd(JSON.stringify({
                            action: actionBox.currentIndex === 1 ? "allow" : "block",
                            direction: directionBox.currentIndex === 0 ? "in" : "out",
                            program: programField.text,
                            port: portField.text,
                            protocol: protocolBox.currentText,
                            address: addressField.text,
                            label: labelField.text
                        }))
                        background: Rectangle {
                            radius: Theme.radiusSmall
                            color: enabled ? Theme.accentSoft : Theme.surfaceAlt
                            border.color: enabled ? Theme.accent : Theme.border
                        }
                        contentItem: Label {
                            text: parent.text
                            color: parent.enabled ? Theme.accent : Theme.faint
                            font.pixelSize: Theme.fontBody
                            font.bold: true
                            horizontalAlignment: Text.AlignHCenter
                        }
                    }
                    Label {
                        Layout.fillWidth: true
                        text: bridge.firewallError
                        color: Theme.red
                        font.pixelSize: Theme.fontSmall
                        elide: Text.ElideRight
                    }
                }

                Label {
                    visible: bridge.firewallCommand !== ""
                    Layout.fillWidth: true
                    text: bridge.strings.fw_command + ": " + bridge.firewallCommand
                    color: Theme.faint
                    font.pixelSize: Theme.fontSmall - 1
                    font.family: "monospace"
                    wrapMode: Text.WrapAnywhere
                }
            }

            // ---- bans ----------------------------------------------------
            Card {
                Layout.fillWidth: true
                title: bridge.strings.bans_title
                subtitle: bridge.strings.bans_hint
                accent: Theme.red

                Label {
                    visible: bridge.bans.length === 0
                    text: bridge.strings.bans_empty
                    color: Theme.muted
                    font.pixelSize: Theme.fontBody
                }
                Repeater {
                    model: bridge.bans
                    delegate: RowLayout {
                        required property var modelData
                        Layout.fillWidth: true
                        spacing: 10
                        Label {
                            text: modelData.ip
                            color: Theme.text
                            font.pixelSize: Theme.fontBody
                            font.family: "monospace"
                            width: 140
                        }
                        Label {
                            text: bridge.strings.bans_hits + ": " + modelData.count
                            color: Theme.muted
                            font.pixelSize: Theme.fontSmall
                            Layout.fillWidth: true
                        }
                        Label {
                            text: bridge.strings.bans_expires + ": " + Math.round(modelData.remaining / 60) + "m"
                            color: Theme.faint
                            font.pixelSize: Theme.fontSmall
                        }
                        Btn {
                            text: bridge.strings.btn_unban
                            onClicked: bridge.unban(modelData.ip)
                            background: Rectangle {
                                radius: 6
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
            }

            // ---- vpn -----------------------------------------------------
            Card {
                Layout.fillWidth: true
                title: bridge.strings.vpn_title
                subtitle: bridge.strings.vpn_hint
                accent: Theme.accent

                Label {
                    visible: bridge.vpn.supported !== true
                    Layout.fillWidth: true
                    text: bridge.vpn.reason || bridge.strings.vpn_unsupported
                    color: Theme.muted
                    font.pixelSize: Theme.fontBody
                    wrapMode: Text.WordWrap
                }
                Label {
                    visible: bridge.vpn.supported !== true
                    Layout.fillWidth: true
                    text: bridge.strings.vpn_driver_hint
                    color: Theme.faint
                    font.pixelSize: Theme.fontSmall
                    wrapMode: Text.WordWrap
                }
                Label {
                    visible: bridge.vpn.supported === true
                             && (bridge.vpn.tunnels || []).length === 0
                    Layout.fillWidth: true
                    text: bridge.strings.vpn_empty
                    color: Theme.muted
                    font.pixelSize: Theme.fontBody
                    wrapMode: Text.WordWrap
                }
                Repeater {
                    model: bridge.vpn.tunnels || []
                    delegate: Rectangle {
                        id: tunnelRow
                        required property var modelData
                        Layout.fillWidth: true
                        implicitHeight: tunnelLayout.implicitHeight + 18
                        radius: Theme.radiusSmall
                        color: Theme.surfaceAlt

                        RowLayout {
                            id: tunnelLayout
                            anchors.fill: parent
                            anchors.margins: 9
                            spacing: 10
                            Pill {
                                text: tunnelRow.modelData.active ? bridge.strings.vpn_active
                                                                 : bridge.strings.vpn_inactive
                                tone: tunnelRow.modelData.active ? "ok" : "neutral"
                                small: true
                            }
                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 2
                                Label {
                                    text: tunnelRow.modelData.name
                                    color: Theme.text
                                    font.pixelSize: Theme.fontBody
                                    font.family: "monospace"
                                }
                                Label {
                                    Layout.fillWidth: true
                                    text: (tunnelRow.modelData.kind || "")
                                          + (tunnelRow.modelData.interface
                                             && tunnelRow.modelData.interface !== tunnelRow.modelData.name
                                             ? "  ·  " + tunnelRow.modelData.interface : "")
                                          + ((tunnelRow.modelData.error || "") !== ""
                                             ? "  ·  " + tunnelRow.modelData.error : "")
                                          + (tunnelRow.modelData.driver === false
                                             && (tunnelRow.modelData.driver_reason || "") !== ""
                                             ? "  ·  " + tunnelRow.modelData.driver_reason : "")
                                    color: (tunnelRow.modelData.error || "") !== ""
                                           ? Theme.amber : Theme.muted
                                    font.pixelSize: Theme.fontSmall
                                    elide: Text.ElideRight
                                }
                            }
                            Label {
                                readonly property int count: (tunnelRow.modelData.peers || []).length
                                text: count + " " + (count === 1 ? bridge.strings.vpn_peer
                                                                : bridge.strings.vpn_peers)
                                color: Theme.muted
                                font.pixelSize: Theme.fontSmall
                                visible: page.width > 620
                                         && tunnelRow.modelData.peers_available === true
                            }
                            Btn {
                                visible: (tunnelRow.modelData.endpoints || []).length > 1
                                text: bridge.strings.vpn_switch
                                onClicked: bridge.vpnSwitch(tunnelRow.modelData.name)
                                ToolTip.visible: hovered
                                ToolTip.text: bridge.strings.vpn_switch_hint
                                background: Rectangle {
                                    radius: 6
                                    color: Theme.surface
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
                                text: tunnelRow.modelData.active ? bridge.strings.vpn_down
                                                                 : bridge.strings.vpn_up
                                onClicked: tunnelRow.modelData.active
                                           ? bridge.vpnDown(tunnelRow.modelData.name)
                                           : bridge.vpnUp(tunnelRow.modelData.name)
                                enabled: tunnelRow.modelData.active === true
                                         || tunnelRow.modelData.driver !== false
                                opacity: enabled ? 1.0 : 0.45
                                ToolTip.visible: hovered && !enabled
                                ToolTip.text: tunnelRow.modelData.driver_reason
                                              || bridge.strings.vpn_driver_missing
                                background: Rectangle {
                                    radius: 6
                                    color: Theme.surface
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
                }

                Label {
                    Layout.fillWidth: true
                    visible: ((bridge.vpn.protection || {}).tunnel || "") !== ""
                             && (bridge.vpn.protection || {}).armed !== true
                    text: bridge.strings.vpn_unprotected
                    color: Theme.amber
                    font.pixelSize: Theme.fontSmall
                    wrapMode: Text.WordWrap
                }

                // The kill switch is one switch, not one per tunnel: only one
                // tunnel can be the one traffic is allowed through.
                Rectangle {
                    Layout.fillWidth: true
                    visible: (bridge.vpn.killswitch || {}).available === true
                    implicitHeight: killRow.implicitHeight + 18
                    radius: Theme.radiusSmall
                    color: Theme.surfaceAlt

                    RowLayout {
                        id: killRow
                        anchors.fill: parent
                        anchors.margins: 9
                        spacing: 10
                        Pill {
                            text: (bridge.vpn.killswitch || {}).armed === true
                                  ? bridge.strings.word_on : bridge.strings.word_off
                            tone: (bridge.vpn.killswitch || {}).armed === true
                                  ? "ok" : "neutral"
                            small: true
                        }
                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 2
                            Label {
                                text: bridge.strings.vpn_killswitch
                                color: Theme.text
                                font.pixelSize: Theme.fontBody
                            }
                            Label {
                                Layout.fillWidth: true
                                text: (bridge.vpn.killswitch || {}).armed === true
                                      ? ((bridge.vpn.killswitch || {}).detail
                                         || bridge.strings.vpn_killswitch_hint)
                                      : bridge.strings.vpn_killswitch_hint
                                color: Theme.muted
                                font.pixelSize: Theme.fontSmall
                                wrapMode: Text.WordWrap
                            }
                        }
                        Toggle {
                            checked: (bridge.vpn.killswitch || {}).armed === true
                            enabled: (bridge.vpn.killswitch || {}).can_edit === true
                                     || (bridge.vpn.killswitch || {}).armed === true
                            onToggled: bridge.vpnKillSwitch(checked)
                        }
                    }
                }
                Label {
                    visible: (bridge.vpn.killswitch || {}).available === true
                             && (bridge.vpn.killswitch || {}).can_edit !== true
                    Layout.fillWidth: true
                    text: bridge.strings.vpn_needs_root
                    color: Theme.amber
                    font.pixelSize: Theme.fontSmall
                    wrapMode: Text.WordWrap
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 10
                    Label {
                        Layout.fillWidth: true
                        text: (bridge.vpn.ip_check || {}).enabled === true
                              ? bridge.strings.vpn_public_ip
                              : ((bridge.vpn.tunnels || []).length
                                 ? bridge.strings.vpn_ip_off : "")
                        color: Theme.muted
                        font.pixelSize: Theme.fontSmall
                        wrapMode: Text.WordWrap
                    }
                    Btn {
                        visible: (bridge.vpn.ip_check || {}).enabled === true
                        text: bridge.strings.vpn_check
                        onClicked: bridge.vpnPublicIp()
                        background: Rectangle {
                            radius: 6
                            color: Theme.surface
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
                    Label {
                        Layout.fillWidth: true
                        text: (bridge.vpn.dns || []).length
                              ? bridge.strings.vpn_dns + ": "
                                + (bridge.vpn.dns || []).map(function (item) {
                                      return item.server;
                                  }).join(", ")
                              : ""
                        color: Theme.muted
                        font.pixelSize: Theme.fontSmall
                        elide: Text.ElideRight
                    }
                    Btn {
                        text: bridge.strings.vpn_import
                        onClicked: vpnDialog.open()
                        background: Rectangle {
                            radius: 6
                            color: Theme.surface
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
        }
    }

    property string pendingRuleId: ""

    Dialog {
        id: deleteRuleDialog
        anchors.centerIn: parent
        modal: true
        title: bridge.strings.btn_delete
        standardButtons: Dialog.Ok | Dialog.Cancel
        width: Math.min(420, page.width - 40)
        onAccepted: bridge.firewallDelete(page.pendingRuleId)
        contentItem: Item {
            implicitWidth: 380
            implicitHeight: deleteText.implicitHeight + 28
            Label {
                id: deleteText
                x: 14
                y: 14
                width: parent.width - 28
                text: bridge.strings.fw_delete_confirm
                color: Theme.text
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }
        }
        background: Rectangle { color: Theme.surface; radius: Theme.radius; border.color: Theme.border }
    }

    Dialog {
        id: firewallOffDialog
        anchors.centerIn: parent
        modal: true
        title: bridge.strings.fw_disable
        standardButtons: Dialog.Ok | Dialog.Cancel
        width: Math.min(460, page.width - 40)
        onAccepted: bridge.firewallSetEnabled(false)
        contentItem: Item {
            implicitWidth: 420
            implicitHeight: offText.implicitHeight + 28
            Label {
                id: offText
                x: 14
                y: 14
                width: parent.width - 28
                text: bridge.strings.fw_disabled_warning
                color: Theme.text
                font.pixelSize: Theme.fontBody
                wrapMode: Text.WordWrap
            }
        }
        background: Rectangle { color: Theme.surface; radius: Theme.radius; border.color: Theme.border }
    }
}
