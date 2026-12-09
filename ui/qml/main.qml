import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Dialogs
import "."

ApplicationWindow {
    id: root
    visible: true
    width: 1320
    height: 840
    minimumWidth: 380
    minimumHeight: 560
    title: "TBD " + bridge.version
    color: Theme.bg
    LayoutMirroring.enabled: bridge.isRTL
    LayoutMirroring.childrenInherit: true

    property string page: "overview"
    property var navGroups: [
        { title: bridge.strings.section_monitor, items: [
            { key: "overview", label: bridge.strings.nav_monitor, glyph: "◉" },
            { key: "processes", label: bridge.strings.nav_processes, glyph: "▤" },
            { key: "activity", label: bridge.strings.nav_activity, glyph: "≡" }
        ]},
        { title: bridge.strings.section_control, items: [
            { key: "network", label: bridge.strings.nav_network, glyph: "↔" },
            { key: "scanner", label: bridge.strings.nav_scanner, glyph: "◎" },
            { key: "quarantine", label: bridge.strings.nav_quarantine, glyph: "◈" }
        ]},
        { title: bridge.strings.section_system, items: [
            { key: "settings", label: bridge.strings.nav_settings, glyph: "⚙" },
            { key: "about", label: bridge.strings.nav_about, glyph: "ⓘ" }
        ]}
    ]

    function open(name) {
        page = name
        bridge.setPage(name)
        drawer.close()
    }

    Component.onCompleted: bridge.setPage(page)

    // ---- toast -----------------------------------------------------------
    Rectangle {
        id: toastBox
        property string message: ""
        property string tone: "neutral"
        visible: message !== ""
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: parent.bottom
        anchors.bottomMargin: 24
        width: Math.min(parent.width - 48, textItem.implicitWidth + 40)
        height: textItem.implicitHeight + 24
        radius: Theme.radiusSmall
        color: tone === "ERROR" ? Theme.redSoft : Theme.surfaceAlt
        border.width: 1
        border.color: tone === "ERROR" ? Theme.red : Theme.border
        z: 100
        opacity: visible ? 1 : 0
        Behavior on opacity { NumberAnimation { duration: 160 } }
        Label {
            id: textItem
            anchors.centerIn: parent
            width: parent.width - 32
            text: toastBox.message
            color: toastBox.tone === "ERROR" ? Theme.red : Theme.text
            font.pixelSize: Theme.fontBody
            wrapMode: Text.WordWrap
            horizontalAlignment: Text.AlignHCenter
        }
        Timer {
            id: toastTimer
            interval: 4200
            onTriggered: toastBox.message = ""
        }
    }

    Connections {
        target: bridge
        function onPageRequested(name) { root.open(name) }
        function onToast(tone, message) {
            toastBox.tone = tone
            toastBox.message = message
            toastTimer.restart()
        }
    }

    // ---- header ----------------------------------------------------------
    header: Rectangle {
        height: 60
        color: Theme.surface
        Rectangle {
            anchors.bottom: parent.bottom
            width: parent.width
            height: 1
            color: Theme.border
        }

        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: Theme.pad
            anchors.rightMargin: Theme.pad
            spacing: 12

            ToolButton {
                visible: root.width < Theme.narrowBreakpoint
                text: "☰"
                font.pixelSize: 18
                onClicked: drawer.open()
                contentItem: Label {
                    text: parent.text
                    color: Theme.text
                    font.pixelSize: 18
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
                background: Rectangle { color: "transparent" }
            }

            Image {
                visible: bridge.logoPath !== ""
                source: bridge.logoPath
                sourceSize.width: 30
                sourceSize.height: 30
                Layout.preferredWidth: 30
                Layout.preferredHeight: 30
                fillMode: Image.PreserveAspectFit
            }
            Rectangle {
                visible: bridge.logoPath === ""
                width: 30
                height: 30
                radius: 8
                color: Theme.accentSoft
                border.color: Theme.accent
                Label {
                    anchors.centerIn: parent
                    text: "T"
                    color: Theme.accent
                    font.bold: true
                    font.pixelSize: 16
                }
            }

            ColumnLayout {
                spacing: 0
                Layout.fillWidth: true
                Label {
                    text: "TBD"
                    color: Theme.text
                    font.pixelSize: 16
                    font.bold: true
                }
                Label {
                    visible: root.width >= Theme.tinyBreakpoint
                    text: bridge.strings.app_tagline
                    color: Theme.faint
                    font.pixelSize: Theme.fontSmall
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                }
            }

            Pill {
                text: bridge.statusText
                tone: bridge.statusKey === "protected" ? "ok"
                      : bridge.statusKey === "alert" ? "bad"
                      : bridge.statusKey === "isolated" ? "bad" : "warn"
                visible: root.width >= Theme.tinyBreakpoint
            }

            Pill {
                text: bridge.adminText
                tone: bridge.admin ? "accent" : "warn"
                small: true
                visible: root.width >= Theme.narrowBreakpoint
            }

            ToolButton {
                text: Theme.dark ? "☀" : "☾"
                onClicked: bridge.applyTheme(Theme.dark ? "light" : "dark")
                contentItem: Label {
                    text: parent.text
                    color: Theme.muted
                    font.pixelSize: 15
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
                background: Rectangle { color: "transparent" }
                ToolTip.visible: hovered
                ToolTip.text: bridge.strings.set_theme
            }
        }
    }

    // ---- navigation ------------------------------------------------------
    component NavGroup: ColumnLayout {
        id: group
        property var model: []
        Layout.fillWidth: true
        spacing: 2

        Label {
            text: group.model.title || ""
            color: Theme.faint
            font.pixelSize: Theme.fontSmall - 1
            font.letterSpacing: 0.8
            leftPadding: 10
            topPadding: 10
            bottomPadding: 4
        }

        Repeater {
            model: group.model.items
            delegate: Rectangle {
                id: navItem
                required property var modelData
                readonly property bool active: root.page === modelData.key
                Layout.fillWidth: true
                height: 38
                radius: Theme.radiusSmall
                color: active ? Theme.accentSoft : (hover.hovered ? Theme.surfaceAlt : "transparent")
                Rectangle {
                    visible: navItem.active
                    anchors.left: parent.left
                    anchors.verticalCenter: parent.verticalCenter
                    width: 3
                    height: parent.height - 16
                    radius: 2
                    color: Theme.accent
                }

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 10
                    anchors.rightMargin: 10
                    spacing: 10
                    Label {
                        text: navItem.modelData.glyph
                        color: navItem.active ? Theme.accent : Theme.faint
                        font.pixelSize: 13
                        width: 16
                    }
                    Label {
                        text: navItem.modelData.label
                        color: navItem.active ? Theme.text : Theme.muted
                        font.pixelSize: Theme.fontBody
                        font.bold: navItem.active
                        Layout.fillWidth: true
                        elide: Text.ElideRight
                    }
                }
                HoverHandler { id: hover }
                MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: root.open(navItem.modelData.key)
                }
            }
        }
    }

    component NavPanel: Flickable {
        contentHeight: navColumn.implicitHeight + Theme.pad
        clip: true
        ColumnLayout {
            id: navColumn
            width: parent.width - 20
            x: 10
            y: 6
            spacing: 2
            Repeater {
                model: root.navGroups
                delegate: NavGroup { model: modelData }
            }
            Item { height: 8 }
            Label {
                text: "v" + bridge.version
                color: Theme.faint
                font.pixelSize: Theme.fontSmall - 1
                leftPadding: 10
                topPadding: 12
            }
        }
    }

    Drawer {
        id: drawer
        width: Math.min(280, root.width * 0.82)
        height: root.height
        edge: Qt.LeftEdge
        background: Rectangle { color: Theme.surface }
        NavPanel { anchors.fill: parent }
    }

    // ---- body ------------------------------------------------------------
    Item {
        anchors.fill: parent

        Rectangle {
            id: sidebar
            visible: root.width >= Theme.narrowBreakpoint
            width: 218
            anchors.top: parent.top
            anchors.bottom: parent.bottom
            anchors.left: parent.left
            color: Theme.surface
            Rectangle {
                anchors.right: parent.right
                width: 1
                height: parent.height
                color: Theme.border
            }
            NavPanel { anchors.fill: parent }
        }

        StackLayout {
            id: stack
            anchors.top: parent.top
            anchors.bottom: parent.bottom
            anchors.left: sidebar.visible ? sidebar.right : parent.left
            anchors.right: parent.right
            currentIndex: ["overview", "network", "scanner", "processes",
                           "activity", "quarantine", "settings", "about"].indexOf(root.page)

            Loader { active: root.page === "overview" || stack.currentIndex < 0; source: "OverviewPage.qml" }
            Loader { active: root.page === "network"; source: "NetworkPage.qml" }
            Loader { active: root.page === "scanner"; source: "ScannerPage.qml" }
            Loader { active: root.page === "processes"; source: "ProcessesPage.qml" }
            Loader { active: root.page === "activity"; source: "ActivityPage.qml" }
            Loader { active: root.page === "quarantine"; source: "QuarantinePage.qml" }
            Loader { active: root.page === "settings"; source: "SettingsPage.qml" }
            Loader { active: root.page === "about"; source: "AboutPage.qml" }
        }
    }

    // ---- onboarding ------------------------------------------------------
    Loader {
        anchors.fill: parent
        active: bridge.firstRun
        visible: active
        z: 60
        source: "OnboardingPage.qml"
    }
}
