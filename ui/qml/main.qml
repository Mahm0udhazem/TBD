import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

ApplicationWindow {
    id: root
    title: "TBD"
    visible: true
    width: 1280
    height: 800
    minimumWidth: 360
    minimumHeight: 600
    color: Theme.bg
    LayoutMirroring.enabled: bridge.isRTL

    property int pageIndex: 0

    ListModel {
        id: navModel
        ListElement { key: "tab_dashboard"; icon: "⌂" }
        ListElement { key: "tab_scanner"; icon: "◎" }
        ListElement { key: "tab_processes"; icon: "▤" }
        ListElement { key: "tab_logs"; icon: "≡" }
        ListElement { key: "tab_quarantine"; icon: "◈" }
        ListElement { key: "tab_settings"; icon: "⚙" }
    }

    header: Rectangle {
        height: 68
        color: Theme.surface
        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: Theme.border }

        RowLayout {
            anchors.fill: parent
            anchors.margins: Theme.pad
            spacing: 14

            Button {
                visible: root.width < Theme.wideBreakpoint
                Layout.preferredWidth: 44
                text: "☰"
                onClicked: drawer.open()
                background: Rectangle { color: "transparent" }
            }

            Image {
                visible: bridge.logoPath !== ""
                Layout.preferredWidth: 36
                Layout.preferredHeight: 36
                source: bridge.logoPath
                fillMode: Image.PreserveAspectFit
                asynchronous: true
            }

            Rectangle {
                visible: bridge.logoPath === ""
                Layout.preferredWidth: 34
                Layout.preferredHeight: 34
                radius: 10
                color: Theme.accentDark
                Label { anchors.centerIn: parent; text: "T"; color: "white"; font.bold: true; font.pixelSize: 18 }
            }

            ColumnLayout {
                Layout.fillWidth: true
                spacing: 0
                Label { text: "TBD"; color: Theme.text; font.pixelSize: 17; font.bold: true }
                Label { text: bridge.strings.app_subtitle || ""; color: Theme.muted; font.pixelSize: 11; elide: Text.ElideRight; Layout.fillWidth: true }
            }

            Rectangle {
                radius: 12
                color: bridge.admin ? "#173a2a" : "#3a2f17"
                Layout.preferredHeight: 30
                Label {
                    anchors.margins: 10
                    anchors.fill: parent
                    verticalAlignment: Text.AlignVCenter
                    text: bridge.admin ? (bridge.strings.admin_active || "Admin") : (bridge.strings.admin_limited || "Limited")
                    color: bridge.admin ? Theme.green : Theme.amber
                    font.pixelSize: 11
                    elide: Text.ElideRight
                }
            }

            Rectangle {
                radius: 12
                color: bridge.statusColor
                Layout.preferredHeight: 30
                Label {
                    anchors.margins: 10
                    anchors.fill: parent
                    verticalAlignment: Text.AlignVCenter
                    text: bridge.statusText
                    color: "#0a0d14"
                    font.pixelSize: 11
                    font.bold: true
                    elide: Text.ElideRight
                }
            }
        }
    }

    Drawer {
        id: drawer
        width: Math.min(300, root.width * 0.85)
        height: root.height
        edge: Qt.LeftEdge
        background: Rectangle { color: Theme.surface; border.color: Theme.border }
        NavList {
            anchors.fill: parent
            onSelected: function(index) { root.pageIndex = index; drawer.close() }
        }
    }

    Item {
        anchors.fill: parent

        Rectangle {
            id: sidebar
            visible: root.width >= Theme.wideBreakpoint
            width: 224
            anchors.top: parent.top
            anchors.bottom: parent.bottom
            anchors.left: parent.left
            color: Theme.surface
            Rectangle { anchors.right: parent.right; width: 1; height: parent.height; color: Theme.border }
            NavList {
                anchors.fill: parent
                onSelected: function(index) { root.pageIndex = index }
            }
        }

        StackLayout {
            id: pages
            anchors.top: parent.top
            anchors.bottom: parent.bottom
            anchors.left: sidebar.visible ? sidebar.right : parent.left
            anchors.right: parent.right
            currentIndex: root.pageIndex
            DashboardPage {}
            ScannerPage {}
            ProcessesPage {}
            LogsPage {}
            QuarantinePage {}
            SettingsPage {}
        }
    }

    OnboardingPage {
        anchors.fill: parent
        visible: bridge.firstRun
        z: 50
    }

    component NavList: Item {
        signal selected(int index)
        ColumnLayout {
            anchors.fill: parent
            anchors.margins: 12
            spacing: 6
            Repeater {
                model: navModel
                delegate: Button {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 48
                    text: model.icon + "   " + (bridge.strings[model.key] || model.key)
                    checked: root.pageIndex === index
                    onClicked: selected(index)
                    background: Rectangle {
                        radius: 10
                        color: checked ? Theme.accentDark : "transparent"
                        border.color: checked ? Theme.accent : "transparent"
                    }
                    contentItem: Label {
                        text: parent.text
                        color: parent.checked ? "white" : Theme.muted
                        verticalAlignment: Text.AlignVCenter
                        leftPadding: 14
                        font.pixelSize: 14
                    }
                }
            }
            Item { Layout.fillHeight: true }
            Label {
                Layout.fillWidth: true
                Layout.margins: 8
                text: "TBD v2.0.0"
                color: Theme.muted
                font.pixelSize: 11
                horizontalAlignment: Text.AlignHCenter
            }
        }
    }
}
