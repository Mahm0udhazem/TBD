import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

// What a panel says when it has nothing in it. A bare sentence floating in a
// large panel reads as a broken page, so the empty state carries a mark, a
// title, one line and, when there is one, the action that fills it.
ColumnLayout {
    id: empty
    property string glyph: "◌"
    property string title: ""
    property string detail: ""
    default property alias actions: actionRow.data

    spacing: 6
    Layout.alignment: Qt.AlignHCenter

    Label {
        text: empty.glyph
        color: Theme.faint
        font.pixelSize: 36
        Layout.alignment: Qt.AlignHCenter
    }
    Label {
        text: empty.title
        color: Theme.text
        font.pixelSize: Theme.fontTitle
        font.bold: true
        Layout.alignment: Qt.AlignHCenter
    }
    Label {
        visible: empty.detail !== ""
        text: empty.detail
        color: Theme.muted
        font.pixelSize: Theme.fontMeta
        horizontalAlignment: Text.AlignHCenter
        Layout.alignment: Qt.AlignHCenter
        Layout.maximumWidth: 360
        wrapMode: Text.WordWrap
    }
    RowLayout {
        id: actionRow
        spacing: 8
        Layout.alignment: Qt.AlignHCenter
        Layout.topMargin: 4
    }
}
