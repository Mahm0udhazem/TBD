import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

// One page heading, so eight pages do not invent eight heading sizes. Actions
// sit on the far end; the subtitle is the only prose the page gets.
RowLayout {
    id: head
    property string title: ""
    property string subtitle: ""
    default property alias actions: actionRow.data

    Layout.fillWidth: true
    spacing: Theme.gap

    ColumnLayout {
        Layout.fillWidth: true
        spacing: 1
        Label {
            text: head.title
            color: Theme.text
            font.pixelSize: Theme.fontPage
            font.bold: true
            Layout.fillWidth: true
            elide: Text.ElideRight
        }
        Label {
            visible: head.subtitle !== ""
            text: head.subtitle
            color: Theme.muted
            font.pixelSize: Theme.fontMeta
            Layout.fillWidth: true
            elide: Text.ElideRight
        }
    }

    RowLayout {
        id: actionRow
        spacing: 8
    }
}
