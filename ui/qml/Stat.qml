import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

// One number with a label, for the row of counters at the top of a page.
Rectangle {
    id: stat
    property string label: ""
    property string value: "0"
    property string hint: ""
    property string tone: "neutral"

    readonly property var tones: ({
        neutral: Theme.text,
        ok: Theme.green,
        warn: Theme.amber,
        bad: Theme.red,
        accent: Theme.accent
    })

    color: Theme.surface
    radius: Theme.radiusCard
    border.color: Theme.border
    border.width: 1
    implicitHeight: 92

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.padTight
        spacing: 2
        Label {
            text: stat.value
            color: stat.tones[stat.tone] || Theme.text
            font.pixelSize: Theme.fontHero
            font.bold: true
        }
        Label {
            text: stat.label
            color: Theme.muted
            font.pixelSize: Theme.fontMeta
            elide: Text.ElideRight
            Layout.fillWidth: true
        }
        Label {
            visible: stat.hint !== ""
            text: stat.hint
            color: Theme.faint
            font.pixelSize: Theme.fontSmall
            elide: Text.ElideRight
            Layout.fillWidth: true
        }
    }
}
