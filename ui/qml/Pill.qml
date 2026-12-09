import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "."

// Small status chip. Used for the host state, the privilege level and rule
// actions, so the same shape means the same thing everywhere.
Rectangle {
    id: pill
    property string text: ""
    property string tone: "neutral"   // neutral | ok | warn | bad | accent
    property bool small: false

    readonly property var tones: ({
        neutral: [Theme.surfaceAlt, Theme.muted],
        strong: [Theme.surfaceHi, Theme.text],
        ok: [Theme.greenSoft, Theme.green],
        warn: [Theme.amberSoft, Theme.amber],
        bad: [Theme.redSoft, Theme.red],
        accent: [Theme.accentSoft, Theme.accent]
    })

    radius: height / 2
    color: (tones[tone] || tones.neutral)[0]
    implicitHeight: small ? 20 : 24
    implicitWidth: label.implicitWidth + (small ? 16 : 22)
    border.color: Qt.rgba((tones[tone] || tones.neutral)[1].r,
                          (tones[tone] || tones.neutral)[1].g,
                          (tones[tone] || tones.neutral)[1].b, 0.35)
    border.width: 1

    Label {
        id: label
        anchors.centerIn: parent
        text: pill.text
        color: (pill.tones[pill.tone] || pill.tones.neutral)[1]
        font.pixelSize: pill.small ? Theme.fontSmall - 1 : Theme.fontSmall
        font.bold: true
    }
}
