import QtQuick
import QtQuick.Layouts
import "."

// The only separator in the app: one hairline, no shadow, no gradient.
Rectangle {
    Layout.fillWidth: true
    implicitHeight: 1
    height: 1
    color: Theme.border
}
