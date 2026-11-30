"""Remove unused Qt data from a PyInstaller output folder.

Works on Windows, Linux, and macOS. Pass the build output directory, for
example `dist/TBD` or `dist/TBD.app`.
"""

import shutil
import sys
from pathlib import Path

DROP_DIRS = {
    "resources", "translations", "metatypes", "include", "typesystems",
    "scripts", "support", "glue", "doc", "lib",
}
DROP_QML = {
    "Qt3D", "Qt5Compat", "QtCharts", "QtDataVisualization", "QtGraphs",
    "QtLocation", "QtMultimedia", "QtPositioning", "QtQuick3D",
    "QtRemoteObjects", "QtScxml", "QtSensors", "QtTest", "QtTextToSpeech",
    "QtWebChannel", "QtWebEngine", "QtWebSockets", "QtWebView",
}
DROP_STYLES = {
    "FluentWinUI3", "Fusion", "Imagine", "Material", "Native", "Universal",
    "Windows", "designer",
}
DROP_PLUGINS = {
    "assetimporters", "canbus", "designer", "generic", "geometryloaders",
    "geoservices", "multimedia", "position", "qmltooling", "renderers",
    "renderplugins", "sceneparsers", "scxmldatamodel", "sensors",
    "sqldrivers", "texttospeech", "vectorimageformats", "webview",
}
DROP_FILE_PATTERNS = (
    "Qt6WebEngine*", "Qt6Pdf*", "Qt6Designer*", "Qt6Charts*",
    "Qt6DataVisualization*", "Qt6Graphs*", "Qt6Quick3D*", "Qt6Multimedia*",
    "Qt6Sensors*", "Qt6SerialPort*", "Qt6SerialBus*", "Qt6Bluetooth*",
    "Qt6Nfc*", "Qt6Positioning*", "Qt6Location*", "Qt6Sql*", "Qt6Help*",
    "Qt6Test*", "Qt6RemoteObjects*", "Qt6Scxml*", "Qt6StateMachine*",
    "Qt6TextToSpeech*", "Qt6WebChannel*", "Qt6WebSockets*",
    "Qt6AxContainer*", "Qt6NetworkAuth*", "avcodec*", "qmlls*",
)


def remove(path: Path):
    try:
        if path.is_dir():
            shutil.rmtree(path)
        elif path.exists():
            path.unlink()
    except Exception as exc:
        print(f"skip {path}: {exc}")


def prune(pyside: Path):
    for name in DROP_DIRS:
        remove(pyside / name)

    qml = pyside / "qml"
    for name in DROP_QML:
        remove(qml / name)
    styles = qml / "QtQuick" / "Controls"
    for name in DROP_STYLES:
        remove(styles / name)

    plugins = pyside / "plugins"
    for name in DROP_PLUGINS:
        remove(plugins / name)

    for item in pyside.iterdir():
        if item.is_file() and any(item.name.startswith(p.rstrip("*")) for p in DROP_FILE_PATTERNS):
            remove(item)


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: prune_qt.py <build-output-dir>")
    root = Path(sys.argv[1])
    if not root.exists():
        raise SystemExit(f"missing build output: {root}")
    found = 0
    for candidate in root.rglob("PySide6"):
        if candidate.is_dir():
            prune(candidate)
            found += 1
    print(f"pruned {found} PySide6 bundle(s) in {root}")


if __name__ == "__main__":
    main()
