$ErrorActionPreference = 'Stop'
$p = 'dist\TBD\_internal\PySide6'
if (-not (Test-Path -LiteralPath $p)) { throw 'Built PySide6 folder not found.' }

foreach ($d in @('resources','translations','metatypes','include','typesystems','scripts','support','glue','doc','lib')) {
  $path = Join-Path $p $d
  if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
}
foreach ($d in @('Qt3D','Qt5Compat','QtCharts','QtDataVisualization','QtGraphs','QtLocation','QtMultimedia','QtPositioning','QtQuick3D','QtRemoteObjects','QtScxml','QtSensors','QtTest','QtTextToSpeech','QtWebChannel','QtWebEngine','QtWebSockets','QtWebView')) {
  $path = Join-Path (Join-Path $p 'qml') $d
  if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
}
foreach ($d in @('FluentWinUI3','Fusion','Imagine','Material','Native','Universal','Windows','designer')) {
  $path = Join-Path (Join-Path $p 'qml\QtQuick\Controls') $d
  if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
}
foreach ($d in @('assetimporters','canbus','designer','generic','geometryloaders','geoservices','multimedia','position','qmltooling','renderers','renderplugins','sceneparsers','scxmldatamodel','sensors','sqldrivers','texttospeech','vectorimageformats','webview')) {
  $path = Join-Path (Join-Path $p 'plugins') $d
  if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
}
$patterns = @('Qt6WebEngine*','Qt6Pdf*','Qt6Designer*','Qt6Charts*','Qt6DataVisualization*','Qt6Graphs*','Qt6Quick3D*','Qt6Multimedia*','Qt6Sensors*','Qt6SerialPort*','Qt6SerialBus*','Qt6Bluetooth*','Qt6Nfc*','Qt6Positioning*','Qt6Location*','Qt6Sql*','Qt6Help*','Qt6Test*','Qt6RemoteObjects*','Qt6Scxml*','Qt6StateMachine*','Qt6TextToSpeech*','Qt6WebChannel*','Qt6WebSockets*','Qt6AxContainer*','Qt6NetworkAuth*','avcodec*')
Get-ChildItem -LiteralPath $p -File | Where-Object { $name = $_.Name; $patterns | Where-Object { $name -like $_ } } | Remove-Item -Force
Remove-Item -LiteralPath (Join-Path $p 'qmlls.exe') -Force -ErrorAction SilentlyContinue
Write-Output 'QT_TRIMMED'
