#define MyAppName "TBD"
; The version is not written here. It comes from core/version.py, passed in
; by the build as /DMyAppVersion=<version>. A literal here is how the
; installer once shipped labelled 2.0.0 while the app said 2.3.1: Windows
; showed the old number in Apps & features and the app showed the new one.
#ifndef MyAppVersion
  #error MyAppVersion is not defined. Build with ISCC /DMyAppVersion=<version from core/version.py>, or let the release workflow do it.
#endif
#define MyAppPublisher "TBD Project"
#define MyAppExeName "TBD.exe"

[Setup]
AppId={{8F3C1D6A-2B74-4E19-9A45-77D0C2E9B431}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\TBD
DefaultGroupName=TBD
OutputDir=..\dist
OutputBaseFilename=TBD_Setup
SetupIconFile=..\assets\icon.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
AppRunning=Please close TBD before continuing the installation.

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"
Name: "startup"; Description: "Launch TBD automatically when Windows starts"; GroupDescription: "Additional options:"

[Files]
Source: "..\dist\TBD\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\TBD"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\TBD"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "TBD"; ValueData: """{app}\{#MyAppExeName}"""; Tasks: startup

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch TBD now"; Flags: postinstall nowait skipifsilent
