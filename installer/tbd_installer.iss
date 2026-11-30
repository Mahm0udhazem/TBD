#define MyAppName "TBD"
#define MyAppVersion "2.0.0"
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
OutputBaseFilename=TBD_Setup_Native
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
Source: "..\dist\TBD.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\logo_v2.png"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\signatures.json"; DestDir: "{app}\assets"; Flags: ignoreversion
Source: "..\assets\rules.yar"; DestDir: "{app}\assets"; Flags: ignoreversion

[Icons]
Name: "{group}\TBD"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\TBD"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "TBD"; ValueData: """{app}\{#MyAppExeName}"""; Tasks: startup

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch TBD now"; Flags: postinstall nowait skipifsilent
