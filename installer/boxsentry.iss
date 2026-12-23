; Installer di BoxSentry per Windows (Inno Setup 6).
; Compilato automaticamente da GitHub Actions:
;   iscc /DAppVersion=0.1.0 installer\boxsentry.iss

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{76F126C2-DC9C-428A-ACD1-DED2EBB421FB}
AppName=BoxSentry
AppVersion={#AppVersion}
AppVerName=BoxSentry {#AppVersion}
AppPublisher=Marco's Box
AppPublisherURL=https://www.marcosbox.com
AppSupportURL=https://github.com/marcogiannini/boxsentry/issues
AppUpdatesURL=https://github.com/marcogiannini/boxsentry/releases
DefaultDirName={autopf}\BoxSentry
DefaultGroupName=BoxSentry
DisableProgramGroupPage=yes
; Installazione per l'utente corrente senza permessi di amministratore,
; oppure per tutti gli utenti se si sceglie nella finestra iniziale.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
LicenseFile=..\LICENSE
SetupIconFile=..\assets\boxsentry.ico
UninstallDisplayIcon={app}\BoxSentry.exe
UninstallDisplayName=BoxSentry
OutputDir=..\dist
OutputBaseFilename=BoxSentry-{#AppVersion}-windows-x64-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
VersionInfoVersion={#AppVersion}
VersionInfoCompany=Marco's Box
VersionInfoDescription=BoxSentry Setup

[Languages]
Name: "italian"; MessagesFile: "compiler:Languages\Italian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "french"; MessagesFile: "compiler:Languages\French.isl"
Name: "german"; MessagesFile: "compiler:Languages\German.isl"
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\target\release\boxsentry.exe"; DestDir: "{app}"; DestName: "BoxSentry.exe"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\BoxSentry"; Filename: "{app}\BoxSentry.exe"
Name: "{autodesktop}\BoxSentry"; Filename: "{app}\BoxSentry.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\BoxSentry.exe"; Description: "{cm:LaunchProgram,BoxSentry}"; Flags: nowait postinstall

[UninstallRun]
; Toglie l'operazione pianificata della scansione automatica, se era attiva.
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""BoxSentry\Scansione automatica"" /F"; Flags: runhidden; RunOnceId: "RimuoviScansione"
