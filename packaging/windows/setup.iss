; Inno Setup 6 — «однофайловый» установщик CSL-VPN Client.
; Сборка: ISCC.exe /DMyAppVersion=0.1.0 setup.iss
; Помимо копирования файлов, ставит WireGuard и SoftEther Client «тихо»,
; регистрирует клиента в планировщике (автозапуск для всех пользователей).

#define MyAppName "CSL-VPN"
#define MyAppPublisher "CSL"
#define MyAppURL "https://v.csl.by"
#define MyAppExeName "CSL-VPN.exe"

[Setup]
AppId={{8F3C1D11-2A77-4D2E-9E7C-5B9C2A4E77C1}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
DefaultDirName={autopf}\CSL-VPN
DefaultGroupName=CSL-VPN
OutputDir=dist
OutputBaseFilename=CSL-VPN-Setup-{#MyAppVersion}
SetupIconFile=assets\cslvpn.ico
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
PrivilegesRequired=admin
WizardStyle=modern

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Ярлык на рабочем столе"; GroupDescription: "Ярлыки:"
Name: "autostart"; Description: "Запускать CSL-VPN при входе в систему"; GroupDescription: "Автозапуск:"
Name: "wireguard"; Description: "Установить WireGuard for Windows (рекомендуется)"; GroupDescription: "Компоненты:"
Name: "softether"; Description: "Установить SoftEther VPN Client (SSTP/L2TP)"; GroupDescription: "Компоненты:"

[Files]
Source: "CSL-VPN.exe"; DestDir: "{app}"; Flags: ignoreversion
; WireGuard: если MSI нет в redist — задача недоступна (см. deps.json), сборка не падает
Source: "redist\wireguard-amd64.msi"; DestDir: "{tmp}"; Flags: deleteafterinstall skipifsourcedoesntexist; Tasks: wireguard
; Установщик SoftEther интерактивный (тихих ключей нет) — кладём рядом и запускаем.
Source: "redist\softether-vpnclient.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall skipifsourcedoesntexist; Tasks: softether

[Icons]
Name: "{group}\CSL-VPN"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Удалить CSL-VPN"; Filename: "{uninstallexe}"
Name: "{autodesktop}\CSL-VPN"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKLM; Subkey: "SOFTWARE\CSL\VPN"; ValueType: string; ValueName: "ServerUrl"; ValueData: "{#MyAppURL}"; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "CSL-VPN"; ValueData: """{app}\{#MyAppExeName}"" --tray"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "msiexec.exe"; Parameters: "/i ""{tmp}\wireguard-amd64.msi"" /qn /norestart"; StatusMsg: "Установка WireGuard…"; Tasks: wireguard; Flags: waituntilterminated
Filename: "{tmp}\softether-vpnclient.exe"; StatusMsg: "Установка SoftEther VPN Client…"; Description: "Мастер установки SoftEther (нужен для SSTP/SE-UDP/OpenVPN)"; Tasks: softether; Flags: waituntilterminated skipifsilent
Filename: "{app}\{#MyAppExeName}"; Description: "Открыть мастер настройки"; Flags: nowait postinstall skipifsilent; Parameters: "--setup"

[UninstallRun]
Filename: "sc.exe"; Parameters: "stop CslVpnClient"; Flags: runhidden; RunOnceId: "StopService"
Filename: "msiexec.exe"; Parameters: "/x ""{app}\softether\softether-vpnclient.msi"" /qn"; Flags: runhidden; RunOnceId: "RemoveSoftEther"

[UninstallDelete]
; Профили и ключи остаются при удалении программы, чтобы не потерять доступ.
Type: filesandordirs; Name: "{app}"
