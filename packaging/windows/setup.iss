; Inno Setup 6 — «однофайловый» установщик CSL-VPN Client.
; Сборка: ISCC.exe /DMyAppVersion=0.1.0 setup.iss
; Помимо копирования файлов, ставит WireGuard «тихо», регистрирует системную
; службу и опциональный автозапуск интерфейса. Других VPN-клиентов продукт
; не использует: протокол только WireGuard.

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
DisableDirPage=yes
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
Name: "cleanprofile"; Description: "Установить без переноса старого профиля (старые сети не появятся автоматически)"; GroupDescription: "Профиль:"; Flags: unchecked

[Files]
Source: "CSL-VPN.exe"; DestDir: "{app}"; Flags: ignoreversion
; Служба собрана PyInstaller в режиме onedir: exe вместе с каталогом зависимостей.
Source: "CSL-VPN-Service\*"; DestDir: "{app}\CSL-VPN-Service"; Flags: ignoreversion recursesubdirs createallsubdirs
; Копия в {tmp} нужна для проверок ДО изменения файлов (PrepareToInstall):
; Inno извлекает каталог целиком и сохраняет структуру.
Source: "CSL-VPN-Service\*"; Flags: dontcopy recursesubdirs createallsubdirs
; WireGuard: если MSI нет в redist — задача недоступна (см. deps.json), сборка не падает
Source: "redist\wireguard-amd64.msi"; DestDir: "{tmp}"; Flags: deleteafterinstall skipifsourcedoesntexist; Tasks: wireguard

[Icons]
Name: "{group}\CSL-VPN"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Удалить CSL-VPN"; Filename: "{uninstallexe}"
Name: "{autodesktop}\CSL-VPN"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKLM; Subkey: "SOFTWARE\CSL\VPN"; ValueType: string; ValueName: "ServerUrl"; ValueData: "{#MyAppURL}"; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "CSL-VPN"; ValueData: """{app}\{#MyAppExeName}"" --tray"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "msiexec.exe"; Parameters: "/i ""{tmp}\wireguard-amd64.msi"" /qn /norestart"; StatusMsg: "Установка WireGuard…"; Tasks: wireguard; Flags: waituntilterminated
Filename: "{app}\{#MyAppExeName}"; Description: "Открыть мастер настройки"; Flags: nowait postinstall skipifsilent; Parameters: "--setup"

[UninstallDelete]
; Профили и ключи остаются при удалении программы, чтобы не потерять доступ.
Type: filesandordirs; Name: "{app}"

[Code]
{ Последняя непустая строка журнала установки — причина отказа службы. }
function LastSetupLogLine(): String;
var
  LogPath: String;
  Lines: TArrayOfString;
  I: Integer;
begin
  Result := '';
  LogPath := ExpandConstant('{commonappdata}\CSL-VPN\setup.log');
  if not FileExists(LogPath) then
    exit;
  if LoadStringsFromFile(LogPath, Lines) then
    for I := 0 to GetArrayLength(Lines) - 1 do
      if Lines[I] <> '' then
        Result := Lines[I];
end;

function RunServiceHelper(const Path, Params: String): Boolean;
var
  ExitCode: Integer;
begin
  Result := Exec(Path, Params, '', SW_HIDE, ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  TempHelper: String;
  PrepareCommand: String;
  ExitCode: Integer;
begin
  Result := '';
  { Only a protected machine-wide location may contain the SYSTEM service. }
  if CompareText(RemoveBackslashUnlessRoot(ExpandConstant('{app}')),
                 RemoveBackslashUnlessRoot(ExpandConstant('{autopf}\CSL-VPN'))) <> 0 then begin
    Result := 'Для установки службы используйте каталог Program Files\CSL-VPN.';
    exit;
  end;
  PrepareCommand := '--setup-prepare';
  if WizardIsTaskSelected('cleanprofile') then begin
    if not WizardSilent then
      if MsgBox('Старый профиль останется на диске, но переноситься не будет. Если у службы ещё нет своего профиля, список сетей будет пустым; повторная регистрация может создать новое устройство. Продолжить?', mbConfirmation, MB_YESNO) <> IDYES then begin
        Result := 'Установка отменена: перенос профиля не выбран.';
        exit;
      end;
    PrepareCommand := '--setup-prepare-clean-profile';
  end;
  { Проверка до копирования файлов: helper берём из временно распакованного }
  { каталога службы (onedir), а не отдельным onefile-файлом. }
  ExtractTemporaryFiles('CSL-VPN-Service\*');
  TempHelper := ExpandConstant('{tmp}\CSL-VPN-Service\CSL-VPN-Service.exe');
  if not Exec(TempHelper, PrepareCommand, '', SW_HIDE, ewWaitUntilTerminated, ExitCode) then
    Result := 'Не удалось выполнить проверку установки. Профили не изменены.'
  else if ExitCode = 20 then
    Result := 'Старый профиль имеет небезопасные права, поэтому перенос остановлен. Профиль не изменён. Для установки без переноса нажмите «Назад» и выберите соответствующую задачу: старые сети не появятся автоматически. Не меняйте права вручную.'
  else if ExitCode <> 0 then
    Result := 'Закройте все экземпляры CSL-VPN. Не удалось безопасно остановить службу или проверить права на файлы. Профили не изменены.';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  InstallCommand: String;
  LogDetail: String;
begin
  if CurStep = ssPostInstall then begin
    InstallCommand := '--setup-install';
    if WizardIsTaskSelected('cleanprofile') then
      InstallCommand := '--setup-install-clean-profile';
    if not RunServiceHelper(ExpandConstant('{app}\CSL-VPN-Service\CSL-VPN-Service.exe'), InstallCommand) then begin
      { Причина отказа пишется службой в журнал — показываем её в окне Setup. }
      LogDetail := LastSetupLogLine();
      if LogDetail <> '' then
        RaiseException('Служба CSL-VPN не установилась. Профили сохранены.' + #13#10 +
                       'Причина: ' + LogDetail + #13#10 +
                       'Подробности: %ProgramData%\CSL-VPN\setup.log')
      else
        RaiseException('Служба CSL-VPN не установилась. Профили сохранены.' + #13#10 +
                       'Журнал: %ProgramData%\CSL-VPN\setup.log');
    end;
  end;
end;

function InitializeUninstall(): Boolean;
begin
  Result := RunServiceHelper(ExpandConstant('{app}\CSL-VPN-Service\CSL-VPN-Service.exe'), '--setup-uninstall');
  if not Result then
    MsgBox('Не удалось безопасно остановить службу и удалить её туннели. Профили и приложение сохранены.', mbError, MB_OK);
end;
