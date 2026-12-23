; AegisWarp-2 Windows x64 Installer (Inno Setup 6)
; Compile via scripts\build-installer.ps1 or scripts\package.ps1.

#ifndef MyAppVersion
  #define MyAppVersion "2.0.1"
#endif
#ifndef MySourceRoot
  #define MySourceRoot ".."
#endif
#ifndef MyAppDir
  #define MyAppDir MySourceRoot + "\App"
#endif
#ifndef MyOutputDir
  #define MyOutputDir "..\dist"
#endif

[Setup]
AppId={{7E4B2F9A-5D18-4C3A-9B62-0F8E1A7C4D21}
AppName=AegisWarp-2
AppVersion={#MyAppVersion}
AppVerName=AegisWarp-2 {#MyAppVersion}
AppPublisher=AegisWarp Open Source
AppPublisherURL=https://github.com/zaxsh/AegisWarp-2
AppSupportURL=https://github.com/zaxsh/AegisWarp-2/issues
AppUpdatesURL=https://github.com/zaxsh/AegisWarp-2/releases
DefaultDirName={autopf}\AegisWarp2
DefaultGroupName=AegisWarp-2
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog
OutputDir={#MyOutputDir}
OutputBaseFilename=AegisWarp-2-v{#MyAppVersion}-win-x64-Setup
SetupIconFile={#MySourceRoot}\installer\assets\aegiswarp.ico
UninstallDisplayIcon={app}\App\AegisWarp.exe
UninstallDisplayName=AegisWarp-2
VersionInfoCompany=AegisWarp Open Source
VersionInfoDescription=AegisWarp-2 Windows x64 Setup
VersionInfoProductName=AegisWarp-2
VersionInfoProductTextVersion={#MyAppVersion}
WizardStyle=modern
WizardResizable=no
WizardImageFile={#MySourceRoot}\installer\assets\wizard-sidebar.bmp
WizardSmallImageFile={#MySourceRoot}\installer\assets\wizard-small.bmp
Compression=lzma2/normal
SolidCompression=yes
CloseApplications=yes
CloseApplicationsFilter=*.exe,*.dll
RestartApplications=no
ChangesAssociations=no
ChangesEnvironment=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "installservice"; Description: "Install and start AegisWarp-2 Protection Service (recommended)"; GroupDescription: "System Integration:"; Check: IsAdminInstallMode
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "autostart"; Description: "Start AegisWarp-2 minimized when signing in to Windows"; GroupDescription: "System Integration:"; Flags: unchecked

[Files]
; Strict 4-binary App\ layout
Source: "{#MyAppDir}\AegisWarp.exe"; DestDir: "{app}\App"; Flags: ignoreversion
Source: "{#MyAppDir}\aegiswarp-core.exe"; DestDir: "{app}\App"; Flags: ignoreversion
Source: "{#MyAppDir}\aegis_wfp.dll"; DestDir: "{app}\App"; Flags: ignoreversion
Source: "{#MyAppDir}\wintun.dll"; DestDir: "{app}\App"; Flags: ignoreversion
; Runtime service and recovery scripts
Source: "{#MySourceRoot}\scripts\Install-Service.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "{#MySourceRoot}\scripts\Uninstall-Service.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "{#MySourceRoot}\scripts\Update-Install.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
; User documentation
Source: "{#MySourceRoot}\docs\ARCHITECTURE.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "{#MySourceRoot}\docs\OPERATIONS.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "{#MySourceRoot}\docs\SECURITY.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "{#MySourceRoot}\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\AegisWarp-2\AegisWarp-2"; Filename: "{app}\App\AegisWarp.exe"; WorkingDir: "{app}\App"; IconFilename: "{app}\App\AegisWarp.exe"; Comment: "AegisWarp-2 Local-First Privacy Suite"
Name: "{autoprograms}\AegisWarp-2\Uninstall AegisWarp-2"; Filename: "{uninstallexe}"
Name: "{autodesktop}\AegisWarp-2"; Filename: "{app}\App\AegisWarp.exe"; WorkingDir: "{app}\App"; IconFilename: "{app}\App\AegisWarp.exe"; Comment: "AegisWarp-2 Local-First Privacy Suite"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "AegisWarp2"; ValueData: """{app}\App\AegisWarp.exe"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\App\aegiswarp-core.exe"; Parameters: "--install-service --start"; WorkingDir: "{app}\App"; StatusMsg: "Installing and starting AegisWarp-2 Protection Service..."; Flags: runhidden waituntilterminated; Check: IsAdminInstallMode; Tasks: installservice
Filename: "{app}\App\AegisWarp.exe"; WorkingDir: "{app}\App"; Description: "Launch AegisWarp-2"; Flags: nowait postinstall skipifsilent runasoriginaluser

[Code]
const
  SERVICE_NAME = 'AegisWarp2Service';
  SERVICE_REG_KEY = 'SYSTEM\CurrentControlSet\Services\AegisWarp2Service';
  RUN_REG_KEY = 'Software\Microsoft\Windows\CurrentVersion\Run';
  RUN_VALUE_NAME = 'AegisWarp2';

var
  RestartServiceAfterUserUpgrade: Boolean;

function GetPowerShellExe(): string;
begin
  Result := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
end;

function EscapePsSingleQuoted(const Value: string): string;
begin
  Result := Value;
  StringChangeEx(Result, '''', '''''', True);
end;

function ServiceKeyExists(): Boolean;
begin
  Result := RegKeyExists(HKLM64, SERVICE_REG_KEY);
end;

function ServiceBelongsToDir(const Dir: string; AllowUnknownFallback: Boolean): Boolean;
var
  ImagePath, TargetCore: string;
begin
  if not RegQueryStringValue(HKLM64, SERVICE_REG_KEY, 'ImagePath', ImagePath) then
  begin
    Result := AllowUnknownFallback;
    Exit;
  end;
  TargetCore := Lowercase(AddBackslash(Dir) + 'App\aegiswarp-core.exe');
  Result := Pos(TargetCore, Lowercase(ImagePath)) > 0;
end;

function IsServiceRunning(): Boolean;
var
  ResultCode: Integer;
  PsCmd: string;
begin
  // Locale-independent .NET ServiceControllerStatus check (readable non-elevated).
  PsCmd :=
    '-NoProfile -NonInteractive -WindowStyle Hidden -Command "' +
    '$svc = Get-Service -Name ''' + SERVICE_NAME + ''' -ErrorAction SilentlyContinue; ' +
    'if ($null -ne $svc -and $svc.Status -ne ''Stopped'') { exit 0 } else { exit 1 }"';
  if Exec(GetPowerShellExe(), PsCmd, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Result := (ResultCode = 0)
  else
    Result := False;
end;

function WaitForServiceStopped(TimeoutSeconds: Integer): Boolean;
var
  ElapsedMs: Integer;
begin
  ElapsedMs := 0;
  while ElapsedMs < (TimeoutSeconds * 1000) do
  begin
    if not IsServiceRunning() then
    begin
      Result := True;
      Exit;
    end;
    Sleep(350);
    ElapsedMs := ElapsedMs + 350;
  end;
  Result := not IsServiceRunning();
end;

function StopProtectionService(): Boolean;
var
  ResultCode: Integer;
  PsCmd: string;
begin
  if not ServiceKeyExists() then
  begin
    Result := True;
    Exit;
  end;
  if not IsAdmin then
  begin
    Result := not IsServiceRunning();
    Exit;
  end;

  PsCmd :=
    '-NoProfile -NonInteractive -WindowStyle Hidden -Command "' +
    '$svc = Get-Service -Name ''' + SERVICE_NAME + ''' -ErrorAction SilentlyContinue; ' +
    'if ($null -ne $svc -and $svc.Status -ne ''Stopped'') { ' +
    '  & sc.exe stop ''' + SERVICE_NAME + ''' | Out-Null; ' +
    '  $sw = [Diagnostics.Stopwatch]::StartNew(); ' +
    '  while ($sw.Elapsed.TotalSeconds -lt 20) { ' +
    '    Start-Sleep -Milliseconds 300; ' +
    '    $cur = Get-Service -Name ''' + SERVICE_NAME + ''' -ErrorAction SilentlyContinue; ' +
    '    if ($null -eq $cur -or $cur.Status -eq ''Stopped'') { exit 0 } ' +
    '  }; ' +
    '  exit 1 ' +
    '}; exit 0"';
  if Exec(GetPowerShellExe(), PsCmd, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Result := (ResultCode = 0)
  else
    Result := False;
end;

procedure TerminateProcessesByNamesInDir(const Dir, ProcessNamesPsList: string);
var
  AppDir, EscapedAppDir, PsCmd: string;
  ResultCode: Integer;
begin
  if Dir = '' then
    Exit;
  AppDir := AddBackslash(AddBackslash(Dir) + 'App');
  EscapedAppDir := EscapePsSingleQuoted(AppDir);

  // MainWindow.OnWindowClosing hides to tray instead of exiting on WM_CLOSE, so explicitly
  // stop matching processes scoped strictly to this install directory's App\ folder.
  PsCmd :=
    '-NoProfile -NonInteractive -WindowStyle Hidden -Command "' +
    '$prefix = ''' + EscapedAppDir + '''; ' +
    '$names = @(' + ProcessNamesPsList + '); ' +
    '$targets = Get-Process -Name $names -ErrorAction SilentlyContinue | Where-Object { ' +
    '  try { $_.Path -and $_.Path.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase) } catch { $false } ' +
    '}; ' +
    'foreach ($p in $targets) { try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {} }; ' +
    '$sw = [Diagnostics.Stopwatch]::StartNew(); ' +
    'while ($sw.Elapsed.TotalSeconds -lt 5) { ' +
    '  $still = Get-Process -Name $names -ErrorAction SilentlyContinue | Where-Object { ' +
    '    try { $_.Path -and $_.Path.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase) } catch { $false } ' +
    '  }; ' +
    '  if (-not $still) { break }; ' +
    '  Start-Sleep -Milliseconds 200 ' +
    '}; ' +
    'Start-Sleep -Milliseconds 300"';
  Exec(GetPowerShellExe(), PsCmd, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure TerminateUiProcessesInDir(const Dir: string);
begin
  TerminateProcessesByNamesInDir(Dir, '''AegisWarp''');
end;

procedure TerminateAppProcessesInDir(const Dir: string);
begin
  TerminateProcessesByNamesInDir(Dir, '''AegisWarp'',''aegiswarp-core''');
end;

procedure RemoveStartupRunKeyForDir(const Dir: string);
var
  CurrentVal, TargetExe: string;
begin
  if RegQueryStringValue(HKCU, RUN_REG_KEY, RUN_VALUE_NAME, CurrentVal) then
  begin
    TargetExe := Lowercase(AddBackslash(Dir) + 'App\aegiswarp.exe');
    if Pos(TargetExe, Lowercase(CurrentVal)) > 0 then
      RegDeleteValue(HKCU, RUN_REG_KEY, RUN_VALUE_NAME);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): string;
var
  InstallDir: string;
  ResultCode: Integer;
  Launched: Boolean;
begin
  Result := '';
  RestartServiceAfterUserUpgrade := False;
  InstallDir := ExpandConstant('{app}');

  // 1. Gracefully stop AegisWarp2Service if registered to this install directory (both admin and per-user upgrades).
  if ServiceKeyExists() and ServiceBelongsToDir(InstallDir, False) and IsServiceRunning() then
  begin
    if IsAdmin then
    begin
      if not StopProtectionService() then
      begin
        Result := 'AegisWarp-2 Protection Service could not be stopped in time. Please stop AegisWarp2Service and retry the upgrade.';
        Exit;
      end;
    end
    else
    begin
      // Per-user upgrade where user previously clicked Connect and installed AegisWarp2Service as SYSTEM.
      Launched := ShellExec('runas', ExpandConstant('{sys}\sc.exe'), 'stop ' + SERVICE_NAME, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      if (not Launched) or (not WaitForServiceStopped(20)) then
      begin
        Result := 'Administrator permission is required to stop the running AegisWarp-2 Protection Service before upgrading. Please retry and approve the UAC prompt, or stop AegisWarp2Service first.';
        Exit;
      end;
      RestartServiceAfterUserUpgrade := True;
    end;
  end;

  // 2. Close any tray-minimized UI or stray core processes inside this install directory.
  TerminateAppProcessesInDir(InstallDir);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  CoreExe: string;
  ResultCode: Integer;
begin
  if (CurStep = ssPostInstall) and RestartServiceAfterUserUpgrade and (not IsAdminInstallMode) then
  begin
    CoreExe := ExpandConstant('{app}\App\aegiswarp-core.exe');
    if FileExists(CoreExe) then
      ShellExec('runas', CoreExe, '--start-service', ExtractFileDir(CoreExe), SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
end;

function InitializeUninstall(): Boolean;
var
  InstallDir, CoreExe: string;
  ResultCode: Integer;
  Launched: Boolean;
begin
  Result := True;
  InstallDir := ExpandConstant('{app}');
  CoreExe := AddBackslash(InstallDir) + 'App\aegiswarp-core.exe';

  // For per-user installs where the user later elevated Connect to register AegisWarp2Service,
  // elevate service teardown BEFORE Inno Setup deletes any files or the Installed Apps entry.
  if (not IsAdmin) and ServiceKeyExists() and FileExists(CoreExe) and ServiceBelongsToDir(InstallDir, False) then
  begin
    if not UninstallSilent then
    begin
      if SuppressibleMsgBox(
        'AegisWarp-2 Protection Service is registered for this installation. Administrator permission is required to cleanly remove the service and restore Windows network settings before uninstalling.' + #13#10#13#10 + 'Continue and elevate?',
        mbConfirmation, MB_YESNO, IDYES) = IDNO then
      begin
        Result := False;
        Exit;
      end;
    end;

    // Close tray UI only; let --uninstall-service stop AegisWarp2Service gracefully via SCM.
    TerminateUiProcessesInDir(InstallDir);

    Launched := ShellExec('runas', CoreExe, '--uninstall-service --restore-internet', ExtractFileDir(CoreExe), SW_HIDE, ewWaitUntilTerminated, ResultCode);
    if (not Launched) or (ResultCode <> 0) or ServiceKeyExists() then
    begin
      SuppressibleMsgBox(
        'Could not remove AegisWarp-2 Protection Service (administrator permission is required). Uninstall has been cancelled so your network configuration and files are not left in a partial state.',
        mbError, MB_OK, IDOK);
      Result := False;
      Exit;
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  InstallDir, CoreExe: string;
  ResultCode: Integer;
  Ran: Boolean;
begin
  if CurUninstallStep = usUninstall then
  begin
    InstallDir := ExpandConstant('{app}');
    CoreExe := AddBackslash(InstallDir) + 'App\aegiswarp-core.exe';

    // 1. Close tray-minimized UI only (do NOT force-kill aegiswarp-core.exe before graceful SCM teardown).
    TerminateUiProcessesInDir(InstallDir);

    // 2. Gracefully stop/remove AegisWarp2Service, boot recovery task, and WFP rules via SCM.
    if IsAdmin and ServiceKeyExists() and FileExists(CoreExe) and ServiceBelongsToDir(InstallDir, IsAdminInstallMode) then
    begin
      Ran := Exec(CoreExe, '--uninstall-service --restore-internet', ExtractFileDir(CoreExe), SW_HIDE, ewWaitUntilTerminated, ResultCode);
      if (not Ran) or (ResultCode <> 0) or ServiceKeyExists() then
      begin
        StopProtectionService();
        SuppressibleMsgBox(
          'Warning: AegisWarp2Service cleanup returned an error. If network filtering persists, run aegiswarp-core.exe --restore-internet as Administrator.',
          mbError, MB_OK, IDOK);
      end;
    end;

    // 3. Remove HKCU startup Run entry if it points to this installation (including UI-toggled entries).
    RemoveStartupRunKeyForDir(InstallDir);

    // 4. Final handle sweep strictly after graceful service teardown before file deletion.
    TerminateAppProcessesInDir(InstallDir);
  end;
end;
