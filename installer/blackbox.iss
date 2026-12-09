; Blackbox setup. Build with scripts\build-installer.ps1, which compiles the
; release binaries and passes AppVersion from Cargo.toml.
;
; Unattended install (e.g. for Intune or a deployment script):
;   Blackbox-Setup-x.y.z.exe /VERYSILENT /RECIPIENT=age1...
; Add /MERGETASKS="!evidence" to leave Windows logging settings alone, or
; /TYPE=technician /MERGETASKS="assoc" for the viewer tools only (no
; recording) with double-click to open bundles. A technician install makes
; the technician key (or, with /TECHKEY=<key file>, uses an existing one);
; add /APIKEY=<file with an Anthropic API key> to set up Claude analysis too.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#define BinDir "..\target\release"

[Setup]
AppId={{6E3B1F0A-5C2D-4B8E-9A41-B1ACB0C5E7D2}
AppName=Blackbox
AppVersion={#AppVersion}
AppVerName=Blackbox {#AppVersion}
AppPublisher=Blackbox
; File properties of the setup exe (Details tab); without this the file
; version shows 0.0.0.0.
VersionInfoVersion={#AppVersion}
VersionInfoProductVersion={#AppVersion}
VersionInfoProductName=Blackbox
VersionInfoDescription=Blackbox Setup
; bbx install expects %ProgramFiles%\Blackbox; keep the folder fixed.
DefaultDirName={autopf}\Blackbox
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\dist
OutputBaseFilename=Blackbox-Setup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\assets\blackbox.ico
UninstallDisplayName=Blackbox
UninstallDisplayIcon={app}\bbx.exe
ChangesEnvironment=yes
ChangesAssociations=yes
; The service and tray agent are stopped in PrepareToInstall instead.
CloseApplications=no

[Types]
Name: "recorder";   Description: "Record this PC (service, tray icon and tools)"
Name: "technician"; Description: "Technician tools only (open and analyze bundles, no recording)"

[Components]
Name: "tools";    Description: "bbx command-line tools and viewer"; Types: recorder technician; Flags: fixed
Name: "recorder"; Description: "Recording service and tray icon";  Types: recorder

[Tasks]
Name: "evidence"; Description: "Configure Windows to keep more evidence (larger event logs, crash dumps, Right Ctrl + Scroll Lock crash for total freezes)"; Components: recorder
; Off by default; ticked automatically for "Technician tools only" (CurPageChanged).
; Unattended: /MERGETASKS="assoc".
Name: "assoc"; Description: "Open encrypted Blackbox bundles (.zip.age) by double-clicking them"; Components: tools; Flags: unchecked

[Files]
Source: "{#BinDir}\bbx.exe";       DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\bbx-agent.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: recorder

[Registry]
; Put bbx on the system PATH so it works from any prompt.
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"; \
  ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Check: NeedsAddPath(ExpandConstant('{app}'))
; Double-click a .zip.age bundle to open it in the viewer (technician PCs).
Root: HKA; Subkey: "Software\Classes\.age"; ValueType: string; ValueName: ""; ValueData: "Blackbox.Bundle"; Flags: uninsdeletevalue; Tasks: assoc
Root: HKA; Subkey: "Software\Classes\.age\OpenWithProgids"; ValueType: string; ValueName: "Blackbox.Bundle"; ValueData: ""; Flags: uninsdeletevalue; Tasks: assoc
Root: HKA; Subkey: "Software\Classes\Blackbox.Bundle"; ValueType: string; ValueName: ""; ValueData: "Blackbox bundle"; Flags: uninsdeletekey; Tasks: assoc
Root: HKA; Subkey: "Software\Classes\Blackbox.Bundle\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\bbx.exe,0"; Tasks: assoc
Root: HKA; Subkey: "Software\Classes\Blackbox.Bundle\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\bbx.exe"" view ""%1"" --idle-exit 600"; Tasks: assoc

[Icons]
; Starts recording again (UAC prompt if it was stopped) and shows the tray icon.
Name: "{autoprograms}\Blackbox"; Filename: "{app}\bbx-agent.exe"; Parameters: "--start"; \
  Comment: "Start recording and show the Blackbox tray icon"; Components: recorder
; Asks for a bundle from a client and opens it in the viewer.
Name: "{autoprograms}\Blackbox Viewer"; Filename: "{app}\bbx.exe"; Parameters: "view --idle-exit 600"; \
  Comment: "Open a Blackbox bundle from a client"; Components: tools

[UninstallDelete]
Type: files; Name: "{app}\install.log"
Type: files; Name: "{app}\*.old-*"

[Code]
var
  KeyPage: TInputQueryWizardPage;
  // Technician installs: the technician key and the Anthropic API key, saved
  // in the technician's %APPDATA%\Blackbox where the viewer looks for them.
  TechPage: TInputOptionWizardPage;
  TechFilePage: TInputFileWizardPage;
  ApiPage: TInputQueryWizardPage;
  // An installed Blackbox service existed before this run (upgrade).
  WasRecording: Boolean;
  // The files were replaced and bbx install ran.
  InstallFinished: Boolean;
  // Where the old program files were moved aside (empty: not moved).
  SetAsideBbx, SetAsideAgent: String;

// Move an installed program file aside so a new one can be written even if
// an old process that can't exit (stuck inside a Windows call) still has it
// open: Windows allows renaming such a file, just not replacing it.
function SetAside(Name: String): String;
var
  Path, Dest: String;
begin
  Result := '';
  Path := ExpandConstant('{app}\') + Name;
  if not FileExists(Path) then
    exit;
  Dest := Path + '.old-' + GetDateTimeString('yyyymmddhhnnss', #0, #0);
  if RenameFile(Path, Dest) then
    Result := Dest;
end;

// Delete files moved aside by this or earlier upgrades; any still locked
// stay until the next one (or uninstall).
procedure RemoveSetAside();
var
  FindRec: TFindRec;
begin
  if FindFirst(ExpandConstant('{app}\*.old-*'), FindRec) then
  try
    repeat
      DeleteFile(ExpandConstant('{app}\') + FindRec.Name);
    until not FindNext(FindRec);
  finally
    FindClose(FindRec);
  end;
end;

function NeedsAddPath(Dir: String): Boolean;
var
  Paths: String;
begin
  if not RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Paths) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Paths) + ';') = 0;
end;

procedure RemovePath(Dir: String);
var
  Paths: String;
  P: Integer;
begin
  if not RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Paths) then
    exit;
  P := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Paths) + ';');
  if P = 0 then
    exit;
  if P = 1 then
    Delete(Paths, 1, Length(Dir) + 1)
  else
    Delete(Paths, P - 1, Length(Dir) + 1);
  RegWriteExpandStringValue(HKLM, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Paths);
end;

function TechKeyPath(): String;
begin
  Result := ExpandConstant('{userappdata}\Blackbox\blackbox-tech.key');
end;

function ApiKeyPath(): String;
begin
  Result := ExpandConstant('{userappdata}\Blackbox\anthropic.key');
end;

// The first line of a file that isn't blank or a # comment ('' if none).
function GetFirstLine(Path: String): String;
var
  Lines: TArrayOfString;
  I: Integer;
begin
  Result := '';
  if not LoadStringsFromFile(Path, Lines) then
    exit;
  for I := 0 to GetArrayLength(Lines) - 1 do
    if (Trim(Lines[I]) <> '') and (Copy(Trim(Lines[I]), 1, 1) <> '#') then
    begin
      Result := Trim(Lines[I]);
      exit;
    end;
end;

// The public key bbx writes into the key file's header ('' if none).
function TechPublicKey(): String;
var
  Lines: TArrayOfString;
  I: Integer;
begin
  Result := '';
  if not LoadStringsFromFile(TechKeyPath(), Lines) then
    exit;
  for I := 0 to GetArrayLength(Lines) - 1 do
    if Copy(Lines[I], 1, 14) = '# public key: ' then
    begin
      Result := Trim(Copy(Lines[I], 15, 200));
      exit;
    end;
end;

function IsTechnicianInstall(): Boolean;
begin
  Result := not WizardIsComponentSelected('recorder');
end;

procedure InitializeWizard;
begin
  KeyPage := CreateInputQueryPage(wpSelectTasks,
    'Technician key',
    'Who should be able to open exported evidence?',
    'Paste the technician''s public key (it starts with age1). Bundles exported from this PC ' +
    'will then always be encrypted so only that technician can open them.' + #13#10#13#10 +
    'The technician gets it by installing Blackbox with "Technician tools only": setup shows it at the end.' + #13#10 +
    'Leave this blank to keep the current setting, or to export without encryption.');
  KeyPage.Add('Public key:', False);
  KeyPage.Values[0] := ExpandConstant('{param:RECIPIENT|}');

  TechPage := CreateInputOptionPage(KeyPage.ID,
    'Your technician key',
    'Bundles from clients are encrypted so only this key can open them.',
    'Setup saves the key on this PC for your Windows account, and the viewer uses it by itself.',
    True, False);
  TechPage.Add('Create a new key (the first time you use Blackbox)');
  TechPage.Add('Use a key file I already have (from another PC or a backup)');
  TechPage.SelectedValueIndex := 0;

  TechFilePage := CreateInputFilePage(TechPage.ID,
    'Your technician key',
    'Which key file should this PC use?',
    'Choose your technician key file. Setup copies it; the original stays where it is.');
  TechFilePage.Add('Key file:', 'Technician key (*.key)|*.key|All files|*.*', '.key');
  if ExpandConstant('{param:TECHKEY|}') <> '' then
  begin
    TechPage.SelectedValueIndex := 1;
    TechFilePage.Values[0] := ExpandConstant('{param:TECHKEY|}');
  end;

  ApiPage := CreateInputQueryPage(TechFilePage.ID,
    'Claude analysis',
    'Let the viewer ask Claude what went wrong (optional).',
    'Paste your Anthropic API key (it starts with sk-ant-). It''s saved on this PC only. ' +
    'You can skip this and add it later in the viewer''s Claude analysis tab.');
  ApiPage.Add('API key:', True);
  if ExpandConstant('{param:APIKEY|}') <> '' then
    ApiPage.Values[0] := Trim(GetFirstLine(ExpandConstant('{param:APIKEY|}')));
end;

var
  AssocDefaulted: Boolean;
  PublicKeyEdit: TNewEdit;

// Technician install: show the public key on the last page, selectable, for
// the Technician key page of each client's setup.
procedure ShowPublicKey();
var
  Key: String;
begin
  Key := TechPublicKey();
  if Key = '' then
    exit;
  WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 +
    'Your technician public key is below. Paste it into the Technician key page when you install ' +
    'Blackbox on a client''s PC; then only you can open the bundles that PC sends.';
  WizardForm.AdjustLabelHeight(WizardForm.FinishedLabel);
  PublicKeyEdit := TNewEdit.Create(WizardForm);
  PublicKeyEdit.Parent := WizardForm.FinishedPage;
  PublicKeyEdit.Left := WizardForm.FinishedLabel.Left;
  PublicKeyEdit.Width := WizardForm.FinishedLabel.Width;
  PublicKeyEdit.Top := WizardForm.FinishedLabel.Top + WizardForm.FinishedLabel.Height + ScaleY(12);
  PublicKeyEdit.ReadOnly := True;
  PublicKeyEdit.Text := Key;
  PublicKeyEdit.SelectAll();
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  // A technician-only install is for opening bundles: tick the double-click
  // option the first time the tasks page shows (never untick a choice).
  if (CurPageID = wpSelectTasks) and not AssocDefaulted then
  begin
    AssocDefaulted := True;
    if not WizardIsComponentSelected('recorder') then
      WizardSelectTasks('assoc');
  end;
  if (CurPageID = wpFinished) and IsTechnicianInstall() and (PublicKeyEdit = nil) then
    ShowPublicKey();
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if PageID = KeyPage.ID then
    Result := IsTechnicianInstall()
  // Technician pages: only for a technician install, and only for what this
  // PC doesn't have yet (a key already here is kept; the viewer adds more).
  else if PageID = TechPage.ID then
    Result := not IsTechnicianInstall() or FileExists(TechKeyPath())
  else if PageID = TechFilePage.ID then
    Result := not IsTechnicianInstall() or FileExists(TechKeyPath()) or (TechPage.SelectedValueIndex <> 1)
  else if PageID = ApiPage.ID then
    Result := not IsTechnicianInstall() or FileExists(ApiKeyPath());
end;

function LooksLikeKeyFile(Path: String): Boolean;
var
  Text: AnsiString;
begin
  Result := FileExists(Path) and LoadStringFromFile(Path, Text) and (Pos('AGE-SECRET-KEY-', Text) > 0);
end;

function ValidKey(Key: String): Boolean;
begin
  Result := (Key = '') or ((Copy(Key, 1, 4) = 'age1') and (Length(Key) = 62));
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = KeyPage.ID then
  begin
    KeyPage.Values[0] := Trim(KeyPage.Values[0]);
    if not ValidKey(KeyPage.Values[0]) then
    begin
      MsgBox('That doesn''t look like a technician public key. It should be 62 characters and start with age1.', mbError, MB_OK);
      Result := False;
    end;
  end
  else if CurPageID = TechFilePage.ID then
  begin
    if not LooksLikeKeyFile(Trim(TechFilePage.Values[0])) then
    begin
      MsgBox('That isn''t a technician key file. Choose the .key file Blackbox made (it contains a line starting with AGE-SECRET-KEY-).', mbError, MB_OK);
      Result := False;
    end;
  end
  else if CurPageID = ApiPage.ID then
  begin
    ApiPage.Values[0] := Trim(ApiPage.Values[0]);
    if (ApiPage.Values[0] <> '') and (Copy(ApiPage.Values[0], 1, 3) <> 'sk-') then
    begin
      MsgBox('That doesn''t look like an Anthropic API key (they start with sk-ant-). Fix it, or clear the box to skip.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

// Technician install: make or import the technician key and save the API key
// in %APPDATA%\Blackbox, where the viewer looks. (If setup was elevated as a
// different administrator they land in that account; the viewer then asks
// for them the first time, which still works.)
procedure SetUpTechnician();
var
  Bbx, Args, Key: String;
  Rc: Integer;
begin
  Bbx := ExpandConstant('{app}\bbx.exe');
  if not FileExists(TechKeyPath()) then
  begin
    if (TechPage.SelectedValueIndex = 1) and (Trim(TechFilePage.Values[0]) <> '') then
      Args := 'import-key "' + Trim(TechFilePage.Values[0]) + '"'
    else
      Args := 'keygen';
    WizardForm.StatusLabel.Caption := 'Setting up your technician key...';
    if not Exec(Bbx, Args, '', SW_HIDE, ewWaitUntilTerminated, Rc) or (Rc <> 0) then
      SuppressibleMsgBox('Your technician key couldn''t be set up (code ' + IntToStr(Rc) + '). ' +
        'The viewer will ask for it the first time you open an encrypted bundle.', mbError, MB_OK, IDOK);
  end;
  Key := Trim(ApiPage.Values[0]);
  if (Key <> '') and not FileExists(ApiKeyPath()) then
  begin
    ForceDirectories(ExtractFileDir(ApiKeyPath()));
    SaveStringToFile(ApiKeyPath(), '# Anthropic API key for Blackbox''s Claude analysis.' + #13#10 + Key + #13#10, False);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Rc: Integer;
begin
  Result := '';
  if WizardSilent and not ValidKey(Trim(KeyPage.Values[0])) then
  begin
    Result := 'The /RECIPIENT value is not a valid technician public key (62 characters, starting with age1).';
    exit;
  end;
  // An upgrade: stop the service, both ETW sessions, the tray agent and any
  // open viewer (bbx view) so their files can be replaced. bbx install
  // starts recording again; DeinitializeSetup does if setup stops early.
  if FileExists(ExpandConstant('{app}\bbx.exe')) then
  begin
    WasRecording := Exec(ExpandConstant('{sys}\sc.exe'), 'query Blackbox', '', SW_HIDE, ewWaitUntilTerminated, Rc) and (Rc = 0);
    Exec(ExpandConstant('{app}\bbx.exe'), 'stop', '', SW_HIDE, ewWaitUntilTerminated, Rc);
  end;
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM bbx-agent.exe /F', '', SW_HIDE, ewWaitUntilTerminated, Rc);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM bbx.exe /F', '', SW_HIDE, ewWaitUntilTerminated, Rc);
  RemoveSetAside();
  SetAsideBbx := SetAside('bbx.exe');
  SetAsideAgent := SetAside('bbx-agent.exe');
end;

// Setup stopped after PrepareToInstall (cancelled, or a file couldn't be
// replaced): don't leave the PC unrecorded. Start the old copy again.
procedure DeinitializeSetup();
var
  Rc: Integer;
begin
  // Put back program files moved aside if setup didn't get to replace them.
  if not InstallFinished then
  begin
    if (SetAsideBbx <> '') and not FileExists(ExpandConstant('{app}\bbx.exe')) then
      RenameFile(SetAsideBbx, ExpandConstant('{app}\bbx.exe'));
    if (SetAsideAgent <> '') and not FileExists(ExpandConstant('{app}\bbx-agent.exe')) then
      RenameFile(SetAsideAgent, ExpandConstant('{app}\bbx-agent.exe'));
  end;
  if WasRecording and not InstallFinished and FileExists(ExpandConstant('{app}\bbx.exe')) then
  begin
    Exec(ExpandConstant('{app}\bbx.exe'), 'start', '', SW_HIDE, ewWaitUntilTerminated, Rc);
    if FileExists(ExpandConstant('{app}\bbx-agent.exe')) then
      ExecAsOriginalUser(ExpandConstant('{app}\bbx-agent.exe'), '', '', SW_SHOWNORMAL, ewNoWait, Rc);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Args, Log: String;
  Rc: Integer;
begin
  if CurStep <> ssPostInstall then
    exit;
  InstallFinished := True;
  RemoveSetAside();
  if IsTechnicianInstall() then
  begin
    SetUpTechnician();
    exit;
  end;
  Args := 'install';
  if not WizardIsTaskSelected('evidence') then
    Args := Args + ' --no-system-changes';
  if Trim(KeyPage.Values[0]) <> '' then
    Args := Args + ' --recipient ' + Trim(KeyPage.Values[0]);
  Log := ExpandConstant('{app}\install.log');
  WizardForm.StatusLabel.Caption := 'Registering the Blackbox service and starting recording...';
  if not Exec(ExpandConstant('{cmd}'),
      '/c ""' + ExpandConstant('{app}\bbx.exe') + '" ' + Args + ' > "' + Log + '" 2>&1"',
      ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, Rc) or (Rc <> 0) then
    SuppressibleMsgBox('Blackbox was copied, but setting up the service failed (code ' + IntToStr(Rc) + ').' + #13#10#13#10 +
      'Details are in ' + Log, mbError, MB_OK, IDOK);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Args: String;
  Rc: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    Args := 'uninstall';
    if DirExists(ExpandConstant('{commonappdata}\Blackbox')) and
       (SuppressibleMsgBox('Also delete everything Blackbox has recorded on this PC?' + #13#10#13#10 +
          'Choose No to keep the recordings in ' + ExpandConstant('{commonappdata}\Blackbox') + '.',
          mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES) then
      Args := Args + ' --purge';
    // Removes the service, ETW sessions and tray agent before the files go.
    Exec(ExpandConstant('{app}\bbx.exe'), Args, '', SW_HIDE, ewWaitUntilTerminated, Rc);
  end
  else if CurUninstallStep = usPostUninstall then
    RemovePath(ExpandConstant('{app}'));
end;
