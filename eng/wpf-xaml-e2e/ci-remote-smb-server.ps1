[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][ValidateRange(1024,65535)][int]$SmbPort,
 [Parameter(Mandatory=$true)][ValidateRange(1024,65535)][int]$HttpTunnelPort,
 [Parameter(Mandatory=$true)][string]$CompletionToken,
 [int]$TimeoutSeconds=480
)
$ErrorActionPreference='Stop'
$admin=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Remote SMB server job must be elevated.'}
$share='WpfRemoteCI'; $user='WpfXamlCI'; $root=Join-Path $env:RUNNER_TEMP 'WpfRemoteSMB-Share'
$work=Join-Path $env:RUNNER_TEMP 'WpfRemoteSMB-Work'
$httpLog=Join-Path $work 'xaml-http-requests.txt'; $evidence=Join-Path $work 'smb-server-evidence.txt'
$completion=Join-Path $work 'client-complete.signal'; $auditBackup=Join-Path $work 'audit-policy-before.csv'
$server=$null; $boreSmb=$null; $boreHttp=$null; $shareCreated=$false; $userCreated=$false; $auditChanged=$false
$start=Get-Date
New-Item -ItemType Directory -Path $work -Force | Out-Null
$seed="$env:GITHUB_REPOSITORY|$env:GITHUB_RUN_ID|$env:GITHUB_RUN_ATTEMPT|wpf-xaml-remote-e2e"
$hash=[Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($seed))
$password='Wpf!'+[Convert]::ToHexString($hash).Substring(0,24)+'aA1!'
$secure=ConvertTo-SecureString $password -AsPlainText -Force
try {
 if(Get-SmbShare -Name $share -ErrorAction SilentlyContinue){throw "Refusing to overwrite existing share $share"}
 if(Get-LocalUser -Name $user -ErrorAction SilentlyContinue){throw "Refusing to overwrite existing local user $user"}
 New-LocalUser -Name $user -Password $secure -Description 'One-run synthetic WPF XAML E2E identity' -PasswordNeverExpires | Out-Null
 $userCreated=$true
 New-Item -ItemType Directory -Path $root -Force | Out-Null
 $cursor=Get-ChildItem (Join-Path $env:WINDIR 'Cursors') -Filter '*.cur' -File | Select-Object -First 1
 $font=Join-Path $env:WINDIR 'Fonts\arial.ttf'
 $icc=Get-ChildItem (Join-Path $env:WINDIR 'System32\spool\drivers\color') -File | Where-Object {$_.Extension -in '.icc','.icm' -and $_.Name -match '(?i)sRGB'} | Select-Object -First 1
 if(-not $cursor -or -not (Test-Path -LiteralPath $font) -or -not $icc){throw 'Could not locate synthetic cursor/font/ICC fixtures.'}
 Copy-Item $cursor.FullName (Join-Path $root 'probe.cur') -Force
 Copy-Item $font (Join-Path $root 'arial.ttf') -Force
 Copy-Item $icc.FullName (Join-Path $root 'profile.icm') -Force
 [IO.File]::WriteAllBytes((Join-Path $root 'uri-control.png'),[Convert]::FromBase64String('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/XwAAAABJRU5ErkJggg=='))
 [IO.File]::WriteAllBytes((Join-Path $root 'audit-calibration.bin'),[Text.Encoding]::UTF8.GetBytes('REMOTE SMB READ AUDIT CALIBRATION'))
 $account="$env:COMPUTERNAME\$user"
 & icacls.exe $root /inheritance:e | Out-Null
 & icacls.exe $root /grant ($account+':(OI)(CI)R') /T /C | Out-Null
 if($LASTEXITCODE -ne 0){throw 'Could not grant the disposable account read-only NTFS access.'}
 New-SmbShare -Name $share -Path $root -ReadAccess $account -CachingMode None | Out-Null
 $shareCreated=$true
 foreach($asset in 'probe.cur','arial.ttf','profile.icm','uri-control.png','audit-calibration.bin'){
  $path=Join-Path $root $asset
  $acl=Get-Acl -LiteralPath $path -Audit
  $rule=[System.Security.AccessControl.FileSystemAuditRule]::new($account,[System.Security.AccessControl.FileSystemRights]::ReadData,[System.Security.AccessControl.AuditFlags]::Success)
  $null=$acl.AddAuditRule($rule); Set-Acl -LiteralPath $path -AclObject $acl
 }
 & auditpol.exe /backup /file:$auditBackup | Out-Null
 if($LASTEXITCODE -ne 0 -or -not (Test-Path $auditBackup)){throw 'Could not back up audit policy.'}
 $auditChanged=$true
 foreach($subcategory in 'Detailed File Share','Logon','File System'){
  & auditpol.exe /set /subcategory:$subcategory /success:enable /failure:enable | Out-Null
  if($LASTEXITCODE -ne 0){throw "Could not enable $subcategory audit."}
 }
 $boreZip=Join-Path $work 'bore-v0.6.0-windows.zip'
 $boreUrl='https://github.com/ekzhang/bore/releases/download/v0.6.0/bore-v0.6.0-x86_64-pc-windows-msvc.zip'
 Invoke-WebRequest -Uri $boreUrl -OutFile $boreZip
 $actual=(Get-FileHash -LiteralPath $boreZip -Algorithm SHA256).Hash.ToLowerInvariant()
 $expected='01709c64fe2787cdc9a21d7030b0f08ad72dff0c36b7ecb72f4f667a55a34b4f'
 if($actual -ne $expected){throw "bore archive SHA256 mismatch: $actual"}
 $boreDir=Join-Path $work 'bore'; Expand-Archive -LiteralPath $boreZip -DestinationPath $boreDir -Force
 $boreFile=Get-ChildItem -LiteralPath $boreDir -Filter 'bore.exe' -Recurse | Select-Object -First 1
 if(-not $boreFile){throw 'Pinned bore.exe not found in verified release archive.'}
 $bore=$boreFile.FullName
 $serve=Join-Path $PSScriptRoot 'serve-xaml.ps1'
 $serverArgs=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$serve,'-SmbHost','bore.pub','-ShareName',$share,'-Port','8765','-LogPath',$httpLog,'-CompletionToken',$CompletionToken,'-CompletionPath',$completion)
 $server=Start-Process -FilePath (Get-Command pwsh).Source -ArgumentList $serverArgs -PassThru -WindowStyle Hidden
 $ready=$false
 for($i=0;$i -lt 60;$i++){
  if($server.HasExited){throw "XAML server exited early with code $($server.ExitCode)"}
  try{$null=Invoke-WebRequest -Uri 'http://127.0.0.1:8765/allowed-control.xaml' -TimeoutSec 2;$ready=$true;break}catch{Start-Sleep -Milliseconds 500}
 }
 if(-not $ready){throw 'Local XAML HTTP server did not become ready.'}
 $boreSmb=Start-Process -FilePath $bore -ArgumentList @('local','445','--local-host','127.0.0.1','--to','bore.pub','--port',"$SmbPort") -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $work 'bore-smb.stdout.txt') -RedirectStandardError (Join-Path $work 'bore-smb.stderr.txt')
 $boreHttp=Start-Process -FilePath $bore -ArgumentList @('local','8765','--local-host','127.0.0.1','--to','bore.pub','--port',"$HttpTunnelPort") -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $work 'bore-http.stdout.txt') -RedirectStandardError (Join-Path $work 'bore-http.stderr.txt')
 Start-Sleep -Seconds 5
 if($boreSmb.HasExited){throw "SMB bore tunnel exited: $((Get-Content (Join-Path $work 'bore-smb.stderr.txt') -Raw))"}
 if($boreHttp.HasExited){throw "HTTP bore tunnel exited: $((Get-Content (Join-Path $work 'bore-http.stderr.txt') -Raw))"}
 "REMOTE_SERVER_READY=1; SMB_ENDPOINT=bore.pub:$SmbPort; HTTP_ENDPOINT=http://bore.pub:$HttpTunnelPort/; Share=$share; Account=$account" | Tee-Object -FilePath (Join-Path $work 'server-ready.txt')
 $deadline=(Get-Date).AddSeconds($TimeoutSeconds)
 while((Get-Date) -lt $deadline -and -not (Test-Path -LiteralPath $completion)){
  if($server.HasExited){throw 'XAML server stopped before client completed.'}
  if($boreSmb.HasExited -or $boreHttp.HasExited){throw 'A bore tunnel exited before client completed.'}
  Start-Sleep -Seconds 2
 }
 if(-not (Test-Path -LiteralPath $completion)){throw 'Timed out waiting for remote WPF client completion signal.'}
 & (Join-Path $PSScriptRoot 'collect-smb-evidence.ps1') -ClientIp '127.0.0.1' -ShareName $share -TestUser $user -Since $start -OutputPath $evidence | Out-Null
 $evidenceText=Get-Content -LiteralPath $evidence -Raw
 foreach($asset in 'probe.cur','arial.ttf','profile.icm'){
  $line=($evidenceText -split "\r?\n" | Where-Object {$_ -match "FILE=$([regex]::Escape($asset));"})
  if(-not $line -or $line -notmatch 'READ_AUDITED=([1-9]\d*)'){throw "No server-side Event 4663 ReadData audit for $asset"}
 }
 $negative=($evidenceText -split "\r?\n" | Where-Object {$_ -match 'FILE=uri-control\.png;'})
 if($negative -and $negative -match 'READ_AUDITED=([1-9]\d*)'){throw 'ImageSource negative control unexpectedly caused an audited file read.'}
 if($evidenceText -notmatch 'NTLM_AUTHENTICATION=SUCCESS'){throw 'No successful NTLM network logon was confirmed by server-side 4624 evidence.'}
 $httpText=Get-Content -LiteralPath $httpLog -Raw
 foreach($case in 'allowed-control','disallowed-control','uri-control','cursor','font','color'){
  if($httpText -notmatch "case=$case run="){throw "Missing remote HTTP XAML route $case"}
 }
 'REMOTE_SMB_E2E=PASS; server-side 4663 ReadData audits confirmed for Cursor, FontFamily, ContextColor; ImageSource negative control had no read; NTLM 4624 confirmed.'
 Get-Content -LiteralPath $evidence
} finally {
 if($boreSmb -and -not $boreSmb.HasExited){Stop-Process -Id $boreSmb.Id -Force -ErrorAction SilentlyContinue}
 if($boreHttp -and -not $boreHttp.HasExited){Stop-Process -Id $boreHttp.Id -Force -ErrorAction SilentlyContinue}
 if($server -and -not $server.HasExited){Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue}
 if($shareCreated){Remove-SmbShare -Name $share -Force -ErrorAction SilentlyContinue}
 if($userCreated){Remove-LocalUser -Name $user -ErrorAction SilentlyContinue}
 if(Test-Path -LiteralPath $root){Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue}
 if($auditChanged -and (Test-Path -LiteralPath $auditBackup)){& auditpol.exe /restore /file:$auditBackup | Out-Null}
}
