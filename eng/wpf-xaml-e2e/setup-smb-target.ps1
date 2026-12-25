[CmdletBinding()]
param(
 [string]$ShareName='WpfAudit',
 [string]$TestUser='WpfAuditTest',
 [string]$ShareRoot='C:\WpfXpsUncLab\Share',
 [Parameter(Mandatory=$true)][string]$ClientIp,
 [int]$HttpPort=8765
)
$ErrorActionPreference='Stop'
$admin=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run elevated on a dedicated Windows SMB lab server.'}
$ip=[System.Net.IPAddress]::Any
if(-not [System.Net.IPAddress]::TryParse($ClientIp,[ref]$ip) -or $ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork){throw 'ClientIp must be a valid IPv4 address.'}
if(Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue){throw "Share $ShareName already exists; refusing to overwrite."}
if(Get-LocalUser -Name $TestUser -ErrorAction SilentlyContinue){throw "Local user $TestUser already exists; refusing to modify it."}
$rules=@('WpfXpsUncLab-SMB','WpfXpsUncLab-HTTP')
foreach($r in $rules){if(Get-NetFirewallRule -DisplayName $r -ErrorAction SilentlyContinue){throw "Firewall rule $r already exists."}}
$root=[IO.Path]::GetFullPath($ShareRoot)
if($root -ne 'C:\WpfXpsUncLab\Share'){throw 'For safety this script only manages C:\WpfXpsUncLab\Share.'}
$auditDir='C:\WpfXpsUncLab'
$backup=Join-Path $auditDir 'audit-policy-before-test.csv'
$createdUser=$false; $createdShare=$false; $createdRules=@(); $auditChanged=$false
New-Item -ItemType Directory -Path $auditDir -Force | Out-Null
try {
 $password=Read-Host "Disposable password for $env:COMPUTERNAME\$TestUser (use same password on client)" -AsSecureString
 New-LocalUser -Name $TestUser -Password $password -Description 'Disposable WPF XAML security lab account' -PasswordNeverExpires | Out-Null
 $createdUser=$true
 New-Item -ItemType Directory -Path $root -Force | Out-Null
 $cursor=Get-ChildItem (Join-Path $env:WINDIR 'Cursors') -Filter '*.cur' -File | Select-Object -First 1
 $font=Join-Path $env:WINDIR 'Fonts\arial.ttf'
 $iccDir=Join-Path $env:WINDIR 'System32\spool\drivers\color'
 $icc=Get-ChildItem $iccDir -File | Where-Object {$_.Extension -in '.icc','.icm' -and $_.Name -match '(?i)sRGB'} | Select-Object -First 1
 if(-not $cursor){throw 'No .cur file found in Windows Cursors.'}
 if(-not (Test-Path -LiteralPath $font)){throw 'Arial font file not found.'}
 if(-not $icc){throw 'No sRGB ICC/ICM profile found.'}
 Copy-Item $cursor.FullName (Join-Path $root 'probe.cur') -Force
 Copy-Item $font (Join-Path $root 'arial.ttf') -Force
 Copy-Item $icc.FullName (Join-Path $root 'profile.icm') -Force
 [IO.File]::WriteAllBytes((Join-Path $root 'uri-control.png'),[Convert]::FromBase64String('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/XwAAAABJRU5ErkJggg=='))
 $account="$env:COMPUTERNAME\$TestUser"
 & icacls.exe $root /inheritance:e | Out-Null
 & icacls.exe $root /grant "${account}:(OI)(CI)R" /T /C | Out-Null
 if($LASTEXITCODE -ne 0){throw 'icacls failed to grant read access.'}
 New-SmbShare -Name $ShareName -Path $root -ReadAccess $account -CachingMode None | Out-Null
 $createdShare=$true
 foreach($asset in 'probe.cur','arial.ttf','profile.icm','uri-control.png'){
  $path=Join-Path $root $asset
  $acl=Get-Acl -LiteralPath $path -Audit
  $rule=[System.Security.AccessControl.FileSystemAuditRule]::new($account,[System.Security.AccessControl.FileSystemRights]::ReadData,[System.Security.AccessControl.AuditFlags]::Success)
  $null=$acl.AddAuditRule($rule); Set-Acl -LiteralPath $path -AclObject $acl
 }
 & auditpol.exe /backup /file:$backup | Out-Null
 if($LASTEXITCODE -ne 0 -or -not (Test-Path $backup)){throw 'Could not back up audit policy.'}
 $auditChanged=$true
 foreach($subcategory in 'Detailed File Share','Logon','File System'){
  & auditpol.exe /set /subcategory:$subcategory /success:enable /failure:enable | Out-Null
  if($LASTEXITCODE -ne 0){throw "Could not enable audit subcategory $subcategory."}
 }
 New-NetFirewallRule -DisplayName $rules[0] -Direction Inbound -Action Allow -Protocol TCP -LocalPort 445 -RemoteAddress $ClientIp | Out-Null
 $createdRules += $rules[0]
 New-NetFirewallRule -DisplayName $rules[1] -Direction Inbound -Action Allow -Protocol TCP -LocalPort $HttpPort -RemoteAddress $ClientIp | Out-Null
 $createdRules += $rules[1]
 $ips=Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred | Where-Object {$_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*'} | Select-Object -ExpandProperty IPAddress -Unique
 @(
  'WPF XPS lab server setup completed.',
  "Server=$env:COMPUTERNAME",
  "IPv4=$($ips -join ',')",
  "Share=\\$env:COMPUTERNAME\$ShareName",
  "TestAccount=$account",
  "ShareRoot=$root",
  "ClientIp=$ClientIp",
  "HTTP=http://<server-ip>:$HttpPort/",
  "AuditBackup=$backup",
  'Enabled audit: Detailed File Share, Logon, File System; per-file SACL audits ReadData.',
  'No password or NTLM response material is written to disk.'
 ) | Set-Content -LiteralPath (Join-Path $auditDir 'target-setup.txt') -Encoding UTF8
 Get-Content (Join-Path $auditDir 'target-setup.txt')
} catch {
 foreach($r in $createdRules){Remove-NetFirewallRule -DisplayName $r -ErrorAction SilentlyContinue}
 if($createdShare){Remove-SmbShare -Name $ShareName -Force -ErrorAction SilentlyContinue}
 if($createdUser){Remove-LocalUser -Name $TestUser -ErrorAction SilentlyContinue}
 if(Test-Path $root){Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue}
 if($auditChanged -and (Test-Path $backup)){& auditpol.exe /restore /file:$backup | Out-Null}
 throw
}
