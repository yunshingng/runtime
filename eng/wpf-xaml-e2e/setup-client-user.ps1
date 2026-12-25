[CmdletBinding()]
param([string]$TestUser='WpfAuditTest')
$ErrorActionPreference='Stop'
$admin=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run elevated on the dedicated Windows client.'}
if(Get-LocalUser -Name $TestUser -ErrorAction SilentlyContinue){throw "Local user $TestUser already exists; refusing to change it."}
$password=Read-Host "Enter the same disposable password configured on the SMB lab server for $TestUser" -AsSecureString
New-LocalUser -Name $TestUser -Password $password -Description 'Disposable WPF XAML security lab account' -PasswordNeverExpires | Out-Null
Write-Host "Created standard local account $env:COMPUTERNAME\$TestUser (not an administrator)."
Write-Host "Open an interactive shell as this user: runas /user:$env:COMPUTERNAME\$TestUser powershell.exe"
Write-Host 'Run run-xps-e2e.ps1 from that shell. Do not elevate the WPF client.'
