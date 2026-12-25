[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param(
 [string]$ShareName='WpfAudit',
 [string]$TestUser='WpfAuditTest',
 [string]$ShareRoot='C:\WpfXpsUncLab\Share',
 [switch]$DeleteTestUser,
 [switch]$RestoreAuditPolicy
)
$ErrorActionPreference='Stop'
$admin=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run elevated on the dedicated lab server.'}
$expected='C:\WpfXpsUncLab\Share'
if([IO.Path]::GetFullPath($ShareRoot) -ne $expected){throw "Refusing to delete unexpected path: $ShareRoot"}
$backup='C:\WpfXpsUncLab\audit-policy-before-test.csv'
if($RestoreAuditPolicy){
 if(-not (Test-Path $backup)){throw "Audit policy backup not found: $backup"}
 Write-Warning 'auditpol /restore replaces the full local audit policy. Use only on the isolated lab server and only if no unrelated policy changes occurred during the test.'
 if($PSCmdlet.ShouldProcess('Full local audit policy','Restore from pre-test backup')){
  & auditpol.exe /restore /file:$backup | Out-Null
  if($LASTEXITCODE -ne 0){throw 'auditpol restore failed.'}
 }
}
foreach($name in 'WpfXpsUncLab-SMB','WpfXpsUncLab-HTTP'){
 if(Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue){
  if($PSCmdlet.ShouldProcess($name,'Remove lab firewall rule')){Remove-NetFirewallRule -DisplayName $name}
 }
}
if(Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue){
 if($PSCmdlet.ShouldProcess($ShareName,'Remove lab SMB share')){Remove-SmbShare -Name $ShareName -Force}
}
if($DeleteTestUser -and (Get-LocalUser -Name $TestUser -ErrorAction SilentlyContinue)){
 if($PSCmdlet.ShouldProcess($TestUser,'Delete disposable lab account')){Remove-LocalUser -Name $TestUser}
}
if(Test-Path -LiteralPath $expected){
 if($PSCmdlet.ShouldProcess($expected,'Delete lab share assets')){Remove-Item -LiteralPath $expected -Recurse -Force}
}
Write-Host 'Lab resources cleanup complete.'
if(-not $RestoreAuditPolicy){Write-Warning 'Audit policy was left enabled. Re-run with -RestoreAuditPolicy on this isolated host to restore the full saved policy.'}
