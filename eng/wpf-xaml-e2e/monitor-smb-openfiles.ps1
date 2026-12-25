[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$ShareName,
 [Parameter(Mandatory=$true)][string]$OutputPath,
 [int]$DurationSeconds=120
)
$ErrorActionPreference='Continue'
New-Item -ItemType Directory -Path (Split-Path -Parent $OutputPath) -Force | Out-Null
"START=$((Get-Date).ToUniversalTime().ToString('o')); SHARE=$ShareName" | Set-Content -LiteralPath $OutputPath -Encoding UTF8
if(-not (Get-Command Get-SmbOpenFile -ErrorAction SilentlyContinue)){
 "GET_SMB_OPEN_FILE=UNAVAILABLE" | Add-Content -LiteralPath $OutputPath
 exit 0
}
$deadline=(Get-Date).AddSeconds($DurationSeconds)
while((Get-Date) -lt $deadline){
 try{
  $files=@(Get-SmbOpenFile -ErrorAction Stop | Where-Object {$_.ShareName -eq $ShareName})
  foreach($f in $files){
   $relative=[string]$f.ShareRelativePath
   if($relative -match '(?i)(probe\.cur|arial\.ttf|profile\.icm|uri-control\.png|audit-calibration\.bin)$'){
    "$((Get-Date).ToUniversalTime().ToString('o'))|$relative|$($f.Path)|$($f.ClientUserName)|$($f.Permissions)" | Add-Content -LiteralPath $OutputPath
   }
  }
 }catch{
  "ERROR=$($_.Exception.Message)" | Add-Content -LiteralPath $OutputPath
 }
 Start-Sleep -Milliseconds 5
}
"END=$((Get-Date).ToUniversalTime().ToString('o'))" | Add-Content -LiteralPath $OutputPath
