[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$admin=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'GitHub Windows runner must execute this lab step elevated.'}
$share='WpfAuditCI'
$root=Join-Path $env:RUNNER_TEMP 'WpfAuditCI-Share'
$work=Join-Path $env:RUNNER_TEMP 'WpfAuditCI-Work'
$httpLog=Join-Path $work 'xaml-http-requests.txt'
$clientReport=Join-Path $work 'wpf-client-report.txt'
$evidence=Join-Path $work 'smb-server-evidence.txt'
$smbEtw=Join-Path $work 'smbserver-etw.etl'
$smbEtwReport=Join-Path $work 'smbserver-etw-evidence.txt'
$smbEtwSession='WpfSmbServerEtwProof'
$smbEtwStarted=$false
$backup=Join-Path $work 'audit-policy-before.csv'
$server=$null
$shareCreated=$false
$auditChanged=$false
$start=Get-Date
$account="$env:COMPUTERNAME\$env:USERNAME"
$pngBase64='iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/XwAAAABJRU5ErkJggg=='
New-Item -ItemType Directory -Path $work -Force | Out-Null
if(Get-SmbShare -Name $share -ErrorAction SilentlyContinue){throw "Unexpected pre-existing share $share"}
try {
 New-Item -ItemType Directory -Path $root -Force | Out-Null
 $cursor=Get-ChildItem (Join-Path $env:WINDIR 'Cursors') -Filter '*.cur' -File | Select-Object -First 1
 $font=Join-Path $env:WINDIR 'Fonts\arial.ttf'
 $icc=Get-ChildItem (Join-Path $env:WINDIR 'System32\spool\drivers\color') -File | Where-Object {$_.Extension -in '.icc','.icm' -and $_.Name -match '(?i)sRGB'} | Select-Object -First 1
 if(-not $cursor -or -not (Test-Path $font) -or -not $icc){throw 'Required cursor/font/ICC fixture not found on runner.'}
 Copy-Item $cursor.FullName (Join-Path $root 'probe.cur') -Force
 Copy-Item $font (Join-Path $root 'arial.ttf') -Force
 Copy-Item $icc.FullName (Join-Path $root 'profile.icm') -Force
 [IO.File]::WriteAllBytes((Join-Path $root 'uri-control.png'),[Convert]::FromBase64String($pngBase64))
 & icacls.exe $root /inheritance:e | Out-Null
 & icacls.exe $root /grant "${account}:(OI)(CI)R" /T /C | Out-Null
 if($LASTEXITCODE -ne 0){throw 'Could not grant runner account read access to SMB fixtures.'}
 New-SmbShare -Name $share -Path $root -ReadAccess $account -CachingMode None | Out-Null
 $shareCreated=$true
 foreach($asset in 'probe.cur','arial.ttf','profile.icm','uri-control.png'){
  $path=Join-Path $root $asset
  $acl=Get-Acl -LiteralPath $path -Audit
  $world=[System.Security.Principal.SecurityIdentifier]::new('S-1-1-0')
  $rule=[System.Security.AccessControl.FileSystemAuditRule]::new($world,[System.Security.AccessControl.FileSystemRights]::ReadData,[System.Security.AccessControl.AuditFlags]::Success)
  $null=$acl.AddAuditRule($rule); Set-Acl -LiteralPath $path -AclObject $acl
 }
 & auditpol.exe /backup /file:$backup | Out-Null
 if($LASTEXITCODE -ne 0 -or -not (Test-Path $backup)){throw 'Could not back up runner audit policy.'}
 $auditChanged=$true
 foreach($subcategory in 'Detailed File Share','Logon'){
  & auditpol.exe /set /subcategory:$subcategory /success:enable /failure:enable | Out-Null
  if($LASTEXITCODE -ne 0){throw "Could not enable $subcategory audit."}
 }
 $fileSystemAuditGuid='{0CCE921D-69AE-11D9-BED3-505054503030}'
 & auditpol.exe /set /subcategory:$fileSystemAuditGuid /success:enable /failure:enable | Out-Null
 if($LASTEXITCODE -ne 0){throw 'Could not enable File System audit by subcategory GUID.'}
 $auditPolicyText=(& auditpol.exe /get /subcategory:$fileSystemAuditGuid | Out-String)
 $auditPolicyText | Set-Content -LiteralPath (Join-Path $work 'audit-policy-effective.txt') -Encoding UTF8
 Write-Host $auditPolicyText
 # Calibrate Event 4663 independently: read a dedicated SACL-protected file over the same SMB share.
 $calibrationPath=Join-Path $root 'audit-calibration.bin'
 [IO.File]::WriteAllBytes($calibrationPath,[Text.Encoding]::UTF8.GetBytes('WPF SMB audit calibration'))
 $calAcl=Get-Acl -LiteralPath $calibrationPath -Audit
 $calRule=[System.Security.AccessControl.FileSystemAuditRule]::new($world,[System.Security.AccessControl.FileSystemRights]::ReadData,[System.Security.AccessControl.AuditFlags]::Success)
 $null=$calAcl.AddAuditRule($calRule); Set-Acl -LiteralPath $calibrationPath -AclObject $calAcl
 $localCalibrationPath=Join-Path $root 'audit-calibration-local.bin'
 [IO.File]::WriteAllBytes($localCalibrationPath,[Text.Encoding]::UTF8.GetBytes('WPF local file audit calibration'))
 $localCalAcl=Get-Acl -LiteralPath $localCalibrationPath -Audit
 $null=$localCalAcl.AddAuditRule($calRule); Set-Acl -LiteralPath $localCalibrationPath -AclObject $localCalAcl
 $null=[IO.File]::ReadAllBytes($localCalibrationPath)
 $localCalEvent=Get-WinEvent -FilterHashtable @{LogName='Security';Id=4663;StartTime=$start} -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -match '(?i)audit-calibration-local\.bin' -and $_.Message -match '(?i)ReadData' } |
  Select-Object -First 1
 if($localCalEvent){"CI_LOCAL_4663_CALIBRATION=PASS; EventRecordId=$($localCalEvent.RecordId)"}else{"CI_LOCAL_4663_CALIBRATION=NOT_OBSERVED"}
 $calibrationBytes=[IO.File]::ReadAllBytes("\\127.0.0.1\$share\audit-calibration.bin")
 if($calibrationBytes.Length -eq 0){throw 'SMB calibration read returned an empty file.'}
 $calDeadline=(Get-Date).AddSeconds(8); $calEvent=$null
 do {
  $calEvent=Get-WinEvent -FilterHashtable @{LogName='Security';Id=4663;StartTime=$start} -ErrorAction SilentlyContinue |
   Where-Object { $_.Message -match '(?i)audit-calibration\.bin' -and $_.Message -match '(?i)ReadData' } |
   Select-Object -First 1
  if(-not $calEvent){Start-Sleep -Milliseconds 250}
 } while(-not $calEvent -and (Get-Date) -lt $calDeadline)
 $calibrationPassed=[bool]$calEvent
 if($calibrationPassed){
  "CI_4663_CALIBRATION=PASS; EventRecordId=$($calEvent.RecordId); Time=$($calEvent.TimeCreated.ToString('o'))"
 } else {
  "CI_4663_CALIBRATION=FAIL; direct SMB read returned $($calibrationBytes.Length) bytes but no 4663 was observed."
  $calAcl | Format-List Path,Owner,Audit | Out-String | Set-Content -LiteralPath (Join-Path $work 'calibration-sacl.txt')
 }
 $serverScript=Join-Path $PSScriptRoot 'serve-xaml.ps1'
 $pwsh=(Get-Command pwsh).Source
 $server=Start-Process -FilePath $pwsh -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$serverScript,'-SmbHost','127.0.0.1','-ShareName',$share,'-Port','8765','-LogPath',$httpLog) -PassThru -WindowStyle Hidden
 $ready=$false
 for($i=0;$i -lt 40;$i++){
  if($server.HasExited){throw "XAML server exited early with code $($server.ExitCode)"}
  $tcp=[Net.Sockets.TcpClient]::new()
  try{$tcp.Connect('127.0.0.1',8765);$ready=$true;break}catch{Start-Sleep -Milliseconds 250}finally{$tcp.Dispose()}
 }
 if(-not $ready){throw 'XAML HTTP listener did not become ready.'}
 # Capture server-side SMB2 CREATE/READ ETW events. Event 111 reports Status, LengthRead and FileGUID.
 & logman.exe start $smbEtwSession -p '{D48CE617-33A2-4BC3-A5C7-11AA4F29619E}' 0x3 5 -o $smbEtw -ets | Out-Null
 if($LASTEXITCODE -ne 0){throw "Could not start SMBServer ETW session: $LASTEXITCODE"}
 $smbEtwStarted=$true
 $assembly=Join-Path $PSScriptRoot 'src\bin\Release\net10.0-windows\WpfXpsUncE2E.dll'
 if(-not (Test-Path $assembly)){throw "Built harness not found: $assembly"}
 & dotnet $assembly --smb-host 127.0.0.1 --share $share --test-user $env:USERNAME --xaml-base-url http://127.0.0.1:8765/ --work-dir $work --report $clientReport --http-log $httpLog --auto-ui --ci-allow-elevated
 if($LASTEXITCODE -ne 0){throw "Automated WPF XPS navigation failed with exit code $LASTEXITCODE"}
 # Stop the trace before parsing it; this is server-provider evidence, not a client-side access request.
 & logman.exe stop $smbEtwSession -ets | Out-Null
 if($LASTEXITCODE -ne 0){throw "Could not stop SMBServer ETW session: $LASTEXITCODE"}
 $smbEtwStarted=$false
 if(-not (Test-Path -LiteralPath $smbEtw)){throw 'SMBServer ETW trace file was not created.'}
 function Get-EtwFields($event){
  $xml=[xml]$event.ToXml(); $map=@{}
  foreach($node in $xml.Event.EventData.Data){$map[[string]$node.Name]=[string]$node.InnerText}
  return $map
 }
 $etwEvents=@(Get-WinEvent -Path $smbEtw -ErrorAction Stop | Where-Object {$_.ProviderName -eq 'Microsoft-Windows-SMBServer' -and $_.Id -in 8,108,11,111})
 $createNames=@{}
 foreach($event in ($etwEvents|Where-Object {$_.Id -eq 8})){
  $d=Get-EtwFields $event
  $key="$($d.SessionId):$($d.MessageId)"
  if($d.FileName){$createNames[$key]=[string]$d.FileName}
 }
 $fileByGuid=@{}
 foreach($event in ($etwEvents|Where-Object {$_.Id -eq 108})){
  $d=Get-EtwFields $event
  $key="$($d.SessionId):$($d.MessageId)"
  $name=$createNames[$key]
  if($name -and $d.FileGUID){$fileByGuid[[string]$d.FileGUID.ToLowerInvariant()]=[IO.Path]::GetFileName($name)}
 }
 $etwCounts=@{}
 foreach($name in 'probe.cur','arial.ttf','profile.icm','uri-control.png'){$etwCounts[$name]=[pscustomobject]@{Responses=0;Bytes=0}}
 foreach($event in ($etwEvents|Where-Object {$_.Id -eq 111})){
  $d=Get-EtwFields $event
  $guid=([string]$d.FileGUID).ToLowerInvariant()
  $name=$fileByGuid[$guid]
  if(-not $name -or -not $etwCounts.ContainsKey($name)){continue}
  $status=1
  if($d.Status -match '^0x'){$status=[Convert]::ToUInt32($d.Status.Substring(2),16)}elseif($d.Status -match '^\d+ & (Join-Path $PSScriptRoot 'collect-smb-evidence.ps1') -ClientIp 127.0.0.1 -ShareName $share -TestUser $env:USERNAME -Since $start -OutputPath $evidence | Out-Null
 $httpText=Get-Content -LiteralPath $httpLog -Raw
 foreach($case in 'allowed-control','disallowed-control','uri-control','cursor','font','color'){
  if($httpText -notmatch "case=$case run="){throw "Missing HTTP request for XPS route $case"}
 }
 $evidenceText=Get-Content -LiteralPath $evidence -Raw
 $readCounts=@{}
 foreach($asset in 'probe.cur','arial.ttf','profile.icm'){
  $line=($evidenceText -split "\r?\n" | Where-Object {$_ -match "FILE=$([regex]::Escape($asset));"})
  $count=0
  if($line -match 'READ_GRANTED=(\d+)'){$count=[int]$Matches[1]}
  $readCounts[$asset]=$count
 }
 $uriLine=($evidenceText -split "\r?\n" | Where-Object {$_ -match 'FILE=uri-control\.png;'})
 $uriRead=0
 if($uriLine -match 'READ_GRANTED=(\d+)'){$uriRead=[int]$Matches[1]}
 "CI_LOOPBACK_HTTP_ROUTES=PASS (6/6)"
 "CI_LOOPBACK_TARGET_READDATA_GRANTS=$($readCounts | ConvertTo-Json -Compress)"
 "CI_LOOPBACK_URI_CONTROL_READS=$uriRead"
 "CLIENT_REPORT=$clientReport"
 "HTTP_LOG=$httpLog"
 "SMB_EVIDENCE=$evidence"
 if(-not $calibrationPassed){Write-Warning '4663 file-system audit calibration unavailable on this hosted runner; do not interpret 5145 as proof that file bytes were read.'}
 if(($readCounts.Values | Where-Object {$_ -gt 0}).Count -ne 3){throw 'Not all three suspected TypeConverter resources had 5145 ReadData-granted access checks.'}
 if($uriRead -gt 0){throw 'ImageSource URI negative control unexpectedly received a ReadData-granted access check.'}
 if($evidenceText -match 'NTLM_AUTHENTICATION=SUCCESS'){Write-Host 'CI_LOOPBACK_NTLM=SUCCESS'}elseif($evidenceText -match 'NTLM_AUTHENTICATION=ATTEMPT_ONLY'){Write-Host 'CI_LOOPBACK_NTLM=ATTEMPT_ONLY'}else{Write-Host 'CI_LOOPBACK_NTLM=NOT_CONFIRMED'}
 Write-Host 'CI_LOOPBACK_E2E=PASS (XPS external-XAML navigation plus SMB ReadData-granted access checks; not proof of file-byte reads or NTLM authentication)'
} finally {
 if($smbEtwStarted){& logman.exe stop $smbEtwSession -ets | Out-Null}
 if($server -and -not $server.HasExited){Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue}
 if($shareCreated){Remove-SmbShare -Name $share -Force -ErrorAction SilentlyContinue}
 if($auditChanged -and (Test-Path $backup)){& auditpol.exe /restore /file:$backup | Out-Null}
 if(Test-Path $root){Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue}
}
){$status=[uint32]$d.Status}
  $length=0
  if($d.LengthRead -match '^\d+ & (Join-Path $PSScriptRoot 'collect-smb-evidence.ps1') -ClientIp 127.0.0.1 -ShareName $share -TestUser $env:USERNAME -Since $start -OutputPath $evidence | Out-Null
 $httpText=Get-Content -LiteralPath $httpLog -Raw
 foreach($case in 'allowed-control','disallowed-control','uri-control','cursor','font','color'){
  if($httpText -notmatch "case=$case run="){throw "Missing HTTP request for XPS route $case"}
 }
 $evidenceText=Get-Content -LiteralPath $evidence -Raw
 $readCounts=@{}
 foreach($asset in 'probe.cur','arial.ttf','profile.icm'){
  $line=($evidenceText -split "\r?\n" | Where-Object {$_ -match "FILE=$([regex]::Escape($asset));"})
  $count=0
  if($line -match 'READ_GRANTED=(\d+)'){$count=[int]$Matches[1]}
  $readCounts[$asset]=$count
 }
 $uriLine=($evidenceText -split "\r?\n" | Where-Object {$_ -match 'FILE=uri-control\.png;'})
 $uriRead=0
 if($uriLine -match 'READ_GRANTED=(\d+)'){$uriRead=[int]$Matches[1]}
 "CI_LOOPBACK_HTTP_ROUTES=PASS (6/6)"
 "CI_LOOPBACK_TARGET_READDATA_GRANTS=$($readCounts | ConvertTo-Json -Compress)"
 "CI_LOOPBACK_URI_CONTROL_READS=$uriRead"
 "CLIENT_REPORT=$clientReport"
 "HTTP_LOG=$httpLog"
 "SMB_EVIDENCE=$evidence"
 if(-not $calibrationPassed){Write-Warning '4663 file-system audit calibration unavailable on this hosted runner; do not interpret 5145 as proof that file bytes were read.'}
 if(($readCounts.Values | Where-Object {$_ -gt 0}).Count -ne 3){throw 'Not all three suspected TypeConverter resources had 5145 ReadData-granted access checks.'}
 if($uriRead -gt 0){throw 'ImageSource URI negative control unexpectedly received a ReadData-granted access check.'}
 if($evidenceText -match 'NTLM_AUTHENTICATION=SUCCESS'){Write-Host 'CI_LOOPBACK_NTLM=SUCCESS'}elseif($evidenceText -match 'NTLM_AUTHENTICATION=ATTEMPT_ONLY'){Write-Host 'CI_LOOPBACK_NTLM=ATTEMPT_ONLY'}else{Write-Host 'CI_LOOPBACK_NTLM=NOT_CONFIRMED'}
 Write-Host 'CI_LOOPBACK_E2E=PASS (XPS external-XAML navigation plus SMB ReadData-granted access checks; not proof of file-byte reads or NTLM authentication)'
} finally {
 if($server -and -not $server.HasExited){Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue}
 if($shareCreated){Remove-SmbShare -Name $share -Force -ErrorAction SilentlyContinue}
 if($auditChanged -and (Test-Path $backup)){& auditpol.exe /restore /file:$backup | Out-Null}
 if(Test-Path $root){Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue}
}
){$length=[int64]$d.LengthRead}
  if($status -eq 0 -and $length -gt 0){
   $etwCounts[$name].Responses++
   $etwCounts[$name].Bytes+=$length
  }
 }
 $etwLines=[System.Collections.Generic.List[string]]::new()
 $etwLines.Add('SMBServer ETW evidence; provider-side successful SMB2 READ responses only.')
 $etwLines.Add("Provider=Microsoft-Windows-SMBServer; Trace=$smbEtw; Events=$($etwEvents.Count)")
 foreach($name in $etwCounts.Keys){
  $v=$etwCounts[$name]
  $etwLines.Add("FILE=$name; READ_RESPONSES=$($v.Responses); BYTES_RETURNED=$($v.Bytes)")
 }
 $etwLines | Set-Content -LiteralPath $smbEtwReport -Encoding UTF8
 Get-Content -LiteralPath $smbEtwReport
 foreach($name in 'probe.cur','arial.ttf','profile.icm'){
  if($etwCounts[$name].Bytes -le 0){throw "SMBServer ETW did not confirm a successful nonzero-byte SMB2 READ response for $name"}
 }
 if($etwCounts['uri-control.png'].Bytes -gt 0){throw 'SMBServer ETW observed unexpected SMB2 READ response bytes for the ImageSource negative control.'}
 & (Join-Path $PSScriptRoot 'collect-smb-evidence.ps1') -ClientIp 127.0.0.1 -ShareName $share -TestUser $env:USERNAME -Since $start -OutputPath $evidence | Out-Null
 $httpText=Get-Content -LiteralPath $httpLog -Raw
 foreach($case in 'allowed-control','disallowed-control','uri-control','cursor','font','color'){
  if($httpText -notmatch "case=$case run="){throw "Missing HTTP request for XPS route $case"}
 }
 $evidenceText=Get-Content -LiteralPath $evidence -Raw
 $readCounts=@{}
 foreach($asset in 'probe.cur','arial.ttf','profile.icm'){
  $line=($evidenceText -split "\r?\n" | Where-Object {$_ -match "FILE=$([regex]::Escape($asset));"})
  $count=0
  if($line -match 'READ_GRANTED=(\d+)'){$count=[int]$Matches[1]}
  $readCounts[$asset]=$count
 }
 $uriLine=($evidenceText -split "\r?\n" | Where-Object {$_ -match 'FILE=uri-control\.png;'})
 $uriRead=0
 if($uriLine -match 'READ_GRANTED=(\d+)'){$uriRead=[int]$Matches[1]}
 "CI_LOOPBACK_HTTP_ROUTES=PASS (6/6)"
 "CI_LOOPBACK_TARGET_READDATA_GRANTS=$($readCounts | ConvertTo-Json -Compress)"
 "CI_LOOPBACK_URI_CONTROL_READS=$uriRead"
 "CLIENT_REPORT=$clientReport"
 "HTTP_LOG=$httpLog"
 "SMB_EVIDENCE=$evidence"
 if(-not $calibrationPassed){Write-Warning '4663 file-system audit calibration unavailable on this hosted runner; do not interpret 5145 as proof that file bytes were read.'}
 if(($readCounts.Values | Where-Object {$_ -gt 0}).Count -ne 3){throw 'Not all three suspected TypeConverter resources had 5145 ReadData-granted access checks.'}
 if($uriRead -gt 0){throw 'ImageSource URI negative control unexpectedly received a ReadData-granted access check.'}
 if($evidenceText -match 'NTLM_AUTHENTICATION=SUCCESS'){Write-Host 'CI_LOOPBACK_NTLM=SUCCESS'}elseif($evidenceText -match 'NTLM_AUTHENTICATION=ATTEMPT_ONLY'){Write-Host 'CI_LOOPBACK_NTLM=ATTEMPT_ONLY'}else{Write-Host 'CI_LOOPBACK_NTLM=NOT_CONFIRMED'}
 Write-Host 'CI_LOOPBACK_E2E=PASS (XPS external-XAML navigation plus SMB ReadData-granted access checks; not proof of file-byte reads or NTLM authentication)'
} finally {
 if($server -and -not $server.HasExited){Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue}
 if($shareCreated){Remove-SmbShare -Name $share -Force -ErrorAction SilentlyContinue}
 if($auditChanged -and (Test-Path $backup)){& auditpol.exe /restore /file:$backup | Out-Null}
 if(Test-Path $root){Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue}
}
