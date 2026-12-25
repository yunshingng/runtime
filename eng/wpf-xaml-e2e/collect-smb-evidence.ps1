[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$ClientIp,
 [string]$ShareName='WpfAudit',
 [string]$TestUser='WpfAuditTest',
 [datetime]$Since=(Get-Date).AddHours(-1),
 [string]$OutputPath='C:\\WpfXpsUncLab\\smb-server-evidence.txt'
)
$ErrorActionPreference='Stop'
$admin=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run elevated on the SMB target server.'}
function EventData($event){
 $xml=[xml]$event.ToXml(); $m=@{}
 foreach($n in $xml.Event.EventData.Data){$m[[string]$n.Name]=[string]$n.InnerText}
 return $m
}
$all=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=@(4624,4625,4663,5145);StartTime=$Since} -ErrorAction SilentlyContinue)
$selected=@()
foreach($e in $all){
 $d=EventData $e
 $ip=$d.IpAddress
 $user=if($d.TargetUserName){$d.TargetUserName}else{$d.SubjectUserName}
 $matchesIp=($ClientIp -eq '*' -or $ip -eq $ClientIp -or $ip -eq "::ffff:$ClientIp")
 $matchesUser=($user -eq $TestUser)
 $matchesFile=($e.Id -eq 4663 -and $d.ObjectName -match '(?i)\\(probe\.cur|arial\.ttf|profile\.icm|uri-control\.png|audit-calibration\.bin|audit-calibration-local\.bin)
  $selected += [pscustomobject]@{
   Id=$e.Id
   Time=$e.TimeCreated.ToString('o')
   Data=$d
   Message=$e.Message
  }
 }
}
$lines=[System.Collections.Generic.List[string]]::new()
$lines.Add('WPF XPS SMB evidence; metadata only; no passwords or NTLM responses collected.')
$lines.Add("Collected=$((Get-Date).ToString('o')); ClientIp=$ClientIp; Share=$ShareName; TestUser=$TestUser; Since=$($Since.ToString('o'))")
$lines.Add("MATCHING_EVENTS=$($selected.Count)")
foreach($e in ($selected|Sort-Object Time)){
 $d=$e.Data
 $lines.Add("--- Event $($e.Id) $($e.Time) ---")
 $lines.Add("User=$($d.SubjectDomainName)\\$($d.SubjectUserName); TargetUser=$($d.TargetUserName); Ip=$($d.IpAddress); LogonType=$($d.LogonType); LogonProcess=$($d.LogonProcessName); AuthPackage=$($d.AuthenticationPackageName); LmPackage=$($d.LmPackageName)")
 if($e.Id -eq 5145){
  $mask=0
  if($d.AccessMask -match '^0x'){[void][int]::TryParse($d.AccessMask.Substring(2),[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture,[ref]$mask)}
  $readRequested=(($mask -band 1) -ne 0)
  $reason=[string]$d.AccessReason
  $granted=($reason -match '(?i)ReadData.*Granted' -or $e.Message -match '(?im)ReadData\s*\(or ListDirectory\):\s*Granted')
  $lines.Add("Share=$($d.ShareName); RelativeTarget=$($d.RelativeTargetName); AccessMask=$($d.AccessMask); ReadDataRequested=$readRequested; AccessList=$($d.AccessList); AccessReason=$reason; ReadDataGranted=$granted")
 } elseif($e.Id -eq 4663){
  $mask=0
  if($d.AccessMask -match '^0x'){[void][int]::TryParse($d.AccessMask.Substring(2),[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture,[ref]$mask)}
  $lines.Add("Object=$($d.ObjectName); AccessMask=$($d.AccessMask); ReadDataBit=$((($mask -band 1) -ne 0))")
 }
}
$network=@($selected|Where-Object {$_.Id -in 4624,4625 -and $_.Data.LogonType -eq '3'})
$ntlm=@($network|Where-Object {$_.Data.AuthenticationPackageName -match '(?i)^NTLM$' -or $_.Data.LogonProcessName -match '(?i)NtLmSsp' -or $_.Data.LmPackageName -match '(?i)NTLM'})
$success=@($ntlm|Where-Object {$_.Id -eq 4624})
$failure=@($ntlm|Where-Object {$_.Id -eq 4625})
$lines.Add("NTLM_NETWORK_LOGONS=$($ntlm.Count); SUCCESS_4624=$($success.Count); FAILURE_4625=$($failure.Count)")
if($success.Count){$lines.Add('NTLM_AUTHENTICATION=SUCCESS (4624, LogonType 3); this is not proof of password/hash disclosure.')}
elseif($failure.Count){$lines.Add('NTLM_AUTHENTICATION=ATTEMPT_ONLY (4625); success not observed.')}
else{$lines.Add('NTLM_AUTHENTICATION=NOT_CONFIRMED.')}
foreach($file in 'probe.cur','arial.ttf','profile.icm','uri-control.png','audit-calibration.bin','audit-calibration-local.bin'){
 $shareEvents=@($selected|Where-Object {$_.Id -eq 5145 -and $_.Data.ShareName -match [regex]::Escape($ShareName) -and $_.Data.RelativeTargetName -match "(?i)^$([regex]::Escape($file))$"})
 $readGranted=@($shareEvents|Where-Object {$_.Message -match '(?im)ReadData\s*\(or ListDirectory\):\s*Granted' -or $_.Data.AccessReason -match '(?i)ReadData.*Granted'})
 $fileEvents=@($selected|Where-Object {$_.Id -eq 4663 -and $_.Data.ObjectName -match "(?i)\\$([regex]::Escape($file))$"})
 $fileRead=@($fileEvents|Where-Object {$m=0;[void][int]::TryParse($_.Data.AccessMask.Substring(2),[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture,[ref]$m);($m -band 1)-ne 0})
 $lines.Add("FILE=$file; EVENT5145=$($shareEvents.Count); READ_GRANTED=$($readGranted.Count); EVENT4663=$($fileEvents.Count); READ_AUDITED=$($fileRead.Count)")
}
New-Item -ItemType Directory -Path (Split-Path -Parent $OutputPath) -Force | Out-Null
$lines | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Get-Content -LiteralPath $OutputPath
)
 $matchesAuditShare=($e.Id -eq 5145 -and $d.ShareName -match [regex]::Escape($ShareName) -and $matchesUser)
 if(($matchesIp -and ($e.Id -notin 4624,4625 -or $matchesUser)) -or $matchesFile -or (($e.Id -in 4624,4625) -and $matchesUser) -or $matchesAuditShare){
  $selected += [pscustomobject]@{
   Id=$e.Id
   Time=$e.TimeCreated.ToString('o')
   Data=$d
   Message=$e.Message
  }
 }
}
$lines=[System.Collections.Generic.List[string]]::new()
$lines.Add('WPF XPS SMB evidence; metadata only; no passwords or NTLM responses collected.')
$lines.Add("Collected=$((Get-Date).ToString('o')); ClientIp=$ClientIp; Share=$ShareName; TestUser=$TestUser; Since=$($Since.ToString('o'))")
$lines.Add("MATCHING_EVENTS=$($selected.Count)")
foreach($e in ($selected|Sort-Object Time)){
 $d=$e.Data
 $lines.Add("--- Event $($e.Id) $($e.Time) ---")
 $lines.Add("User=$($d.SubjectDomainName)\\$($d.SubjectUserName); TargetUser=$($d.TargetUserName); Ip=$($d.IpAddress); LogonType=$($d.LogonType); LogonProcess=$($d.LogonProcessName); AuthPackage=$($d.AuthenticationPackageName); LmPackage=$($d.LmPackageName)")
 if($e.Id -eq 5145){
  $mask=0
  if($d.AccessMask -match '^0x'){[void][int]::TryParse($d.AccessMask.Substring(2),[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture,[ref]$mask)}
  $readRequested=(($mask -band 1) -ne 0)
  $reason=[string]$d.AccessReason
  $granted=($reason -match '(?i)ReadData.*Granted' -or $e.Message -match '(?im)ReadData\s*\(or ListDirectory\):\s*Granted')
  $lines.Add("Share=$($d.ShareName); RelativeTarget=$($d.RelativeTargetName); AccessMask=$($d.AccessMask); ReadDataRequested=$readRequested; AccessList=$($d.AccessList); AccessReason=$reason; ReadDataGranted=$granted")
 } elseif($e.Id -eq 4663){
  $mask=0
  if($d.AccessMask -match '^0x'){[void][int]::TryParse($d.AccessMask.Substring(2),[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture,[ref]$mask)}
  $lines.Add("Object=$($d.ObjectName); AccessMask=$($d.AccessMask); ReadDataBit=$((($mask -band 1) -ne 0))")
 }
}
$network=@($selected|Where-Object {$_.Id -in 4624,4625 -and $_.Data.LogonType -eq '3'})
$ntlm=@($network|Where-Object {$_.Data.AuthenticationPackageName -match '(?i)^NTLM$' -or $_.Data.LogonProcessName -match '(?i)NtLmSsp' -or $_.Data.LmPackageName -match '(?i)NTLM'})
$success=@($ntlm|Where-Object {$_.Id -eq 4624})
$failure=@($ntlm|Where-Object {$_.Id -eq 4625})
$lines.Add("NTLM_NETWORK_LOGONS=$($ntlm.Count); SUCCESS_4624=$($success.Count); FAILURE_4625=$($failure.Count)")
if($success.Count){$lines.Add('NTLM_AUTHENTICATION=SUCCESS (4624, LogonType 3); this is not proof of password/hash disclosure.')}
elseif($failure.Count){$lines.Add('NTLM_AUTHENTICATION=ATTEMPT_ONLY (4625); success not observed.')}
else{$lines.Add('NTLM_AUTHENTICATION=NOT_CONFIRMED.')}
foreach($file in 'probe.cur','arial.ttf','profile.icm','uri-control.png','audit-calibration.bin','audit-calibration-local.bin'){
 $shareEvents=@($selected|Where-Object {$_.Id -eq 5145 -and $_.Data.ShareName -match [regex]::Escape($ShareName) -and $_.Data.RelativeTargetName -match "(?i)^$([regex]::Escape($file))$"})
 $readGranted=@($shareEvents|Where-Object {$_.Message -match '(?im)ReadData\s*\(or ListDirectory\):\s*Granted' -or $_.Data.AccessReason -match '(?i)ReadData.*Granted'})
 $fileEvents=@($selected|Where-Object {$_.Id -eq 4663 -and $_.Data.ObjectName -match "(?i)\\$([regex]::Escape($file))$"})
 $fileRead=@($fileEvents|Where-Object {$m=0;[void][int]::TryParse($_.Data.AccessMask.Substring(2),[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture,[ref]$m);($m -band 1)-ne 0})
 $lines.Add("FILE=$file; EVENT5145=$($shareEvents.Count); READ_GRANTED=$($readGranted.Count); EVENT4663=$($fileEvents.Count); READ_AUDITED=$($fileRead.Count)")
}
New-Item -ItemType Directory -Path (Split-Path -Parent $OutputPath) -Force | Out-Null
$lines | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Get-Content -LiteralPath $OutputPath
