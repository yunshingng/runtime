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
$backup=Join-Path $work 'audit-policy-before.csv'
$etlPath=Join-Path $work 'kernel-file.etl'
$etlXml=Join-Path $work 'kernel-file.xml'
$traceSession='WpfXpsKernelFileTrace'
$traceStarted=$false
$server=$null
$shareCreated=$false
$auditChanged=$false
$userCreated=$false
$mappingCreated=$false
$start=Get-Date
$testUser='WpfXpsCIUser'
$account="$env:COMPUTERNAME\$testUser"
$testPassword=$null
$plainPassword=$null
$pngBase64='iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/XwAAAABJRU5ErkJggg=='
New-Item -ItemType Directory -Path $work -Force | Out-Null
if(Get-SmbShare -Name $share -ErrorAction SilentlyContinue){throw "Unexpected pre-existing share $share"}
if(Get-LocalUser -Name $testUser -ErrorAction SilentlyContinue){throw "Unexpected pre-existing local user $testUser"}
try {
 $plainPassword="WpfXps-" + [Guid]::NewGuid().ToString('N') + "-Aa1!"
 $testPassword=ConvertTo-SecureString $plainPassword -AsPlainText -Force
 New-LocalUser -Name $testUser -Password $testPassword -PasswordNeverExpires -AccountNeverExpires -Description 'Disposable CI SMB authentication identity' | Out-Null
 $userCreated=$true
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
  $authenticatedUsers='NT AUTHORITY\Authenticated Users'
  & icacls.exe $root /grant "${account}:(OI)(CI)R" /grant "$($authenticatedUsers):(OI)(CI)R" /T /C | Out-Null
 if($LASTEXITCODE -ne 0){throw 'Could not grant runner account read access to SMB fixtures.'}
  New-SmbShare -Name $share -Path $root -ReadAccess @($account,$authenticatedUsers) -CachingMode None | Out-Null
  "CI_SHARE_READ_IDENTITIES=$account; $authenticatedUsers"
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
 $remoteShare="\\127.0.0.1\$share"
 $localUser=Get-LocalUser -Name $testUser
 "CI_SMB_TEST_ACCOUNT=$account; Enabled=$($localUser.Enabled); PasswordRequired=$($localUser.PasswordRequired); SID=$($localUser.SID.Value)"
 try {
  $null=New-SmbMapping -RemotePath $remoteShare -UserName $account -Password $plainPassword -Persistent:$false -ErrorAction Stop
  $mappingCreated=$true
  $plainPassword=$null
 } catch {
  "CI_SMB_MAPPING_ERROR=$($_.Exception.Message)"
  $failed=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=(Get-Date).AddMinutes(-2)} -ErrorAction SilentlyContinue | Select-Object -First 10)
  foreach($ev in $failed){
   $xml=[xml]$ev.ToXml(); $d=@{}
   foreach($node in $xml.Event.EventData.Data){$d[[string]$node.Name]=[string]$node.InnerText}
   if($d.TargetUserName -eq $testUser){
    "CI_SMB_4625=Target=$($d.TargetDomainName)\\$($d.TargetUserName); Status=$($d.Status); SubStatus=$($d.SubStatus); FailureReason=$($d.FailureReason); LogonType=$($d.LogonType); Ip=$($d.IpAddress); Process=$($d.LogonProcessName); Package=$($d.AuthenticationPackageName)"
   }
  }
  $plainPassword=$null
  throw
 }
 "CI_SMB_MAPPING=ESTABLISHED; RemotePath=$remoteShare; Identity=$account"
 $kernelProvider='{EDD08927-9CC4-4E65-B970-C2560FB5C289}'
 & logman.exe start $traceSession -ets -o $etlPath -p $kernelProvider 0xFFFFFFFFFFFFFFFF 5 | Out-String | Write-Host
 if($LASTEXITCODE -ne 0){throw "Could not start Microsoft-Windows-Kernel-File ETW trace: $LASTEXITCODE"}
 $traceStarted=$true
 $calibrationBytes=[IO.File]::ReadAllBytes("$remoteShare\audit-calibration.bin")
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
 # Parent mapping is used only for calibration. Remove it before WPF starts.
 if($mappingCreated){
  Remove-SmbMapping -RemotePath $remoteShare -Force -UpdateProfile:$false -ErrorAction Stop
  $mappingCreated=$false
 }
 $remainingMappings=@(Get-SmbMapping -RemotePath $remoteShare -ErrorAction SilentlyContinue)
 if($remainingMappings.Count -gt 0){throw 'Parent calibration SMB mapping remained after Remove-SmbMapping.'}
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
 $assembly=Join-Path $PSScriptRoot 'src\bin\Release\net10.0-windows\WpfXpsUncE2E.dll'
 if(-not (Test-Path $assembly)){throw "Built harness not found: $assembly"}
 # A fresh network-credential LSA session avoids reusing the parent's calibration SMB session.
 Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
public static class WpfXpsNetOnlyLauncher {
 [StructLayout(LayoutKind.Sequential)]
 private struct STARTUPINFO {
  public int cb; public IntPtr lpReserved,lpDesktop,lpTitle;
  public int dwX,dwY,dwXSize,dwYSize,dwXCountChars,dwYCountChars,dwFillAttribute,dwFlags;
  public short wShowWindow,cbReserved2;
  public IntPtr lpReserved2,hStdInput,hStdOutput,hStdError;
 }
 [StructLayout(LayoutKind.Sequential)]
 private struct PROCESS_INFORMATION { public IntPtr hProcess,hThread; public int dwProcessId,dwThreadId; }
 [DllImport("advapi32.dll",EntryPoint="CreateProcessWithLogonW",CharSet=CharSet.Unicode,SetLastError=true)]
 private static extern bool CreateProcessWithLogonW(string user,string domain,IntPtr password,int logonFlags,
  string applicationName,StringBuilder commandLine,int creationFlags,IntPtr environment,string currentDirectory,
  ref STARTUPINFO startupInfo,out PROCESS_INFORMATION processInformation);
 [DllImport("kernel32.dll",SetLastError=true)] private static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
 [DllImport("kernel32.dll",SetLastError=true)] private static extern bool GetExitCodeProcess(IntPtr process,out uint exitCode);
 [DllImport("kernel32.dll",SetLastError=true)] private static extern bool CloseHandle(IntPtr handle);
 public static int Run(string user,string domain,IntPtr password,string executable,string arguments,
  string currentDirectory,out int processId) {
  STARTUPINFO startup=new STARTUPINFO(); startup.cb=Marshal.SizeOf(typeof(STARTUPINFO));
  PROCESS_INFORMATION process; StringBuilder command=new StringBuilder("\""+executable+"\" "+arguments);
  const int LOGON_NETCREDENTIALS_ONLY=0x00000002;
  if(!CreateProcessWithLogonW(user,domain,password,LOGON_NETCREDENTIALS_ONLY,executable,command,0,
   IntPtr.Zero,currentDirectory,ref startup,out process))
   throw new Win32Exception(Marshal.GetLastWin32Error(),"CreateProcessWithLogonW(LOGON_NETCREDENTIALS_ONLY) failed");
  try {
   processId=process.dwProcessId;
   uint wait=WaitForSingleObject(process.hProcess,0xFFFFFFFF);
   if(wait!=0) throw new Win32Exception(Marshal.GetLastWin32Error(),"Waiting for WPF failed");
   uint code; if(!GetExitCodeProcess(process.hProcess,out code)) throw new Win32Exception(Marshal.GetLastWin32Error());
   return unchecked((int)code);
  } finally { CloseHandle(process.hThread); CloseHandle(process.hProcess); }
 }
}
'@
 $dotnetExe=(Get-Command dotnet).Source
 $childArguments='"' + $assembly + '" --smb-host 127.0.0.1 --share ' + $share +
  ' --test-user ' + $testUser + ' --xaml-base-url http://127.0.0.1:8765/ --work-dir "' +
  $work + '" --report "' + $clientReport + '" --http-log "' + $httpLog +
  '" --auto-ui --ci-allow-elevated'
 $wpfStart=Get-Date
 $wpfClientPid=0
 $passwordPointer=[Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($testPassword)
 try {
  $wpfExit=[WpfXpsNetOnlyLauncher]::Run($testUser,$env:COMPUTERNAME,$passwordPointer,$dotnetExe,
   $childArguments,(Get-Location).ProviderPath,[ref]$wpfClientPid)
 } finally { [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($passwordPointer) }
 $wpfEnd=Get-Date
 if($wpfExit -ne 0){
  # Preserve Security events on failure as well; otherwise the early throw would
  # erase the evidence needed to distinguish NTLM failure from share ACL denial.
  try {
   & (Join-Path $PSScriptRoot 'collect-smb-evidence.ps1') -ClientIp 127.0.0.1 -ShareName $share -TestUser $testUser -Since $wpfStart -OutputPath $evidence | Out-Null
   Write-Host 'CI_FAILURE_SMB_EVIDENCE_BEGIN'
   Get-Content -LiteralPath $evidence | ForEach-Object { Write-Host $_ }
   Write-Host 'CI_FAILURE_SMB_EVIDENCE_END'
  } catch {
   Write-Warning "Could not collect failure-path SMB evidence: $($_.Exception.Message)"
  }
  if(Test-Path -LiteralPath $clientReport){
   Write-Host 'CI_FAILURE_WPF_CLIENT_REPORT_BEGIN'
   Get-Content -LiteralPath $clientReport | ForEach-Object { Write-Host $_ }
   Write-Host 'CI_FAILURE_WPF_CLIENT_REPORT_END'
  }
  throw "Automated WPF XPS navigation failed with exit code $wpfExit"
 }
 "CI_WPF_CHILD_PID=$wpfClientPid; LOGON_NETCREDENTIALS_ONLY=TRUE; START=$($wpfStart.ToUniversalTime().ToString('o')); END=$($wpfEnd.ToUniversalTime().ToString('o'))"
 @(
  "WPF_CHILD_PID=$wpfClientPid"
  "LOGON_NETCREDENTIALS_ONLY=TRUE"
  "START_UTC=$($wpfStart.ToUniversalTime().ToString('o'))"
  "END_UTC=$($wpfEnd.ToUniversalTime().ToString('o'))"
  "LOCAL_TOKEN=$([Security.Principal.WindowsIdentity]::GetCurrent().Name)"
  "NETWORK_CREDENTIAL_IDENTITY=$account"
 ) | Set-Content -LiteralPath (Join-Path $work 'wpf-launch-evidence.txt') -Encoding UTF8
 if($traceStarted){
  & logman.exe stop $traceSession -ets | Out-String | Write-Host
  if($LASTEXITCODE -ne 0){throw "Could not stop Kernel-File ETW trace: $LASTEXITCODE"}
  $traceStarted=$false
 }
 if(-not (Test-Path -LiteralPath $etlPath)){throw 'Kernel-File ETW trace file was not created.'}
 & tracerpt.exe $etlPath -o $etlXml -of XML -y | Out-String | Write-Host
 if($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $etlXml)){throw "tracerpt could not decode Kernel-File ETW trace: $LASTEXITCODE"}
 [xml]$traceDoc=Get-Content -LiteralPath $etlXml -Raw
 $fileNames=@{}
 $readOps=[System.Collections.Generic.List[object]]::new()
 $operationEnds=@{}
 foreach($event in $traceDoc.SelectNodes("//*[local-name()='Event']")){
  $sys=$event.SelectSingleNode("./*[local-name()='System']")
  if(-not $sys){continue}
  $idNode=$sys.SelectSingleNode("./*[local-name()='EventID']")
  if(-not $idNode){continue}
  $eventId=[int]$idNode.InnerText
  $data=@{}
  foreach($item in $event.SelectNodes("./*[local-name()='EventData']/*[local-name()='Data']")){
   $data[[string]$item.GetAttribute('Name')]=[string]$item.InnerText
  }
  if($eventId -eq 10 -and $data.ContainsKey('FileKey') -and $data.ContainsKey('FileName')){
   $fileNames[$data['FileKey']]=$data['FileName']
  } elseif($eventId -eq 15 -and $data.ContainsKey('FileKey')){
    $execution=$sys.SelectSingleNode("./*[local-name()='Execution']")
    $processId=''
    if($execution){$processId=$execution.GetAttribute('ProcessID')}
    $timeNode=$sys.SelectSingleNode("./*[local-name()='TimeCreated']")
    $eventTime=''
    if($timeNode){$eventTime=$timeNode.GetAttribute('SystemTime')}
   $readOps.Add([pscustomobject]@{
    FileKey=$data['FileKey']; Irp=$data['Irp']; IOSize=$data['IOSize']; FileObject=$data['FileObject'];
    ProcessId=$processId; Time=$eventTime
   })
  } elseif($eventId -eq 24 -and $data.ContainsKey('Irp')){
   $operationEnds[$data['Irp']]=$data['Status']
  }
 }
 $clientText=Get-Content -LiteralPath $clientReport -Raw
 $runMatch=[regex]::Match($clientText,'XPS_HYPERLINK_DISPATCH=allowed-control uri=[^?]+\?run=([a-f0-9]+)')
 if(-not $runMatch.Success){throw 'Could not recover XPS run ID from client report.'}
 $runId=$runMatch.Groups[1].Value
 $etwSummary=[System.Collections.Generic.List[string]]::new()
 $etwSummary.Add("ETW_PROVIDER=Microsoft-Windows-Kernel-File; RUN_ID=$runId; WPF_CLIENT_PID=$wpfClientPid")
 $etwSummary.Add("ETW_READ_EVENTS=$($readOps.Count); ETW_FILE_NAME_EVENTS=$($fileNames.Count); ETW_OPERATION_ENDS=$($operationEnds.Count)")
 foreach($asset in 'probe.cur','arial.ttf','profile.icm','uri-control.png'){
  $assetReads=@($readOps|Where-Object {$fileNames[$_.FileKey] -match [regex]::Escape($asset)})
  $successful=@()
  foreach($op in $assetReads){
   $status=$operationEnds[$op.Irp]
   [uint32]$statusValue=0
   $hasStatus=-not [string]::IsNullOrEmpty([string]$status)
   if($status -match '^0x([0-9a-fA-F]+)$'){
    [void][uint32]::TryParse($Matches[1],[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture,[ref]$statusValue)
   } elseif($status -match '^\d+$'){
    $statusValue=[uint32]$status
   }
   if($hasStatus -and $statusValue -eq 0){$successful += $op}
   $etwSummary.Add("ETW_READ file=$($fileNames[$op.FileKey]) fileKey=$($op.FileKey) irp=$($op.Irp) requestedBytes=$($op.IOSize) status=$status processId=$($op.ProcessId) time=$($op.Time)")
  }
  $totalBytes=0L
  foreach($op in $successful){$totalBytes += [int64]$op.IOSize}
  $etwSummary.Add("ETW_FILE=$asset; READ_EVENTS=$($assetReads.Count); SUCCESSFUL_READS=$($successful.Count); REQUESTED_BYTES=$totalBytes")
 }
 $etwReport=Join-Path $work 'kernel-file-read-evidence.txt'
 $etwSummary | Set-Content -LiteralPath $etwReport -Encoding UTF8
 Get-Content -LiteralPath $etwReport
  # Tie successful SMB redirector reads to the matching XAML route and exact WPF child PID.
  $httpLines=Get-Content -LiteralPath $httpLog
  $routeTimes=@{}
  foreach($line in $httpLines){
   if($line -match '^\[(?<time>[^\]]+)\] REQUEST .* case=(?<case>[a-z-]+) run=' + [regex]::Escape($runId) + '$'){
    $routeTimes[$Matches['case']]=[DateTimeOffset]::Parse($Matches['time'])
   }
  }
  foreach($route in 'cursor','font','color'){if(-not $routeTimes.ContainsKey($route)){throw "Missing HTTP request timestamp for $route"}}
  $nextRoute=@{cursor='font';font='color';color=$null}
  $assetRoute=@{'probe.cur'='cursor';'arial.ttf'='font';'profile.icm'='color'}
  $timedReadCounts=@{}
  foreach($asset in 'probe.cur','arial.ttf','profile.icm'){
   $route=$assetRoute[$asset]; $routeStart=$routeTimes[$route]
   $routeEnd=if($nextRoute[$route]){$routeTimes[$nextRoute[$route]]}else{[DateTimeOffset]::MaxValue}
   $mupPrefix='\Device\Mup\127.0.0.1\WpfAuditCI\'
   $matching=@($readOps|Where-Object {
    $name=[string]$fileNames[$_.FileKey]; $status=$operationEnds[$_.Irp]; [uint32]$statusValue=1
    if($status -match '^0x([0-9a-fA-F]+)
   $timedReadCounts[$asset]=$matching.Count
   foreach($op in $matching){"ETW_CORRELATED_ROUTE=$route; FILE=$asset; TIME=$($op.Time); PID=$($op.ProcessId); PATH=$($fileNames[$op.FileKey]); REQUESTED_BYTES=$($op.IOSize); NTSTATUS=0x0"}
   if($matching.Count -lt 1){
    $mupDiagnostics=@($readOps|Where-Object {
     $name=[string]$fileNames[$_.FileKey]
     ([string]$_.ProcessId -eq [string]$wpfClientPid) -and
      ($name.IndexOf($asset,[StringComparison]::OrdinalIgnoreCase) -ge 0)
    }|ForEach-Object {"PID=$($_.ProcessId); TIME=$($_.Time); NAME=$($fileNames[$_.FileKey]); IRP=$($_.Irp); STATUS=$($operationEnds[$_.Irp])"})
    $mupDiagnostics | Add-Content -LiteralPath (Join-Path $work 'kernel-file-read-evidence.txt')
    throw "No successful MUP/SMB Read by WPF PID $wpfClientPid for $asset during route $route. Candidates=$($mupDiagnostics.Count)"
   }
  }
 $successfulByAsset=@{}
 foreach($asset in 'probe.cur','arial.ttf','profile.icm','uri-control.png'){
  $line=$etwSummary | Where-Object {$_ -match "ETW_FILE=$([regex]::Escape($asset));"}
  $count=0
  if($line -match 'SUCCESSFUL_READS=(\d+)'){$count=[int]$Matches[1]}
  $successfulByAsset[$asset]=$count
 }
 if(($successfulByAsset['probe.cur'] -lt 1) -or ($successfulByAsset['arial.ttf'] -lt 1) -or ($successfulByAsset['profile.icm'] -lt 1)){
  throw 'Kernel-File ETW did not observe successful reads for all three suspected TypeConverter resources.'
 }
 if($successfulByAsset['uri-control.png'] -gt 0){throw 'Kernel-File ETW unexpectedly observed an ImageSource negative-control file read.'}

  & (Join-Path $PSScriptRoot 'collect-smb-evidence.ps1') -ClientIp 127.0.0.1 -ShareName $share -TestUser $testUser -Since $wpfStart -OutputPath $evidence | Out-Null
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
 $ntlmLine=($evidenceText -split "\r?\n" | Where-Object {$_ -match '^NTLM_SUCCESS_TARGET_LOGON_IDS='} | Select-Object -First 1)
 if($evidenceText -notmatch 'NTLM_AUTHENTICATION=SUCCESS_NTLM_V2'){throw 'No NTLMv2 LogonType 3 success was observed after WPF launch.'}
 if(-not $ntlmLine -or $ntlmLine -notmatch 'NTLM_ASSET_5145_SAME_LOGON_ID_EVENTS=([1-9][0-9]*)'){throw 'No target asset Event 5145 shared the successful NTLM logon ID.'}
 foreach($asset in 'probe.cur','arial.ttf','profile.icm'){
  if($ntlmLine -notmatch ('NTLM_ASSET_FILES_SAME_LOGON_ID=.*' + [regex]::Escape($asset))){throw "No Event 5145 for $asset shared the successful NTLM logon ID."}
 }
 Write-Host 'CI_LOOPBACK_NTLM=SUCCESS_AFTER_WPF_LAUNCH; NTLMV2; 4624_TARGET_LOGON_ID_MATCHED_TO_5145_ASSET_REQUESTS'
 Write-Host "CI_LOOPBACK_E2E=PASS; WPF_PID=$wpfClientPid; XPS_ROUTES=6/6; MUP_READS=$($timedReadCounts | ConvertTo-Json -Compress); NTLM_LOGON_ID_CORRELATED=TRUE"
} catch {
  $diagnosticPath=Join-Path $work 'security-auth-failure-diagnostics.txt'
  $diagnostics=[System.Collections.Generic.List[string]]::new()
  $diagnostics.Add("FAILURE=$($_.Exception.ToString())")
  $diagnostics.Add("WPF_START=$($wpfStart.ToUniversalTime().ToString('o'))")
  $diagnostics.Add("TEST_ACCOUNT=$account")
  $events=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=@(4624,4625,5145,4663);StartTime=$start} -ErrorAction SilentlyContinue)
  foreach($event in ($events|Sort-Object TimeCreated)){
   $xml=[xml]$event.ToXml()
   $d=@{}
   foreach($node in $xml.Event.EventData.Data){$d[[string]$node.Name]=[string]$node.InnerText}
   if($event.Id -in 4624,4625){
    if($d.TargetUserName -eq $testUser){
     $diagnostics.Add("EVENT=$($event.Id); TIME=$($event.TimeCreated.ToUniversalTime().ToString('o')); USER=$($d.TargetDomainName)\$($d.TargetUserName); LOGON_TYPE=$($d.LogonType); PROCESS=$($d.LogonProcessName); PACKAGE=$($d.AuthenticationPackageName); LM_PACKAGE=$($d.LmPackageName); STATUS=$($d.Status); SUBSTATUS=$($d.SubStatus); TARGET_LOGON_ID=$($d.TargetLogonId); IP=$($d.IpAddress)")
    }
   } elseif($event.Id -eq 5145){
    if($d.SubjectUserName -eq $testUser){
     $diagnostics.Add("EVENT=5145; TIME=$($event.TimeCreated.ToUniversalTime().ToString('o')); USER=$($d.SubjectDomainName)\$($d.SubjectUserName); SUBJECT_LOGON_ID=$($d.SubjectLogonId); IP=$($d.IpAddress); RELATIVE_TARGET=$($d.RelativeTargetName); ACCESS_MASK=$($d.AccessMask)")
    }
   } elseif($event.Id -eq 4663){
    if($d.SubjectUserName -eq $testUser){
     $diagnostics.Add("EVENT=4663; TIME=$($event.TimeCreated.ToUniversalTime().ToString('o')); USER=$($d.SubjectDomainName)\$($d.SubjectUserName); SUBJECT_LOGON_ID=$($d.SubjectLogonId); OBJECT=$($d.ObjectName); ACCESS_MASK=$($d.AccessMask)")
    }
   }
  }
  $diagnostics | Set-Content -LiteralPath $diagnosticPath -Encoding UTF8
  Get-Content -LiteralPath $diagnosticPath
  throw
} finally {
 if($traceStarted){& logman.exe stop $traceSession -ets | Out-Null; $traceStarted=$false}
 if($server -and -not $server.HasExited){Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue}
 if($mappingCreated){Remove-SmbMapping -RemotePath ("\\127.0.0.1\" + $share) -Force -UpdateProfile:$false -ErrorAction SilentlyContinue}
 if($shareCreated){Remove-SmbShare -Name $share -Force -ErrorAction SilentlyContinue}
 if($userCreated){Remove-LocalUser -Name $testUser -ErrorAction SilentlyContinue}
 if($auditChanged -and (Test-Path $backup)){& auditpol.exe /restore /file:$backup | Out-Null}
 if(Test-Path $root){Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue}
}){[void][uint32]::TryParse($Matches[1],[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture,[ref]$statusValue)}
    elseif($status -match '^\d+
   $timedReadCounts[$asset]=$matching.Count
   foreach($op in $matching){"ETW_CORRELATED_ROUTE=$route; FILE=$asset; TIME=$($op.Time); PID=$($op.ProcessId); PATH=$($fileNames[$op.FileKey]); REQUESTED_BYTES=$($op.IOSize); NTSTATUS=0x0"}
   if($matching.Count -lt 1){throw "No successful MUP/SMB Read by WPF PID $wpfClientPid for $asset during route $route."}
  }
 $successfulByAsset=@{}
 foreach($asset in 'probe.cur','arial.ttf','profile.icm','uri-control.png'){
  $line=$etwSummary | Where-Object {$_ -match "ETW_FILE=$([regex]::Escape($asset));"}
  $count=0
  if($line -match 'SUCCESSFUL_READS=(\d+)'){$count=[int]$Matches[1]}
  $successfulByAsset[$asset]=$count
 }
 if(($successfulByAsset['probe.cur'] -lt 1) -or ($successfulByAsset['arial.ttf'] -lt 1) -or ($successfulByAsset['profile.icm'] -lt 1)){
  throw 'Kernel-File ETW did not observe successful reads for all three suspected TypeConverter resources.'
 }
 if($successfulByAsset['uri-control.png'] -gt 0){throw 'Kernel-File ETW unexpectedly observed an ImageSource negative-control file read.'}

  & (Join-Path $PSScriptRoot 'collect-smb-evidence.ps1') -ClientIp 127.0.0.1 -ShareName $share -TestUser $testUser -Since $wpfStart -OutputPath $evidence | Out-Null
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
 $ntlmLine=($evidenceText -split "\r?\n" | Where-Object {$_ -match '^NTLM_SUCCESS_TARGET_LOGON_IDS='} | Select-Object -First 1)
 if($evidenceText -notmatch 'NTLM_AUTHENTICATION=SUCCESS_NTLM_V2'){throw 'No NTLMv2 LogonType 3 success was observed after WPF launch.'}
 if(-not $ntlmLine -or $ntlmLine -notmatch 'NTLM_ASSET_5145_SAME_LOGON_ID_EVENTS=([1-9][0-9]*)'){throw 'No target asset Event 5145 shared the successful NTLM logon ID.'}
 foreach($asset in 'probe.cur','arial.ttf','profile.icm'){
  if($ntlmLine -notmatch ('NTLM_ASSET_FILES_SAME_LOGON_ID=.*' + [regex]::Escape($asset))){throw "No Event 5145 for $asset shared the successful NTLM logon ID."}
 }
 Write-Host 'CI_LOOPBACK_NTLM=SUCCESS_AFTER_WPF_LAUNCH; NTLMV2; 4624_TARGET_LOGON_ID_MATCHED_TO_5145_ASSET_REQUESTS'
 Write-Host "CI_LOOPBACK_E2E=PASS; WPF_PID=$wpfClientPid; XPS_ROUTES=6/6; MUP_READS=$($timedReadCounts | ConvertTo-Json -Compress); NTLM_LOGON_ID_CORRELATED=TRUE"
} catch {
  $diagnosticPath=Join-Path $work 'security-auth-failure-diagnostics.txt'
  $diagnostics=[System.Collections.Generic.List[string]]::new()
  $diagnostics.Add("FAILURE=$($_.Exception.ToString())")
  $diagnostics.Add("WPF_START=$($wpfStart.ToUniversalTime().ToString('o'))")
  $diagnostics.Add("TEST_ACCOUNT=$account")
  $events=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=@(4624,4625,5145,4663);StartTime=$start} -ErrorAction SilentlyContinue)
  foreach($event in ($events|Sort-Object TimeCreated)){
   $xml=[xml]$event.ToXml()
   $d=@{}
   foreach($node in $xml.Event.EventData.Data){$d[[string]$node.Name]=[string]$node.InnerText}
   if($event.Id -in 4624,4625){
    if($d.TargetUserName -eq $testUser){
     $diagnostics.Add("EVENT=$($event.Id); TIME=$($event.TimeCreated.ToUniversalTime().ToString('o')); USER=$($d.TargetDomainName)\$($d.TargetUserName); LOGON_TYPE=$($d.LogonType); PROCESS=$($d.LogonProcessName); PACKAGE=$($d.AuthenticationPackageName); LM_PACKAGE=$($d.LmPackageName); STATUS=$($d.Status); SUBSTATUS=$($d.SubStatus); TARGET_LOGON_ID=$($d.TargetLogonId); IP=$($d.IpAddress)")
    }
   } elseif($event.Id -eq 5145){
    if($d.SubjectUserName -eq $testUser){
     $diagnostics.Add("EVENT=5145; TIME=$($event.TimeCreated.ToUniversalTime().ToString('o')); USER=$($d.SubjectDomainName)\$($d.SubjectUserName); SUBJECT_LOGON_ID=$($d.SubjectLogonId); IP=$($d.IpAddress); RELATIVE_TARGET=$($d.RelativeTargetName); ACCESS_MASK=$($d.AccessMask)")
    }
   } elseif($event.Id -eq 4663){
    if($d.SubjectUserName -eq $testUser){
     $diagnostics.Add("EVENT=4663; TIME=$($event.TimeCreated.ToUniversalTime().ToString('o')); USER=$($d.SubjectDomainName)\$($d.SubjectUserName); SUBJECT_LOGON_ID=$($d.SubjectLogonId); OBJECT=$($d.ObjectName); ACCESS_MASK=$($d.AccessMask)")
    }
   }
  }
  $diagnostics | Set-Content -LiteralPath $diagnosticPath -Encoding UTF8
  Get-Content -LiteralPath $diagnosticPath
  throw
} finally {
 if($traceStarted){& logman.exe stop $traceSession -ets | Out-Null; $traceStarted=$false}
 if($server -and -not $server.HasExited){Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue}
 if($mappingCreated){Remove-SmbMapping -RemotePath ("\\127.0.0.1\" + $share) -Force -UpdateProfile:$false -ErrorAction SilentlyContinue}
 if($shareCreated){Remove-SmbShare -Name $share -Force -ErrorAction SilentlyContinue}
 if($userCreated){Remove-LocalUser -Name $testUser -ErrorAction SilentlyContinue}
 if($auditChanged -and (Test-Path $backup)){& auditpol.exe /restore /file:$backup | Out-Null}
 if(Test-Path $root){Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue}
}){$statusValue=[uint32]$status}
    $readTime=[DateTimeOffset]::Parse($_.Time)
    $isMup=$name.StartsWith($mupPrefix,[StringComparison]::OrdinalIgnoreCase) -and $name.EndsWith($asset,[StringComparison]::OrdinalIgnoreCase)
    $isMup -and ([string]$_.ProcessId -eq [string]$wpfClientPid) -and
     ($statusValue -eq 0) -and ($readTime -ge $routeStart) -and ($readTime -lt $routeEnd)
   })
   $timedReadCounts[$asset]=$matching.Count
   foreach($op in $matching){"ETW_CORRELATED_ROUTE=$route; FILE=$asset; TIME=$($op.Time); PID=$($op.ProcessId); PATH=$($fileNames[$op.FileKey]); REQUESTED_BYTES=$($op.IOSize); NTSTATUS=0x0"}
   if($matching.Count -lt 1){throw "No successful MUP/SMB Read by WPF PID $wpfClientPid for $asset during route $route."}
  }
 $successfulByAsset=@{}
 foreach($asset in 'probe.cur','arial.ttf','profile.icm','uri-control.png'){
  $line=$etwSummary | Where-Object {$_ -match "ETW_FILE=$([regex]::Escape($asset));"}
  $count=0
  if($line -match 'SUCCESSFUL_READS=(\d+)'){$count=[int]$Matches[1]}
  $successfulByAsset[$asset]=$count
 }
 if(($successfulByAsset['probe.cur'] -lt 1) -or ($successfulByAsset['arial.ttf'] -lt 1) -or ($successfulByAsset['profile.icm'] -lt 1)){
  throw 'Kernel-File ETW did not observe successful reads for all three suspected TypeConverter resources.'
 }
 if($successfulByAsset['uri-control.png'] -gt 0){throw 'Kernel-File ETW unexpectedly observed an ImageSource negative-control file read.'}

  & (Join-Path $PSScriptRoot 'collect-smb-evidence.ps1') -ClientIp 127.0.0.1 -ShareName $share -TestUser $testUser -Since $wpfStart -OutputPath $evidence | Out-Null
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
 $ntlmLine=($evidenceText -split "\r?\n" | Where-Object {$_ -match '^NTLM_SUCCESS_TARGET_LOGON_IDS='} | Select-Object -First 1)
 if($evidenceText -notmatch 'NTLM_AUTHENTICATION=SUCCESS_NTLM_V2'){throw 'No NTLMv2 LogonType 3 success was observed after WPF launch.'}
 if(-not $ntlmLine -or $ntlmLine -notmatch 'NTLM_ASSET_5145_SAME_LOGON_ID_EVENTS=([1-9][0-9]*)'){throw 'No target asset Event 5145 shared the successful NTLM logon ID.'}
 foreach($asset in 'probe.cur','arial.ttf','profile.icm'){
  if($ntlmLine -notmatch ('NTLM_ASSET_FILES_SAME_LOGON_ID=.*' + [regex]::Escape($asset))){throw "No Event 5145 for $asset shared the successful NTLM logon ID."}
 }
 Write-Host 'CI_LOOPBACK_NTLM=SUCCESS_AFTER_WPF_LAUNCH; NTLMV2; 4624_TARGET_LOGON_ID_MATCHED_TO_5145_ASSET_REQUESTS'
 Write-Host "CI_LOOPBACK_E2E=PASS; WPF_PID=$wpfClientPid; XPS_ROUTES=6/6; MUP_READS=$($timedReadCounts | ConvertTo-Json -Compress); NTLM_LOGON_ID_CORRELATED=TRUE"
} catch {
  $diagnosticPath=Join-Path $work 'security-auth-failure-diagnostics.txt'
  $diagnostics=[System.Collections.Generic.List[string]]::new()
  $diagnostics.Add("FAILURE=$($_.Exception.ToString())")
  $diagnostics.Add("WPF_START=$($wpfStart.ToUniversalTime().ToString('o'))")
  $diagnostics.Add("TEST_ACCOUNT=$account")
  $events=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=@(4624,4625,5145,4663);StartTime=$start} -ErrorAction SilentlyContinue)
  foreach($event in ($events|Sort-Object TimeCreated)){
   $xml=[xml]$event.ToXml()
   $d=@{}
   foreach($node in $xml.Event.EventData.Data){$d[[string]$node.Name]=[string]$node.InnerText}
   if($event.Id -in 4624,4625){
    if($d.TargetUserName -eq $testUser){
     $diagnostics.Add("EVENT=$($event.Id); TIME=$($event.TimeCreated.ToUniversalTime().ToString('o')); USER=$($d.TargetDomainName)\$($d.TargetUserName); LOGON_TYPE=$($d.LogonType); PROCESS=$($d.LogonProcessName); PACKAGE=$($d.AuthenticationPackageName); LM_PACKAGE=$($d.LmPackageName); STATUS=$($d.Status); SUBSTATUS=$($d.SubStatus); TARGET_LOGON_ID=$($d.TargetLogonId); IP=$($d.IpAddress)")
    }
   } elseif($event.Id -eq 5145){
    if($d.SubjectUserName -eq $testUser){
     $diagnostics.Add("EVENT=5145; TIME=$($event.TimeCreated.ToUniversalTime().ToString('o')); USER=$($d.SubjectDomainName)\$($d.SubjectUserName); SUBJECT_LOGON_ID=$($d.SubjectLogonId); IP=$($d.IpAddress); RELATIVE_TARGET=$($d.RelativeTargetName); ACCESS_MASK=$($d.AccessMask)")
    }
   } elseif($event.Id -eq 4663){
    if($d.SubjectUserName -eq $testUser){
     $diagnostics.Add("EVENT=4663; TIME=$($event.TimeCreated.ToUniversalTime().ToString('o')); USER=$($d.SubjectDomainName)\$($d.SubjectUserName); SUBJECT_LOGON_ID=$($d.SubjectLogonId); OBJECT=$($d.ObjectName); ACCESS_MASK=$($d.AccessMask)")
    }
   }
  }
  $diagnostics | Set-Content -LiteralPath $diagnosticPath -Encoding UTF8
  Get-Content -LiteralPath $diagnosticPath
  throw
} finally {
 if($traceStarted){& logman.exe stop $traceSession -ets | Out-Null; $traceStarted=$false}
 if($server -and -not $server.HasExited){Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue}
 if($mappingCreated){Remove-SmbMapping -RemotePath ("\\127.0.0.1\" + $share) -Force -UpdateProfile:$false -ErrorAction SilentlyContinue}
 if($shareCreated){Remove-SmbShare -Name $share -Force -ErrorAction SilentlyContinue}
 if($userCreated){Remove-LocalUser -Name $testUser -ErrorAction SilentlyContinue}
 if($auditChanged -and (Test-Path $backup)){& auditpol.exe /restore /file:$backup | Out-Null}
 if(Test-Path $root){Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue}
}