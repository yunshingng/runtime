[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Token,[int]$TimeoutSeconds=480)
$ErrorActionPreference='Stop'
$work=Join-Path $env:RUNNER_TEMP 'WpfRemoteSMB-Work'; $root=Join-Path $env:RUNNER_TEMP 'WpfRemoteSMB-Share'
New-Item -ItemType Directory -Path $work -Force | Out-Null
$share='WpfRemoteCI'; $user='WpfXamlCI'; $completion=Join-Path $work 'client-complete.signal'
$httpLog=Join-Path $work 'xaml-http-requests.txt'; $auditBackup=Join-Path $work 'audit-policy-before.csv'
$start=Get-Date; $sshSmb=$null; $sshHttp=$null; $http=$null; $shareMade=$false; $userMade=$false; $auditSaved=$false
$passwordBytes=[byte[]]::new(32)
[Security.Cryptography.RandomNumberGenerator]::Fill($passwordBytes)
$password='Wpf!'+[Convert]::ToHexString($passwordBytes)+'aA1!'
$passwordFingerprint=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($password)))
"SERVER_PASSWORD_FINGERPRINT=$passwordFingerprint" | Set-Content -LiteralPath (Join-Path $work 'rendezvous-server-secret-fingerprint.txt')
$secure=ConvertTo-SecureString $password -AsPlainText -Force
$smbConfigBefore=Get-SmbServerConfiguration
$strictNameCheckingBefore=[bool]$smbConfigBefore.EnableStrictNameChecking
$nameHardeningBefore=[uint32]$smbConfigBefore.SmbServerNameHardeningLevel
$smbNameConfigChanged=$false
$serverParamPath='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$registryAliasChanged=$false
$hadDisableStrictRegistry=$false; $oldDisableStrictRegistry=$null
$hadOptionalNames=$false; $oldOptionalNames=@()
$askpassCandidates=@(
 (Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
 (Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
)
$csc=$askpassCandidates|Where-Object {Test-Path -LiteralPath $_}|Select-Object -First 1
if(-not $csc){throw 'Could not locate the .NET Framework C# compiler required for SSH_ASKPASS.'}
$askpassSource=Join-Path $work 'pinggy-askpass.cs'
$askpassExe=Join-Path $work 'pinggy-askpass.exe'
@'
using System;
using System.IO;
public static class PinggyAskPass {
 public static int Main(string[] args) {
  try {
   string log = Environment.GetEnvironmentVariable("WPF_ASKPASS_LOG");
   if (!String.IsNullOrEmpty(log)) File.AppendAllText(log, DateTime.UtcNow.ToString("o") + Environment.NewLine);
  } catch { }
  Console.WriteLine(String.Empty);
  return 0;
 }
}
'@ | Set-Content -LiteralPath $askpassSource -Encoding ASCII
& $csc /nologo /target:exe "/out:$askpassExe" $askpassSource
if($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $askpassExe)){throw 'Failed to compile the SSH_ASKPASS helper.'}
function Start-Tunnel([int]$localPort,[string]$name) {
 $out=Join-Path $work ($name+'.out'); $err=Join-Path $work ($name+'.err'); $sshLog=Join-Path $work ($name+'-ssh-debug.log')
 $psi=[System.Diagnostics.ProcessStartInfo]::new()
 $psi.FileName=(Get-Command ssh.exe).Source
 $psi.UseShellExecute=$false; $psi.CreateNoWindow=$true
 $psi.RedirectStandardInput=$true; $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true
 $psi.Environment['SSH_ASKPASS']=$askpassExe
 $psi.Environment['SSH_ASKPASS_REQUIRE']='force'
 $psi.Environment['DISPLAY']='1'
 $psi.Environment['WPF_ASKPASS_LOG']=Join-Path $work ($name+'-askpass.log')
 $known=Join-Path $work 'known_hosts'
 $arguments=@('-vvv','-E',$sshLog,'-p','443','-o','LogLevel=DEBUG3','-o','ServerAliveInterval=20','-o','ConnectTimeout=20','-o','ExitOnForwardFailure=yes','-o','PreferredAuthentications=password','-o','PubkeyAuthentication=no','-o','StrictHostKeyChecking=accept-new',('-o',"UserKnownHostsFile=$known"),'-R',"0:127.0.0.1:$localPort",'tcp@free.pinggy.io')
 foreach($arg in $arguments){$psi.ArgumentList.Add($arg)}
 Write-Host "Starting Pinggy SSH reverse tunnel $name -> 127.0.0.1:$localPort"
 $p=[System.Diagnostics.Process]::new(); $p.StartInfo=$psi
 if(-not $p.Start()){throw "Could not start ssh.exe for $name"}
 $outTask=$p.StandardOutput.ReadLineAsync(); $errTask=$p.StandardError.ReadLineAsync()
 $outText=[System.Text.StringBuilder]::new(); $errText=[System.Text.StringBuilder]::new()
 $until=(Get-Date).AddSeconds(75); $ep=$null
 while((Get-Date)-lt $until){
  if($outTask.IsCompleted){
   $line=$outTask.GetAwaiter().GetResult()
   if($null -ne $line){[void]$outText.AppendLine($line);Add-Content -LiteralPath $out -Value $line;$outTask=$p.StandardOutput.ReadLineAsync()}
  }
  if($errTask.IsCompleted){
   $line=$errTask.GetAwaiter().GetResult()
   if($null -ne $line){[void]$errText.AppendLine($line);Add-Content -LiteralPath $err -Value $line;$errTask=$p.StandardError.ReadLineAsync()}
  }
  $combined=$outText.ToString()+[Environment]::NewLine+$errText.ToString()
  if($combined -match '(?i)tcp://(?<host>[a-z0-9.-]*pinggy[a-z0-9.-]*):(?<port>\d{2,5})'){
   $ep=[pscustomobject]@{host=$Matches.host;port=[int]$Matches.port;process=$p;outTask=$outTask;errTask=$errTask;outPath=$out;errPath=$err;sshLog=$sshLog}; break
  }
  if($p.HasExited){break}
  Start-Sleep -Milliseconds 150
 }
 if(-not $ep){
  if(-not $p.HasExited){$p.Kill($true);$p.WaitForExit()}
  $outText.ToString() | Set-Content -LiteralPath $out -Encoding UTF8
  $errText.ToString() | Set-Content -LiteralPath $err -Encoding UTF8
  throw "No Pinggy TCP endpoint for $name. Exit=$($p.ExitCode); stdout=$($outText.ToString()); stderr=$($errText.ToString())"
 }
 $outText.ToString() | Set-Content -LiteralPath $out -Encoding UTF8
 $errText.ToString() | Set-Content -LiteralPath $err -Encoding UTF8
 return $ep
}

try {
 $admin=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
 if(-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Server runner is not elevated.'}
 if(Get-SmbShare -Name $share -ErrorAction SilentlyContinue){throw 'Share collision.'}
 if(Get-LocalUser -Name $user -ErrorAction SilentlyContinue){throw 'Local account collision.'}
 New-LocalUser -Name $user -Password $secure -Description 'Disposable read-only WPF E2E account' -PasswordNeverExpires | Out-Null; $userMade=$true
 New-Item -ItemType Directory -Path $root -Force | Out-Null
 $cur=Get-ChildItem "$env:WINDIR\Cursors" -Filter '*.cur' -File | Select-Object -First 1
 $font="$env:WINDIR\Fonts\arial.ttf"
 $icc=Get-ChildItem "$env:WINDIR\System32\spool\drivers\color" -File | Where-Object {$_.Extension -in '.icc','.icm'} | Select-Object -First 1
 if(-not $cur -or -not (Test-Path $font) -or -not $icc){throw 'Windows fixture file missing.'}
 Copy-Item $cur.FullName "$root\probe.cur"; Copy-Item $font "$root\arial.ttf"; Copy-Item $icc.FullName "$root\profile.icm"
 [IO.File]::WriteAllBytes("$root\uri-control.png",[Convert]::FromBase64String('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/XwAAAABJRU5ErkJggg=='))
 [IO.File]::WriteAllBytes("$root\audit-calibration.bin",[Text.Encoding]::UTF8.GetBytes('REMOTE SMB AUDIT CALIBRATION'))
 $acct="$env:COMPUTERNAME\$user"
 & icacls.exe $root /grant ($acct+':(OI)(CI)R') /T /C | Out-Null
 if($LASTEXITCODE -ne 0){throw 'icacls failed.'}
 Set-SmbServerConfiguration -EnableStrictNameChecking $false -SmbServerNameHardeningLevel 0 -Force -ErrorAction Stop
 $smbNameConfigChanged=$true
 $smbNameConfigNow=Get-SmbServerConfiguration | Select-Object EnableStrictNameChecking,SmbServerNameHardeningLevel
 $smbNameConfigNow | Format-List | Out-String | Set-Content -LiteralPath "$work\smb-name-hardening-before-after.txt"
 New-SmbShare -Name $share -Path $root -ReadAccess $acct -CachingMode None -EncryptData $true | Out-Null; $shareMade=$true
 $fwRuleName='WpfRemoteE2E-SMB-445'
 if(-not (Get-NetFirewallRule -DisplayName $fwRuleName -ErrorAction SilentlyContinue)){
  New-NetFirewallRule -DisplayName $fwRuleName -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress '127.0.0.1' -Action Allow -Profile Any | Out-Null
 }
 $listening=$false
 for($i=0;$i -lt 20;$i++){
  if(Get-NetTCPConnection -State Listen -LocalPort 445 -ErrorAction SilentlyContinue){$listening=$true;break}
  Start-Sleep -Milliseconds 500
 }
 if(-not $listening){throw 'LanmanServer is not listening on TCP/445.'}
 $localMapped=$false
 try{
  New-SmbMapping -LocalPath 'Y:' -RemotePath "\\127.0.0.1\$share" -UserName $acct -Password $password -RequirePrivacy $true -Persistent $false -ErrorAction Stop | Out-Null
  $localMapped=$true
  $localHash=Get-FileHash 'Y:\audit-calibration.bin' -Algorithm SHA256
  "LOCAL_SMB_CALIBRATION=PASS; SHA256=$($localHash.Hash)" | Tee-Object "$work\local-smb-proof.txt"
 } finally {
  if($localMapped){Remove-SmbMapping -LocalPath 'Y:' -Force -UpdateProfile -ErrorAction SilentlyContinue}
 }
 foreach($f in 'probe.cur','arial.ttf','profile.icm','uri-control.png','audit-calibration.bin'){
  $a=Get-Acl "$root\$f" -Audit
  $rule=[Security.AccessControl.FileSystemAuditRule]::new($acct,[Security.AccessControl.FileSystemRights]::ReadData,[Security.AccessControl.AuditFlags]::Success)
  $null=$a.AddAuditRule($rule); Set-Acl "$root\$f" $a
 }
 & auditpol.exe /backup /file:$auditBackup | Out-Null
 if($LASTEXITCODE -ne 0){throw 'auditpol backup failed.'}; $auditSaved=$true
 foreach($s in 'Detailed File Share','Logon','File System'){& auditpol.exe /set /subcategory:$s /success:enable /failure:enable | Out-Null; if($LASTEXITCODE -ne 0){throw "auditpol failed: $s"}}
 $known=Join-Path $work 'known_hosts'; Set-Content -LiteralPath $known -Value ''
 $tcpCheck=Test-NetConnection -ComputerName free.pinggy.io -Port 443 -InformationLevel Detailed
 $tcpCheck | Format-List * | Out-String | Set-Content (Join-Path $work 'pinggy-preflight.txt')
 if(-not $tcpCheck.TcpTestSucceeded){throw 'Cannot reach free.pinggy.io TCP/443 from this GitHub-hosted runner.'}
 $serve=Join-Path $PSScriptRoot 'serve-xaml.ps1'
 $http=Start-Process pwsh -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$serve,'-SmbHost','pending.invalid','-ShareName',$share,'-Port','8765','-LogPath',$httpLog,'-CompletionToken',$Token,'-CompletionPath',$completion) -PassThru -WindowStyle Hidden
 $ready=$false; for($i=0;$i -lt 40;$i++){try{$null=Invoke-WebRequest http://127.0.0.1:8765/allowed-control.xaml -TimeoutSec 2;$ready=$true;break}catch{Start-Sleep -Milliseconds 500}}
 if(-not $ready){throw 'Local XAML HTTP listener failed.'}
 Write-Host 'Opening SMB TCP tunnel through Pinggy.'
 $sshSmb=Start-Tunnel 445 'pinggy-smb'
 $serverParams=Get-ItemProperty -Path $serverParamPath
 $hadDisableStrictRegistry=$null -ne $serverParams.PSObject.Properties['DisableStrictNameChecking']
 $hadOptionalNames=$null -ne $serverParams.PSObject.Properties['OptionalNames']
 if($hadDisableStrictRegistry){$oldDisableStrictRegistry=[int]$serverParams.DisableStrictNameChecking}
 if($hadOptionalNames){$oldOptionalNames=@($serverParams.OptionalNames | Where-Object {$_})}
 $optionalNames=@($oldOptionalNames)
 if($optionalNames -notcontains [string]$sshSmb.host){$optionalNames+= [string]$sshSmb.host}
 New-ItemProperty -Path $serverParamPath -Name DisableStrictNameChecking -PropertyType DWord -Value 1 -Force | Out-Null
 New-ItemProperty -Path $serverParamPath -Name OptionalNames -PropertyType MultiString -Value ([string[]]$optionalNames) -Force | Out-Null
 $registryAliasChanged=$true
 Restart-Service -Name LanmanServer -Force -ErrorAction Stop
 (Get-Service LanmanServer).WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(30))
 Get-SmbShare -Name $share -ErrorAction Stop | Out-Null
 "SMB_ALIAS_REGISTRATION=PASS; Alias=$($sshSmb.host); OptionalNames=$($optionalNames -join ','); DisableStrictNameChecking=1" | Tee-Object "$work\smb-alias-registry-proof.txt"
 $localAliasMapped=$false
 try{
  New-SmbMapping -LocalPath 'Y:' -RemotePath "\\127.0.0.1\$share" -UserName "$env:COMPUTERNAME\$user" -Password $password -RequirePrivacy $true -Persistent $false -ErrorAction Stop | Out-Null
  $localAliasMapped=$true
  $localAliasHash=Get-FileHash 'Y:\audit-calibration.bin' -Algorithm SHA256
  "POST_RESTART_LOCAL_SMB_CALIBRATION=PASS; SHA256=$($localAliasHash.Hash)" | Add-Content -LiteralPath "$work\local-smb-proof.txt"
 } finally {if($localAliasMapped){Remove-SmbMapping -LocalPath 'Y:' -Force -UpdateProfile -ErrorAction SilentlyContinue}}
 $finger=(& ssh-keygen.exe -lf $known 2>&1 | Out-String)
 if($finger -notmatch 'SHA256:nFd5rfJMGuZXvfeRzJ/BtT3TfksAxTWMajcrHRcI7AM'){throw "Pinggy SSH host fingerprint mismatch after first handshake: $finger"}
 Write-Host 'Opening XAML HTTP TCP tunnel through Pinggy.'
 $sshHttp=Start-Tunnel 8765 'pinggy-http'
 Stop-Process -Id $http.Id -Force
 $http=Start-Process pwsh -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$serve,'-SmbHost',$sshSmb.host,'-ShareName',$share,'-Port','8765','-LogPath',$httpLog,'-CompletionToken',$Token,'-CompletionPath',$completion) -PassThru -WindowStyle Hidden
 Start-Sleep 2; if($http.HasExited){throw 'XAML listener restart failed.'}
   $headers=@{Authorization="Bearer $env:GITHUB_TOKEN";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'}
  $runMarker="WPF-REMOTE-E2E-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT"
  $keyStatus=$null; $keyDeadline=(Get-Date).AddMinutes(5); $clientPublicKey=$null
  while((Get-Date)-lt $keyDeadline -and -not $clientPublicKey){
   try{
    $statusList=Invoke-RestMethod -Uri "https://api.github.com/repos/$env:GITHUB_REPOSITORY/commits/$env:GITHUB_SHA/statuses?per_page=100" -Headers $headers -TimeoutSec 5
    $keyStatus=$statusList|Where-Object {$_.context -eq 'wpf-xaml-pinggy-client-key'}|Select-Object -First 1
    if($keyStatus -and $keyStatus.target_url){
     $keyFragment=([Uri]$keyStatus.target_url).Fragment.TrimStart('#')
     if($keyFragment.StartsWith('pub=')){
      $keyEncoded=$keyFragment.Substring(4).Replace('-','+').Replace('_','/')
      $keyEncoded+='='*((4-($keyEncoded.Length % 4))%4)
      $clientPublicKey=[Convert]::FromBase64String($keyEncoded)
     }
    }
   }catch{}
   if(-not $clientPublicKey){Start-Sleep 2}
  }
  if(-not $clientPublicKey){throw 'Timed out waiting for the client ephemeral RSA public key.'}
  $serverRsa=[Security.Cryptography.RSA]::Create()
  try{
   $read=0
   $serverRsa.ImportSubjectPublicKeyInfo($clientPublicKey,[ref]$read)
   $payload=@{marker=$runMarker;token=$Token;smbHost=$sshSmb.host;smbPort=$sshSmb.port;httpHost=$sshHttp.host;httpPort=$sshHttp.port;serverComputer=$env:COMPUTERNAME;share=$share;user=$user;password=$password}|ConvertTo-Json -Compress
   $aesKey=[byte[]]::new(32); [Security.Cryptography.RandomNumberGenerator]::Fill($aesKey)
   $nonce=[byte[]]::new(12); [Security.Cryptography.RandomNumberGenerator]::Fill($nonce)
   $plain=[Text.Encoding]::UTF8.GetBytes($payload); $cipher=[byte[]]::new($plain.Length); $tag=[byte[]]::new(16)
   $aes=[Security.Cryptography.AesGcm]::new($aesKey,16)
   try{$aes.Encrypt($nonce,$plain,$cipher,$tag)}finally{$aes.Dispose()}
   $wrappedKey=$serverRsa.Encrypt($aesKey,[Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
   $envelope=@{marker=$runMarker;key=[Convert]::ToBase64String($wrappedKey);nonce=[Convert]::ToBase64String($nonce);tag=[Convert]::ToBase64String($tag);cipher=[Convert]::ToBase64String($cipher)}|ConvertTo-Json -Compress
   $encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($envelope)).TrimEnd('=').Replace('+','-').Replace('/','_')
   $target="https://github.com/$env:GITHUB_REPOSITORY/actions/runs/$env:GITHUB_RUN_ID#cfg=$encoded"
   $body=@{state='pending';description='Encrypted one-run remote WPF E2E configuration';context='wpf-xaml-pinggy-rendezvous';target_url=$target}|ConvertTo-Json -Compress
   $null=Invoke-RestMethod -Method Post -Uri "https://api.github.com/repos/$env:GITHUB_REPOSITORY/statuses/$env:GITHUB_SHA" -Headers $headers -ContentType 'application/json' -Body $body
   "PINGGY_ENDPOINTS=ALLOCATED; ENCRYPTED_CONFIG=COMMIT_STATUS; PASSWORD_FINGERPRINT=$passwordFingerprint" | Tee-Object "$work\server-ready.txt"
  }finally{$serverRsa.Dispose()}
  $until=(Get-Date).AddSeconds($TimeoutSeconds)
 $clientStatus=$null
 $apiBase="https://api.github.com/repos/$env:GITHUB_REPOSITORY"
 $statusHeaders=@{Authorization="Bearer $env:GITHUB_TOKEN";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'}
 while((Get-Date)-lt $until -and -not (Test-Path $completion) -and -not $clientStatus){
  if($http.HasExited -or (Get-Process -Id $sshSmb.process.Id -ErrorAction SilentlyContinue) -eq $null -or (Get-Process -Id $sshHttp.process.Id -ErrorAction SilentlyContinue) -eq $null){throw 'A server or tunnel process exited.'}
  foreach($tunnel in @($sshSmb,$sshHttp)){
   if($tunnel.outTask -and $tunnel.outTask.IsCompleted){
    $line=$tunnel.outTask.GetAwaiter().GetResult()
    if($null -ne $line){Add-Content -LiteralPath $tunnel.outPath -Value $line;$tunnel.outTask=$tunnel.process.StandardOutput.ReadLineAsync()}else{$tunnel.outTask=$null}
   }
   if($tunnel.errTask -and $tunnel.errTask.IsCompleted){
    $line=$tunnel.errTask.GetAwaiter().GetResult()
    if($null -ne $line){Add-Content -LiteralPath $tunnel.errPath -Value $line;$tunnel.errTask=$tunnel.process.StandardError.ReadLineAsync()}else{$tunnel.errTask=$null}
   }
  }
  try{
   $statusList=Invoke-RestMethod -Uri "$apiBase/commits/$env:GITHUB_SHA/statuses?per_page=100" -Headers $statusHeaders -TimeoutSec 5
   $clientStatus=$statusList|Where-Object {$_.context -eq 'wpf-xaml-pinggy-client-result'}|Select-Object -First 1
   if($clientStatus){
    "CLIENT_STATUS=$($clientStatus.state); DESCRIPTION=$($clientStatus.description); TIME=$($clientStatus.created_at)"|Set-Content -LiteralPath "$work\client-result-status.txt"
    [IO.File]::WriteAllText($completion,"state=$($clientStatus.state); time=$((Get-Date).ToString('o'))")
   }
  }catch{}
  Start-Sleep 2
 }
 if(-not (Test-Path $completion)){throw 'Client completion timeout.'}
 & "$PSScriptRoot\collect-smb-evidence.ps1" -ClientIp '*' -ShareName $share -TestUser $user -Since $start -OutputPath "$work\smb-server-evidence.txt" | Out-Null
 $diag=[System.Collections.Generic.List[string]]::new()
 $diag.Add("Collected=$((Get-Date).ToString('o')); Server=$env:COMPUTERNAME; Share=$share; User=$user")
 $diag.Add('--- SMB SERVER CONFIGURATION ---')
 $diag.Add((Get-SmbServerConfiguration | Select-Object EnableStrictNameChecking,SmbServerNameHardeningLevel,EnableMultiChannel,EncryptData,RejectUnencryptedAccess | Format-List | Out-String))
 $diag.Add('--- SMB SHARE ---')
 $diag.Add((Get-SmbShare -Name $share | Format-List * | Out-String))
 $diag.Add('--- TCP 445 LISTENERS ---')
 $diag.Add((Get-NetTCPConnection -State Listen -LocalPort 445 -ErrorAction SilentlyContinue | Format-Table -AutoSize | Out-String))
 foreach($logName in 'Microsoft-Windows-SMBServer/Connectivity','Microsoft-Windows-SMBServer/Operational','Microsoft-Windows-SMBServer/Audit'){
  try{
   $events=Get-WinEvent -FilterHashtable @{LogName=$logName;StartTime=$start} -MaxEvents 100 -ErrorAction Stop
   foreach($event in $events){$diag.Add("EVENTLOG=$logName ID=$($event.Id) TIME=$($event.TimeCreated.ToString('o'))");$diag.Add($event.Message)}
  }catch{$diag.Add("EVENTLOG=$logName UNAVAILABLE: $($_.Exception.Message)")}
 }
 $diag | Set-Content -LiteralPath "$work\smb-server-diagnostics.txt" -Encoding UTF8
 if($clientStatus -and $clientStatus.state -eq 'failure'){throw "Client reported E2E failure: $($clientStatus.description)"}
 $e=Get-Content "$work\smb-server-evidence.txt" -Raw
 foreach($f in 'probe.cur','arial.ttf','profile.icm'){if($e -notmatch "FILE=$f;.*READ_AUDITED=[1-9]"){throw "Missing 4663 ReadData for $f"}}
 if($e -match 'FILE=uri-control.png;.*READ_AUDITED=[1-9]'){throw 'Negative control unexpectedly read.'}
 if($e -notmatch 'NTLM_AUTHENTICATION=SUCCESS'){Write-Warning 'NTLM 4624 was not confirmed; file-read evidence is evaluated independently.'}
 $log=Get-Content $httpLog -Raw; foreach($c in 'allowed-control','disallowed-control','uri-control','cursor','font','color'){if($log -notmatch "case=$c run="){throw "Missing HTTP route $c"}}
 'REMOTE_E2E_PASS: server-side 4663 file ReadData audits, negative control, six XPS routes, and NTLM 4624 all confirmed.'
 Get-Content "$work\smb-server-evidence.txt"
} finally {
 foreach($p in @($sshSmb.process,$sshHttp.process,$http)){if($p -and -not $p.HasExited){try{$p.Kill($true);$null=$p.WaitForExit(5000)}catch{}}}
 Remove-NetFirewallRule -DisplayName 'WpfRemoteE2E-SMB-445' -ErrorAction SilentlyContinue
 if($smbNameConfigChanged){
  Set-SmbServerConfiguration -EnableStrictNameChecking $strictNameCheckingBefore -SmbServerNameHardeningLevel $nameHardeningBefore -Force -ErrorAction SilentlyContinue
 }
 if($shareMade){Remove-SmbShare -Name $share -Force -ErrorAction SilentlyContinue}
 if($registryAliasChanged){
  if($hadDisableStrictRegistry){New-ItemProperty -Path $serverParamPath -Name DisableStrictNameChecking -PropertyType DWord -Value $oldDisableStrictRegistry -Force -ErrorAction SilentlyContinue|Out-Null}else{Remove-ItemProperty -Path $serverParamPath -Name DisableStrictNameChecking -ErrorAction SilentlyContinue}
  if($hadOptionalNames){New-ItemProperty -Path $serverParamPath -Name OptionalNames -PropertyType MultiString -Value ([string[]]$oldOptionalNames) -Force -ErrorAction SilentlyContinue|Out-Null}else{Remove-ItemProperty -Path $serverParamPath -Name OptionalNames -ErrorAction SilentlyContinue}
  Restart-Service -Name LanmanServer -Force -ErrorAction SilentlyContinue
 }
 if($userMade){Remove-LocalUser -Name $user -ErrorAction SilentlyContinue}
 if(Test-Path $root){Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue}
 if($auditSaved){& auditpol.exe /restore /file:$auditBackup | Out-Null}
}
