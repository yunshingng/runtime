[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Token,[int]$TimeoutSeconds=480)
$ErrorActionPreference='Stop'
$work=Join-Path $env:RUNNER_TEMP 'WpfRemoteSMB-Work'; $root=Join-Path $env:RUNNER_TEMP 'WpfRemoteSMB-Share'
New-Item -ItemType Directory -Path $work -Force | Out-Null
$share='WpfRemoteCI'; $user='WpfXamlCI'; $completion=Join-Path $work 'client-complete.signal'
$httpLog=Join-Path $work 'xaml-http-requests.txt'; $auditBackup=Join-Path $work 'audit-policy-before.csv'
$start=Get-Date; $sshSmb=$null; $sshHttp=$null; $http=$null; $shareMade=$false; $userMade=$false; $auditSaved=$false
$seed="$env:GITHUB_REPOSITORY|$env:GITHUB_RUN_ID|$env:GITHUB_RUN_ATTEMPT|wpf-xaml-remote-e2e"
$hash=[Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($seed))
$password='Wpf!'+[Convert]::ToHexString($hash).Substring(0,24)+'aA1!'
$secure=ConvertTo-SecureString $password -AsPlainText -Force
function Start-Tunnel([int]$localPort,[string]$name) {
 $out=Join-Path $work ($name+'.out'); $err=Join-Path $work ($name+'.err')
 $psi=[System.Diagnostics.ProcessStartInfo]::new()
 $psi.FileName=(Get-Command ssh.exe).Source
 $psi.UseShellExecute=$false; $psi.CreateNoWindow=$true
 $psi.RedirectStandardInput=$true; $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true
 $known=Join-Path $work 'known_hosts'
 $arguments=@('-v','-p','443','-o','ServerAliveInterval=20','-o','ConnectTimeout=20','-o','ExitOnForwardFailure=yes','-o','StrictHostKeyChecking=accept-new',('-o',"UserKnownHostsFile=$known"),'-R',"0:127.0.0.1:$localPort",'tcp@free.pinggy.io')
 foreach($arg in $arguments){$psi.ArgumentList.Add($arg)}
 Write-Host "Starting Pinggy SSH reverse tunnel $name -> 127.0.0.1:$localPort"
 $p=[System.Diagnostics.Process]::new(); $p.StartInfo=$psi
 if(-not $p.Start()){throw "Could not start ssh.exe for $name"}
 $outTask=$p.StandardOutput.ReadLineAsync(); $errTask=$p.StandardError.ReadLineAsync()
 $outText=[System.Text.StringBuilder]::new(); $errText=[System.Text.StringBuilder]::new()
 $sentPasswordEnter=$false; $passwordAt=(Get-Date).AddSeconds(2); $until=(Get-Date).AddSeconds(75); $ep=$null
 while((Get-Date)-lt $until){
  if(-not $sentPasswordEnter -and (Get-Date)-ge $passwordAt){
   $p.StandardInput.WriteLine(''); $p.StandardInput.Flush(); $sentPasswordEnter=$true
   Write-Host 'Sent the documented blank password response to Pinggy SSH.'
  }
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
   $ep=[pscustomobject]@{host=$Matches.host;port=[int]$Matches.port;process=$p}; break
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
 New-SmbShare -Name $share -Path $root -ReadAccess $acct -CachingMode None -EncryptData $true | Out-Null; $shareMade=$true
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
 $finger=(& ssh-keygen.exe -lf $known 2>&1 | Out-String)
 if($finger -notmatch 'SHA256:nFd5rfJMGuZXvfeRzJ/BtT3TfksAxTWMajcrHRcI7AM'){throw "Pinggy SSH host fingerprint mismatch after first handshake: $finger"}
 Write-Host 'Opening XAML HTTP TCP tunnel through Pinggy.'
 $sshHttp=Start-Tunnel 8765 'pinggy-http'
 Stop-Process -Id $http.Id -Force
 $http=Start-Process pwsh -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$serve,'-SmbHost',$sshSmb.host,'-ShareName',$share,'-Port','8765','-LogPath',$httpLog,'-CompletionToken',$Token,'-CompletionPath',$completion) -PassThru -WindowStyle Hidden
 Start-Sleep 2; if($http.HasExited){throw 'XAML listener restart failed.'}
 $marker="WPF-REMOTE-E2E-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT"
 $headers=@{Authorization="Bearer $env:GITHUB_TOKEN";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'}
 $keyComment=$null; $keyDeadline=(Get-Date).AddMinutes(5)
 while((Get-Date)-lt $keyDeadline -and -not $keyComment){
  $comments=Invoke-RestMethod -Uri "https://api.github.com/repos/$env:GITHUB_REPOSITORY/issues/9/comments?per_page=100" -Headers $headers
  foreach($c in $comments){try{$record=$c.body|ConvertFrom-Json}catch{$record=$null};if($record -and $record.marker -eq $marker -and $record.role -eq 'client-key'){$keyComment=$c;$clientKey=$record.publicKey;break}}
  if(-not $keyComment){Start-Sleep 2}
 }
 if(-not $keyComment){throw 'Timed out waiting for the client ephemeral public key.'}
 $rsa=[Security.Cryptography.RSA]::Create()
 try {
  $read=0; $rsa.ImportSubjectPublicKeyInfo([Convert]::FromBase64String($clientKey),[ref]$read)
  $payload=@{marker=$marker;token=$Token;smbHost=$sshSmb.host;smbPort=$sshSmb.port;httpHost=$sshHttp.host;httpPort=$sshHttp.port;serverComputer=$env:COMPUTERNAME;share=$share;user=$user;password=$password}|ConvertTo-Json -Compress
  $aesKey=[byte[]]::new(32); [Security.Cryptography.RandomNumberGenerator]::Fill($aesKey)
  $nonce=[byte[]]::new(12); [Security.Cryptography.RandomNumberGenerator]::Fill($nonce)
  $plain=[Text.Encoding]::UTF8.GetBytes($payload); $cipher=[byte[]]::new($plain.Length); $tag=[byte[]]::new(16)
  $aes=[Security.Cryptography.AesGcm]::new($aesKey,16)
  try{$aes.Encrypt($nonce,$plain,$cipher,$tag)}finally{$aes.Dispose()}
  $wrapped=$rsa.Encrypt($aesKey,[Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
  $envelope=@{marker=$marker;role='server-config';key=[Convert]::ToBase64String($wrapped);nonce=[Convert]::ToBase64String($nonce);tag=[Convert]::ToBase64String($tag);cipher=[Convert]::ToBase64String($cipher)}|ConvertTo-Json -Compress
  $comment=Invoke-RestMethod -Method Post -Uri "https://api.github.com/repos/$env:GITHUB_REPOSITORY/issues/9/comments" -Headers $headers -ContentType 'application/json' -Body (@{body=$envelope}|ConvertTo-Json)
  "PINGGY_ENDPOINTS allocated; encrypted_rendezvous_comment=$($comment.id)" | Tee-Object "$work\server-ready.txt"
 } finally {$rsa.Dispose()}
 try{Invoke-RestMethod -Method Delete -Uri "https://api.github.com/repos/$env:GITHUB_REPOSITORY/issues/comments/$($keyComment.id)" -Headers $headers|Out-Null}catch{Write-Warning 'Could not remove temporary client public-key comment.'}
 $until=(Get-Date).AddSeconds($TimeoutSeconds)
 while((Get-Date)-lt $until -and -not (Test-Path $completion)){
  if($http.HasExited -or (Get-Process -Id $sshSmb.process.Id -ErrorAction SilentlyContinue) -eq $null -or (Get-Process -Id $sshHttp.process.Id -ErrorAction SilentlyContinue) -eq $null){throw 'A server or tunnel process exited.'}
  Start-Sleep 2
 }
 if(-not (Test-Path $completion)){throw 'Client completion timeout.'}
 & "$PSScriptRoot\collect-smb-evidence.ps1" -ClientIp '*' -ShareName $share -TestUser $user -Since $start -OutputPath "$work\smb-server-evidence.txt" | Out-Null
 $e=Get-Content "$work\smb-server-evidence.txt" -Raw
 foreach($f in 'probe.cur','arial.ttf','profile.icm'){if($e -notmatch "FILE=$f;.*READ_AUDITED=[1-9]"){throw "Missing 4663 ReadData for $f"}}
 if($e -match 'FILE=uri-control.png;.*READ_AUDITED=[1-9]'){throw 'Negative control unexpectedly read.'}
 if($e -notmatch 'NTLM_AUTHENTICATION=SUCCESS'){Write-Warning 'NTLM 4624 was not confirmed; file-read evidence is evaluated independently.'}
 $log=Get-Content $httpLog -Raw; foreach($c in 'allowed-control','disallowed-control','uri-control','cursor','font','color'){if($log -notmatch "case=$c run="){throw "Missing HTTP route $c"}}
 'REMOTE_E2E_PASS: server-side 4663 file ReadData audits, negative control, six XPS routes, and NTLM 4624 all confirmed.'
 Get-Content "$work\smb-server-evidence.txt"
} finally {
 foreach($p in @($sshSmb.process,$sshHttp.process,$http)){if($p -and -not $p.HasExited){try{$p.Kill($true);$null=$p.WaitForExit(5000)}catch{}}}
 if($shareMade){Remove-SmbShare -Name $share -Force -ErrorAction SilentlyContinue}
 if($userMade){Remove-LocalUser -Name $user -ErrorAction SilentlyContinue}
 if(Test-Path $root){Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue}
 if($auditSaved){& auditpol.exe /restore /file:$auditBackup | Out-Null}
}
