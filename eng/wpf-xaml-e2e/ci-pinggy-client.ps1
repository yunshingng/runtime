[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$RunId,[Parameter(Mandatory=$true)][string]$Attempt)
$ErrorActionPreference='Stop'
$work=Join-Path $env:RUNNER_TEMP 'WpfRemoteSMB-Client'; New-Item -ItemType Directory -Path $work -Force | Out-Null
$apiBase="https://api.github.com/repos/$env:GITHUB_REPOSITORY"
$headers=@{Authorization="Bearer $env:GITHUB_TOKEN";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'}
$marker="WPF-REMOTE-E2E-$RunId-$Attempt"
$rsa=[Security.Cryptography.RSA]::Create()
$rsa.KeySize=3072
$publicKey=[Convert]::ToBase64String($rsa.ExportSubjectPublicKeyInfo()).TrimEnd('=').Replace('+','-').Replace('/','_')
$keyTarget="https://github.com/$env:GITHUB_REPOSITORY/actions/runs/$RunId#pub=$publicKey"
$keyBody=@{state='pending';description='One-run WPF E2E client public key';context='wpf-xaml-pinggy-client-key';target_url=$keyTarget}|ConvertTo-Json -Compress
$null=Invoke-RestMethod -Method Post -Uri "$apiBase/statuses/$env:GITHUB_SHA" -Headers $headers -ContentType 'application/json' -Body $keyBody
$keyPublishedAt=Get-Date
"CLIENT_PUBLIC_KEY_STATUS=PUBLISHED; MARKER=$marker; RSA_BITS=$($rsa.KeySize)"|Set-Content -LiteralPath "$work\rendezvous-client-key.txt"
$deadline=(Get-Date).AddMinutes(6); $status=$null; $settings=$null
while((Get-Date)-lt $deadline -and -not $settings){
 $all=Invoke-RestMethod -Uri "$apiBase/commits/$env:GITHUB_SHA/statuses?per_page=100" -Headers $headers
 $status=$all|Where-Object {$_.context -eq 'wpf-xaml-pinggy-rendezvous'}|Select-Object -First 1
 if($status -and $status.target_url){
  try{
   $fragment=([Uri]$status.target_url).Fragment.TrimStart('#')
   if($fragment.StartsWith('cfg=')){
    $encoded=$fragment.Substring(4).Replace('-','+').Replace('_','/')
    $encoded += '=' * ((4-($encoded.Length % 4)) % 4)
    $envelopeJson=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encoded))
    $envelope=$envelopeJson|ConvertFrom-Json
    if($envelope.marker -eq $marker){
     $wrapped=[Convert]::FromBase64String([string]$envelope.key)
     $aesKey=$rsa.Decrypt($wrapped,[Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
     $nonce=[Convert]::FromBase64String([string]$envelope.nonce)
     $tag=[Convert]::FromBase64String([string]$envelope.tag)
     $cipher=[Convert]::FromBase64String([string]$envelope.cipher)
     $plain=[byte[]]::new($cipher.Length)
     $aes=[Security.Cryptography.AesGcm]::new($aesKey,16)
     try{$aes.Decrypt($nonce,$cipher,$tag,$plain)}finally{$aes.Dispose()}
     $settings=[Text.Encoding]::UTF8.GetString($plain)|ConvertFrom-Json
     if($settings.marker -ne $marker){$settings=$null}
    }
   }
  } catch { $settings=$null }
 }
 if(-not $settings){Start-Sleep 2}
}
$rsa.Dispose()
if(-not $settings){throw 'Timed out waiting for encrypted Pinggy endpoint and SMB credential configuration.'}
$server=[string]$settings.smbHost; $port=[int]$settings.smbPort; $httpHost=[string]$settings.httpHost; $httpPort=[int]$settings.httpPort
$serverComputer=[string]$settings.serverComputer
$token=[string]$settings.token; $share=[string]$settings.share; $user=[string]$settings.user; $password=[string]$settings.password
"CLIENT_CONFIG=DECRYPTED; PASSWORD_FINGERPRINT=$([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($password))))"|Set-Content -LiteralPath "$work\rendezvous-client-config.txt"
"PINGGY_ENDPOINTS=SMB:$($server):$port HTTP:$($httpHost):$httpPort; SMB_ALIAS=$serverComputer"|Tee-Object "$work\endpoint-proof.txt"
$metadataUrl="http://$($httpHost):$httpPort/__metadata?token=$([Uri]::EscapeDataString($token))"
$metadata=$null
for($i=0;$i -lt 30 -and -not $metadata;$i++){try{$metadata=Invoke-RestMethod -Uri $metadataUrl -TimeoutSec 5}catch{Start-Sleep 2}}
if(-not $metadata -or $metadata.computerName -ne $serverComputer){throw 'Remote HTTP endpoint identity check failed.'}
$completeUrl="http://$($httpHost):$httpPort/__complete?token=$([Uri]::EscapeDataString($token))"
function Send-ServerCompletionSignal([string]$State='failure') {
 try {
  $description=if($State -eq 'success'){'Remote WPF E2E client completed'}else{'Remote WPF E2E client failed; see client evidence artifact'}
  $body=@{state=$State;description=$description;context='wpf-xaml-pinggy-client-result';target_url="https://github.com/$env:GITHUB_REPOSITORY/actions/runs/$RunId"}|ConvertTo-Json -Compress
  Invoke-RestMethod -Method Post -Uri "$apiBase/statuses/$env:GITHUB_SHA" -Headers $headers -ContentType 'application/json' -Body $body -TimeoutSec 15 | Out-Null
  "CLIENT_RESULT_STATUS=$State; SENT" | Add-Content -LiteralPath "$work\failure-notification.txt"
 } catch {
  "CLIENT_RESULT_STATUS=$State; FAILED: $($_.Exception.Message)" | Add-Content -LiteralPath "$work\failure-notification.txt"
 }
 try {
  Invoke-WebRequest -Uri $completeUrl -Method Post -TimeoutSec 8 | Out-Null
  "HTTP_COMPLETION_SIGNAL=$State; SENT" | Add-Content -LiteralPath "$work\failure-notification.txt"
 } catch {
  "HTTP_COMPLETION_SIGNAL=$State; FAILED: $($_.Exception.Message)" | Add-Content -LiteralPath "$work\failure-notification.txt"
 }
}
$pinggyIps=@(Resolve-DnsName -Name $server -Type A -ErrorAction Stop | Where-Object {$_.Type -eq 'A'} | Select-Object -ExpandProperty IPAddress -Unique)
if($pinggyIps.Count -eq 0){throw "Could not resolve Pinggy endpoint A records for $server."}
$pinggyIp=[string]$pinggyIps[0]
"SMB_UNC_ALIAS=$server; PINGGY_EDGE_IP=$pinggyIp; TCP_PORT=$port; SERVER_COMPUTER=$serverComputer"|Tee-Object "$work\hosts-alias-proof.txt"
if(-not (Test-NetConnection -ComputerName $pinggyIp -Port $port -InformationLevel Quiet)){Send-ServerCompletionSignal; throw "Pinggy SMB TCP endpoint is unreachable: $($pinggyIp):$port"}
function Invoke-Smb2NegotiateProbe([string]$HostName,[int]$TcpPort) {
 $tcp=[System.Net.Sockets.TcpClient]::new()
 try {
  $ar=$tcp.BeginConnect($HostName,$TcpPort,$null,$null)
  if(-not $ar.AsyncWaitHandle.WaitOne(10000)){throw 'TCP connect timed out.'}
  $tcp.EndConnect($ar)
  $stream=$tcp.GetStream(); $stream.ReadTimeout=10000; $stream.WriteTimeout=10000
  $ms=[System.IO.MemoryStream]::new(); $bw=[System.IO.BinaryWriter]::new($ms)
  try {
   $bw.Write([byte[]](0xFE,0x53,0x4D,0x42))
   $bw.Write([UInt16]64); $bw.Write([UInt16]1); $bw.Write([UInt32]0)
   $bw.Write([UInt16]0); $bw.Write([UInt16]1); $bw.Write([UInt32]0); $bw.Write([UInt32]0)
   $bw.Write([UInt64]0); $bw.Write([UInt32]0xFEFF); $bw.Write([UInt32]0); $bw.Write([UInt64]0)
   $bw.Write([byte[]]::new(16))
   $bw.Write([UInt16]36); $bw.Write([UInt16]4); $bw.Write([UInt16]1); $bw.Write([UInt16]0)
   $bw.Write([UInt32]0); $bw.Write([Guid]::NewGuid().ToByteArray()); $bw.Write([UInt32]0); $bw.Write([UInt16]0); $bw.Write([UInt16]0)
   foreach($dialect in [UInt16[]]@(0x0202,0x0210,0x0300,0x0302)){$bw.Write($dialect)}
   $bw.Flush()
   $payload=$ms.ToArray()
  } finally {$bw.Dispose();$ms.Dispose()}
  $frame=[byte[]]::new(4+$payload.Length)
  $frame[0]=0; $frame[1]=[byte](($payload.Length -shr 16) -band 255); $frame[2]=[byte](($payload.Length -shr 8) -band 255); $frame[3]=[byte]($payload.Length -band 255)
  [Array]::Copy($payload,0,$frame,4,$payload.Length)
  $stream.Write($frame,0,$frame.Length); $stream.Flush()
  $prefix=[byte[]]::new(4); $got=0
  while($got -lt 4){$n=$stream.Read($prefix,$got,4-$got);if($n -le 0){throw 'Peer closed before SMB2 response header.'};$got+=$n}
  if($prefix[0] -ne 0){throw "Unexpected NetBIOS session type: $($prefix[0])."}
  $length=([int]$prefix[1] -shl 16) -bor ([int]$prefix[2] -shl 8) -bor [int]$prefix[3]
  if($length -lt 64 -or $length -gt 65536){throw "Invalid SMB2 response length: $length"}
  $response=[byte[]]::new($length); $got=0
  while($got -lt $length){$n=$stream.Read($response,$got,$length-$got);if($n -le 0){throw 'Peer closed during SMB2 response.'};$got+=$n}
  if($response[0] -ne 0xFE -or $response[1] -ne 0x53 -or $response[2] -ne 0x4D -or $response[3] -ne 0x42){
   throw "Peer returned a non-SMB2 payload: $([Convert]::ToHexString($response[0..([Math]::Min(15,$response.Length-1))]))"
  }
  $status=[BitConverter]::ToUInt32($response,8)
  return "SMB2_NEGOTIATE_RESPONSE=YES; Status=0x$($status.ToString('X8')); Bytes=$length; Dialect=0x$(([BitConverter]::ToUInt16($response,68)).ToString('X4'))"
 } finally {$tcp.Dispose()}
}
$probeTargets=@($server)+$pinggyIps
$probeResults=[System.Collections.Generic.List[string]]::new()
$probePassed=$false
foreach($target in $probeTargets){
 try{
  $probe=Invoke-Smb2NegotiateProbe ([string]$target) $port
  $line="TARGET=$target; $probe"
  $probeResults.Add($line)
  if($probe -match 'SMB2_NEGOTIATE_RESPONSE=YES'){$probePassed=$true;break}
 } catch {
  $probeResults.Add("TARGET=$target; SMB2_NEGOTIATE_RESPONSE=NO; $($_.Exception.Message)")
 }
}
$probeResults | Set-Content -LiteralPath "$work\smb2-negotiate-attempts.txt" -Encoding UTF8
if(-not $probePassed){
 "SMB2_NEGOTIATE_RESPONSE=NO; all DNS A records and FQDN failed." | Tee-Object "$work\smb2-negotiate-proof.txt"
 Send-ServerCompletionSignal
 throw 'SMB2 Negotiate did not return from any Pinggy endpoint address.'
}
$probeResults | Tee-Object "$work\smb2-negotiate-proof.txt"
$remote="\\$server\$share"
$clientMultiChannelBefore=[bool](Get-SmbClientConfiguration).EnableMultiChannel
$clientMultiChannelChanged=$false
$mapped=$false
try{
 if($clientMultiChannelBefore){Set-SmbClientConfiguration -EnableMultiChannel $false -Force -ErrorAction Stop;$clientMultiChannelChanged=$true}
 "SMB_CLIENT_MULTICHANNEL_BEFORE=$clientMultiChannelBefore; DURING=$((Get-SmbClientConfiguration).EnableMultiChannel)"|Set-Content -LiteralPath "$work\smb-client-multichannel.txt"
 try {
  New-SmbMapping -LocalPath 'Z:' -RemotePath $remote -TcpPort $port -UserName "$serverComputer\$user" -Password $password -RequirePrivacy $true -Persistent $false -ErrorAction Stop | Out-Null
  $mapped=$true
 } catch {
  $diag=[System.Collections.Generic.List[string]]::new()
  $diag.Add("SMB_MAP_ERROR=$($_.Exception.Message)")
  $diag.Add("EDGE=$pinggyIp`:$port; UNC=$remote; ServerComputer=$serverComputer; User=$user")
  $diag.Add("TCP_TEST=$((Test-NetConnection -ComputerName $pinggyIp -Port $port -InformationLevel Quiet))")
  $diag.Add('--- SMB CLIENT CONFIGURATION ---')
  $diag.Add((Get-SmbClientConfiguration | Format-List * | Out-String))
  $diag.Add('--- SMB CONNECTIONS ---')
  $diag.Add((Get-SmbConnection | Format-List * | Out-String))
  foreach($logName in 'Microsoft-Windows-SMBClient/Connectivity','Microsoft-Windows-SMBClient/Operational'){
   try{$ev=Get-WinEvent -FilterHashtable @{LogName=$logName;StartTime=(Get-Date).AddMinutes(-10)} -MaxEvents 40 -ErrorAction Stop;foreach($e in $ev){$diag.Add("EVENT $($e.Id) $($e.TimeCreated.ToString('o')) $($e.Message)")}}catch{}
  }
  $diag | Set-Content -LiteralPath "$work\smb-client-diagnostics.txt" -Encoding UTF8
  Send-ServerCompletionSignal
  throw
 }
 $cal=Get-FileHash 'Z:\audit-calibration.bin' -Algorithm SHA256
 $conn=Get-SmbConnection|Where-Object {$_.ServerName -eq $server -or $_.ServerName -eq $serverComputer}
 if(-not $conn){throw 'SMB mapping did not establish a session to the Pinggy endpoint.'}
 "SMB_MAPPING=PASS; Encrypted=RequirePrivacy; TcpPort=$port; CalibrationSHA256=$($cal.Hash)"|Tee-Object "$work\smb-mapping-proof.txt"
 $harness=Join-Path $env:RUNNER_TEMP 'WpfXamlHarness'; $assembly=Join-Path $harness 'src\bin\Release\net10.0-windows\WpfXpsUncE2E.dll'
 if(-not (Test-Path $assembly)){throw "WPF harness missing: $assembly"}
 $baseUrl="http://$($httpHost):$httpPort/"; $ackUrl="http://$($httpHost):$httpPort/__status"
 $report=Join-Path $work 'wpf-client-report.txt'; $ack=Join-Path $work 'remote-http-ack-client.txt'
 & dotnet $assembly --smb-host $server --share $share --test-user $env:USERNAME --xaml-base-url $baseUrl --work-dir $work --report $report --http-log $ack --http-ack-url $ackUrl --http-ack-token $token --auto-ui --ci-allow-elevated
 if($LASTEXITCODE -ne 0){throw "WPF E2E harness exit code $LASTEXITCODE"}
 $text=Get-Content $report -Raw
 if($text -notmatch 'AUTO_UI_RESULT=ALL_SIX_XPS_LINKS_REACHED_HTTP_SERVER'){throw 'The harness did not verify all six XPS routes.'}
 Send-ServerCompletionSignal 'success'
 'REMOTE_WPF_CLIENT=PASS'; Get-Content $report
}finally{
 if($mapped){Remove-SmbMapping -LocalPath 'Z:' -Force -UpdateProfile -ErrorAction SilentlyContinue}
 if($clientMultiChannelChanged){Set-SmbClientConfiguration -EnableMultiChannel $clientMultiChannelBefore -Force -ErrorAction SilentlyContinue}
}
