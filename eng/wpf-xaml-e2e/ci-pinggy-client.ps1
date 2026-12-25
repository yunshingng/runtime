[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$RunId,[Parameter(Mandatory=$true)][string]$Attempt)
$ErrorActionPreference='Stop'
$work=Join-Path $env:RUNNER_TEMP 'WpfRemoteSMB-Client'; New-Item -ItemType Directory -Path $work -Force | Out-Null
$marker="WPF-REMOTE-E2E-$RunId-$Attempt"; $headers=@{Authorization="Bearer $env:GITHUB_TOKEN";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'}
$rsa=[Security.Cryptography.RSA]::Create(3072); $configCommentId=$null; $keyCommentId=$null; $mapped=$false
try {
 $public=[Convert]::ToBase64String($rsa.ExportSubjectPublicKeyInfo())
 $keyBody=@{marker=$marker;role='client-key';publicKey=$public}|ConvertTo-Json -Compress
 $keyComment=Invoke-RestMethod -Method Post -Uri "https://api.github.com/repos/$env:GITHUB_REPOSITORY/issues/9/comments" -Headers $headers -ContentType 'application/json' -Body (@{body=$keyBody}|ConvertTo-Json)
 $keyCommentId=$keyComment.id
 $deadline=(Get-Date).AddMinutes(6); $config=$null
 while((Get-Date)-lt $deadline -and -not $config){
  $comments=Invoke-RestMethod -Uri "https://api.github.com/repos/$env:GITHUB_REPOSITORY/issues/9/comments?per_page=100" -Headers $headers
  foreach($c in $comments){try{$record=$c.body|ConvertFrom-Json}catch{$record=$null};if($record -and $record.marker -eq $marker -and $record.role -eq 'server-config'){$config=$record;$configCommentId=$c.id;break}}
  if(-not $config){Start-Sleep 2}
 }
 if(-not $config){throw 'Timed out waiting for encrypted Pinggy endpoint configuration.'}
 $aesKey=$rsa.Decrypt([Convert]::FromBase64String($config.key),[Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
 $nonce=[Convert]::FromBase64String($config.nonce); $tag=[Convert]::FromBase64String($config.tag); $cipher=[Convert]::FromBase64String($config.cipher)
 $plain=[byte[]]::new($cipher.Length); $aes=[Security.Cryptography.AesGcm]::new($aesKey,16)
 try{$aes.Decrypt($nonce,$cipher,$tag,$plain)}finally{$aes.Dispose()}
 $settings=[Text.Encoding]::UTF8.GetString($plain)|ConvertFrom-Json
 if($settings.marker -ne $marker){throw 'Decrypted server configuration marker mismatch.'}
 try{Invoke-RestMethod -Method Delete -Uri "https://api.github.com/repos/$env:GITHUB_REPOSITORY/issues/comments/$configCommentId" -Headers $headers|Out-Null}catch{Write-Warning 'Could not remove encrypted rendezvous comment.'}
 try{Invoke-RestMethod -Method Delete -Uri "https://api.github.com/repos/$env:GITHUB_REPOSITORY/issues/comments/$keyCommentId" -Headers $headers|Out-Null}catch{Write-Warning 'Could not remove client public-key comment.'}
 $server=[string]$settings.smbHost; $port=[int]$settings.smbPort; $httpHost=[string]$settings.httpHost; $httpPort=[int]$settings.httpPort
 $token=[string]$settings.token; $share=[string]$settings.share; $user=[string]$settings.user; $password=[string]$settings.password
 $metadataUrl="http://$($httpHost):$httpPort/__metadata?token=$([Uri]::EscapeDataString($token))"
 $metadata=$null
 for($i=0;$i -lt 30 -and -not $metadata;$i++){try{$metadata=Invoke-RestMethod -Uri $metadataUrl -TimeoutSec 5}catch{Start-Sleep 2}}
 if(-not $metadata -or $metadata.computerName -ne $settings.serverComputer){throw 'Remote HTTP endpoint identity check failed.'}
 if(-not (Test-NetConnection -ComputerName $server -Port $port -InformationLevel Quiet)){throw "Pinggy SMB TCP endpoint is unreachable: $($server):$port"}
 $remote="\\$server\$share"
 New-SmbMapping -LocalPath 'Z:' -RemotePath $remote -TcpPort $port -UserName "$($settings.serverComputer)\$user" -Password $password -RequirePrivacy $true -Persistent $false -ErrorAction Stop | Out-Null
 $mapped=$true
 $cal=Get-FileHash 'Z:\audit-calibration.bin' -Algorithm SHA256
 $conn=Get-SmbConnection|Where-Object {$_.ServerName -eq $server}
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
 $complete="http://$($httpHost):$httpPort/__complete?token=$([Uri]::EscapeDataString($token))"
 $null=Invoke-WebRequest -Uri $complete -Method Post -TimeoutSec 10
 'REMOTE_WPF_CLIENT=PASS'; Get-Content $report
} finally {
 if($mapped){Remove-SmbMapping -LocalPath 'Z:' -Force -UpdateProfile -ErrorAction SilentlyContinue}
 $rsa.Dispose()
}
