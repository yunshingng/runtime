[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][ValidateRange(1024,65535)][int]$SmbPort,
 [Parameter(Mandatory=$true)][ValidateRange(1024,65535)][int]$HttpTunnelPort,
 [Parameter(Mandatory=$true)][string]$CompletionToken
)
$ErrorActionPreference='Stop'
$share='WpfRemoteCI'; $user='WpfXamlCI'; $server='bore.pub'
$work=Join-Path $env:RUNNER_TEMP 'WpfRemoteSMB-Client'
$report=Join-Path $work 'wpf-client-report.txt'
$httpLog=Join-Path $work 'remote-http-ack-client.txt'
New-Item -ItemType Directory -Path $work -Force | Out-Null
$seed="$env:GITHUB_REPOSITORY|$env:GITHUB_RUN_ID|$env:GITHUB_RUN_ATTEMPT|wpf-xaml-remote-e2e"
$hash=[Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($seed))
$password='Wpf!'+[Convert]::ToHexString($hash).Substring(0,24)+'aA1!'
$mapped=$false
try {
 $metadataUrl="http://"+$server+":"+$HttpTunnelPort+"/__metadata?token="+[Uri]::EscapeDataString($CompletionToken)
 $metadata=$null
 $deadline=(Get-Date).AddMinutes(4)
 while((Get-Date) -lt $deadline -and -not $metadata){
  try{$metadata=Invoke-RestMethod -Uri $metadataUrl -TimeoutSec 5}catch{Start-Sleep -Seconds 3}
 }
 if(-not $metadata -or -not $metadata.computerName){throw 'Could not retrieve the remote SMB server identity from the XAML endpoint.'}
 $serverComputer=[string]$metadata.computerName
 "REMOTE_ENDPOINTS=SMB:"+$server+":"+$SmbPort+"; HTTP:"+$server+":"+$HttpTunnelPort+"; SMB_SERVER_COMPUTER=$serverComputer" | Tee-Object -FilePath (Join-Path $work 'remote-endpoints.txt')
 $tcpDeadline=(Get-Date).AddMinutes(2); $smbReady=$false
 while((Get-Date) -lt $tcpDeadline){
  if(Test-NetConnection -ComputerName $server -Port $SmbPort -InformationLevel Quiet){$smbReady=$true;break}
  Start-Sleep -Seconds 2
 }
 if(-not $smbReady){throw ("Remote SMB tunnel "+$server+":"+$SmbPort+" did not become reachable.")}
 $remotePath="\\$server\$share"
 New-SmbMapping -LocalPath 'Z:' -RemotePath $remotePath -TcpPort $SmbPort -UserName "$serverComputer\$user" -Password $password -Persistent $false -ErrorAction Stop | Out-Null
 $mapped=$true
 $calibration=Join-Path 'Z:\' 'audit-calibration.bin'
 $calibrationHash=Get-FileHash -LiteralPath $calibration -Algorithm SHA256
 "SMB_ALT_PORT_MAPPING=PASS; RemotePath=$remotePath; TcpPort=$SmbPort; CalibrationFile=$($calibrationHash.Hash)" | Tee-Object -FilePath (Join-Path $work 'smb-mapping-proof.txt')
 $connection=Get-SmbConnection | Where-Object {$_.ServerName -eq $server}
 if(-not $connection){throw 'Get-SmbConnection did not show the remote bore SMB session.'}
 $harness=Join-Path $env:RUNNER_TEMP 'WpfXamlHarness'
 $assembly=Join-Path $harness 'src\bin\Release\net10.0-windows\WpfXamlUncE2E.dll'
 if(-not (Test-Path -LiteralPath $assembly)){throw "Built WPF harness not found: $assembly"}
 $baseUrl="http://"+$server+":"+$HttpTunnelPort+"/"
 $ackUrl="http://"+$server+":"+$HttpTunnelPort+"/__status"
 & dotnet $assembly --smb-host $server --share $share --test-user $env:USERNAME --xaml-base-url $baseUrl --work-dir $work --report $report --http-log $httpLog --http-ack-url $ackUrl --http-ack-token $CompletionToken --auto-ui --ci-allow-elevated
 if($LASTEXITCODE -ne 0){throw "Remote WPF XPS E2E failed with exit code $LASTEXITCODE"}
 $reportText=Get-Content -LiteralPath $report -Raw
 if($reportText -notmatch 'AUTO_UI_RESULT=ALL_SIX_XPS_LINKS_REACHED_HTTP_SERVER'){throw 'WPF client did not confirm all six remote HTTP XAML routes.'}
 $completeUrl="http://"+$server+":"+$HttpTunnelPort+"/__complete?token="+[Uri]::EscapeDataString($CompletionToken)
 $null=Invoke-WebRequest -Uri $completeUrl -Method Post -TimeoutSec 10
 'REMOTE_WPF_CLIENT=PASS; all six XPS-originated navigation routes reached the separate HTTP server; SMB used a separately hosted Windows runner and alternate TCP port.'
 Get-Content -LiteralPath $report
} finally {
 if($mapped){Remove-SmbMapping -LocalPath 'Z:' -Force -UpdateProfile -ErrorAction SilentlyContinue}
}
