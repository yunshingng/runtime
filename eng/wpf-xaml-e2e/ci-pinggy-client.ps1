[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$RunId,[Parameter(Mandatory=$true)][string]$Attempt)
$ErrorActionPreference='Stop'
$work=Join-Path $env:RUNNER_TEMP 'WpfRemoteSMB-Client'; New-Item -ItemType Directory -Path $work -Force | Out-Null
$marker="WPF-REMOTE-E2E-$RunId-$Attempt"
$headers=@{Authorization="Bearer $env:GITHUB_TOKEN";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'}
$apiBase="https://api.github.com/repos/$env:GITHUB_REPOSITORY"
$configArtifact=$null; $deadline=(Get-Date).AddMinutes(6)
while((Get-Date)-lt $deadline -and -not $configArtifact){
 $listing=Invoke-RestMethod -Uri "$apiBase/actions/runs/$RunId/artifacts?per_page=100" -Headers $headers
 $configArtifact=$listing.artifacts|Where-Object {$_.name -eq 'wpf-xaml-pinggy-client-config' -and -not $_.expired}|Select-Object -First 1
 if(-not $configArtifact){Start-Sleep 3}
}
if(-not $configArtifact){throw 'Timed out waiting for the encrypted-free Pinggy endpoint artifact.'}
$zip=Join-Path $work 'client-config.zip'; $extract=Join-Path $work 'client-config'
Invoke-WebRequest -Uri "$apiBase/actions/artifacts/$($configArtifact.id)/zip" -Headers $headers -OutFile $zip
Expand-Archive -LiteralPath $zip -DestinationPath $extract -Force
$configFile=Get-ChildItem -LiteralPath $extract -Filter 'client-config.json' -File -Recurse|Select-Object -First 1
if(-not $configFile){throw 'Pinggy endpoint artifact did not contain client-config.json.'}
$configPath=$configFile.FullName
$settings=Get-Content -LiteralPath $configPath -Raw|ConvertFrom-Json
if($settings.marker -ne $marker){throw 'Pinggy endpoint artifact belongs to another workflow run.'}
$server=[string]$settings.smbHost; $port=[int]$settings.smbPort; $httpHost=[string]$settings.httpHost; $httpPort=[int]$settings.httpPort
$token=[string]$settings.token; $share=[string]$settings.share; $user=[string]$settings.user
$seed="$env:GITHUB_REPOSITORY|$RunId|$Attempt|wpf-xaml-remote-e2e"
$hash=[Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($seed))
$password='Wpf!'+[Convert]::ToHexString($hash).Substring(0,24)+'aA1!'
$metadataUrl="http://$($httpHost):$httpPort/__metadata?token=$([Uri]::EscapeDataString($token))"
$metadata=$null
for($i=0;$i -lt 30 -and -not $metadata;$i++){try{$metadata=Invoke-RestMethod -Uri $metadataUrl -TimeoutSec 5}catch{Start-Sleep 2}}
if(-not $metadata -or $metadata.computerName -ne $settings.serverComputer){throw 'Remote HTTP endpoint identity check failed.'}
if(-not (Test-NetConnection -ComputerName $server -Port $port -InformationLevel Quiet)){throw "Pinggy SMB TCP endpoint is unreachable: $($server):$port"}
$remote="\\$server\$share"
New-SmbMapping -LocalPath 'Z:' -RemotePath $remote -TcpPort $port -UserName "$($settings.serverComputer)\$user" -Password $password -RequirePrivacy $true -Persistent $false -ErrorAction Stop | Out-Null
try{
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
}finally{Remove-SmbMapping -LocalPath 'Z:' -Force -UpdateProfile -ErrorAction SilentlyContinue}
