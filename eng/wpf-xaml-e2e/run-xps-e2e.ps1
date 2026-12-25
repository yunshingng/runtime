[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$SmbHost,
    [Parameter(Mandatory = $true)][string]$XamlBaseUrl,
    [string]$SmbShare = 'WpfAudit',
    [string]$TestUser = 'WpfAuditTest',
    [string]$WorkDirectory = (Join-Path $env:TEMP 'WpfXpsUncE2E'),
    [string]$ReportPath = ''
)
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'This test requires Windows and WPF.' }
if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) { throw '.NET SDK was not found.' }
if ($SmbHost -match '[/\\: ]' -or [string]::IsNullOrWhiteSpace($SmbHost)) { throw 'Supply an IPv4 address or simple hostname for -SmbHost.' }
if ($SmbShare -match '[/\\ ]' -or [string]::IsNullOrWhiteSpace($SmbShare)) { throw 'Supply a simple SMB share name for -SmbShare.' }
try { $xamlUri = [uri]$XamlBaseUrl } catch { throw 'XamlBaseUrl must be an absolute URL.' }
if (-not $xamlUri.IsAbsoluteUri -or $xamlUri.Scheme -notin @('http','https')) { throw 'XamlBaseUrl must be http:// or https://.' }
if ([string]::IsNullOrWhiteSpace($ReportPath)) { $ReportPath = Join-Path $WorkDirectory 'wpf-xps-e2e-report.txt' }
$reportParent = Split-Path -Parent $ReportPath
if ($reportParent) { New-Item -ItemType Directory -Path $reportParent -Force | Out-Null }
New-Item -ItemType Directory -Path $WorkDirectory -Force | Out-Null
$harnessRoot = Join-Path $WorkDirectory 'Harness'
if (Test-Path -LiteralPath $harnessRoot) { Remove-Item -LiteralPath $harnessRoot -Recurse -Force }
New-Item -ItemType Directory -Path $harnessRoot -Force | Out-Null
Copy-Item -Path (Join-Path $PSScriptRoot 'src') -Destination (Join-Path $harnessRoot 'src') -Recurse -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'global.json') -Destination (Join-Path $harnessRoot 'global.json') -Force
$project = Join-Path $harnessRoot 'src\WpfXpsUncE2E.csproj'
if (-not (Test-Path -LiteralPath $project)) { throw "Project file not found: $project" }
Write-Host 'Building the isolated WPF XPS E2E harness...'
Push-Location $harnessRoot
try {
    & dotnet build 'src\WpfXpsUncE2E.csproj' --configuration Release --verbosity minimal
    if ($LASTEXITCODE -ne 0) { throw "dotnet build failed with exit code $LASTEXITCODE" }
    Write-Host ''
    Write-Host 'The WPF test window will open. Run this only as the dedicated standard lab user.'
    Write-Host 'Click links in order: AllowedControl, DisallowedControl, UriControl, Cursor, FontFamily, ContextColor.'
    Write-Host 'After each external XAML page loads or fails, press Back to return to the XPS document.'
    Write-Host 'Close the window after all six routes; logs will be saved locally.'
    Write-Host ''
    & dotnet run --no-build --configuration Release --project 'src\WpfXpsUncE2E.csproj' -- --smb-host $SmbHost --share $SmbShare --test-user $TestUser --xaml-base-url $XamlBaseUrl --work-dir $WorkDirectory --report $ReportPath
    if ($LASTEXITCODE -ne 0) { throw "The WPF E2E process exited with code $LASTEXITCODE" }
} finally {
    Pop-Location
}
Write-Host "Client report: $ReportPath"
if (Test-Path -LiteralPath $ReportPath) { Get-Content -LiteralPath $ReportPath }
