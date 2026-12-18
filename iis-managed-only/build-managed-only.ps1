[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$AspNetCoreRoot,
    [string]$RuntimeVersion = '10.0.16',
    [ValidateSet('net10.0','net11.0')][string]$TargetFramework = 'net10.0'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$globalPath = Join-Path $AspNetCoreRoot 'global.json'
if (-not (Test-Path $globalPath)) { throw "Repository global.json missing: $globalPath" }
$repoGlobal = Get-Content -Raw $globalPath | ConvertFrom-Json
$expectedSdk = [string]$repoGlobal.sdk.version
if (-not $expectedSdk) { throw 'Repository global.json does not pin an SDK version.' }

$instrumenter = Join-Path $env:GITHUB_WORKSPACE 'iis-managed-only\instrument-managed-only.ps1'
& $instrumenter -AspNetCoreRoot $AspNetCoreRoot

$project = Join-Path $AspNetCoreRoot 'src\Servers\IIS\IIS\src\Microsoft.AspNetCore.Server.IIS.csproj'
if (-not (Test-Path $project)) { throw "IIS Server project not found: $project" }
$buildCmd = Join-Path $AspNetCoreRoot 'eng\build.cmd'
if (-not (Test-Path $buildCmd)) { throw "Repository build entry point not found: $buildCmd" }

$log = Join-Path $env:RUNNER_TEMP 'aspnetcore-iis-managed-only-build.log'
"ASP.NET Core IIS managed-only TTD build $RuntimeVersion" | Set-Content -Encoding UTF8 $log
Push-Location $AspNetCoreRoot
try {
    $actualSdk = dotnet --version
    "SDK=$actualSdk; repository global.json SDK=$expectedSdk" | Tee-Object -FilePath $log -Append
    if ($actualSdk -ne $expectedSdk) { throw "SDK mismatch: expected $expectedSdk but resolved $actualSdk." }
    $buildArgs = @(
        '-projects', $project,
        '-configuration', 'Release',
        '-NoBuildNative',
        '-NoBuildNodeJS',
        '-NoBuildJava',
        '-NoBuildInstallers',
        "/p:TargetFramework=$TargetFramework",
        "/p:DefaultNetCoreTargetFramework=$TargetFramework",
        '/p:UseIisNativeAssets=false',
        '/p:AllowMissingPrunePackageData=true'
    )
    & $buildCmd @buildArgs 2>&1 | Tee-Object -FilePath $log -Append
    if ($LASTEXITCODE -ne 0) { throw "ASP.NET Core Arcade build.cmd failed: $LASTEXITCODE" }
}
finally {
    Pop-Location
}

$assembly = Join-Path $AspNetCoreRoot "src\Servers\IIS\IIS\src\bin\Release\$TargetFramework\Microsoft.AspNetCore.Server.IIS.dll"
if (-not (Test-Path $assembly)) {
    $candidate = Get-ChildItem (Join-Path $AspNetCoreRoot 'artifacts') -Filter 'Microsoft.AspNetCore.Server.IIS.dll' -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match ('\\Release\\' + [regex]::Escape($TargetFramework) + '\\') } |
        Select-Object -First 1
    if ($candidate) { $assembly = $candidate.FullName }
}
if (-not (Test-Path $assembly)) {
    $candidate = Get-ChildItem (Join-Path $AspNetCoreRoot 'src\Servers\IIS\IIS\src\bin') -Filter 'Microsoft.AspNetCore.Server.IIS.dll' -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match ('\\Release\\' + [regex]::Escape($TargetFramework) + '\\') } |
        Select-Object -First 1
    if ($candidate) { $assembly = $candidate.FullName }
}
if (-not (Test-Path $assembly)) { throw 'Build succeeded but managed-only IIS server assembly was not found.' }

$hash = (Get-FileHash $assembly -Algorithm SHA256).Hash
$pdb = [IO.Path]::ChangeExtension($assembly,'.pdb')
[ordered]@{
    runtime = $RuntimeVersion
    targetFramework = $TargetFramework
    sdk = $expectedSdk
    assemblySource = $assembly
    pdbSource = $(if (Test-Path $pdb) { $pdb } else { $null })
    assemblySha256 = $hash
    fileVersion = (Get-Item $assembly).VersionInfo.FileVersion
    productVersion = (Get-Item $assembly).VersionInfo.ProductVersion
    builtAt = (Get-Date).ToString('o')
    installedIntoSharedFramework = $false
    instrumentationMode = 'managed-only; stock aspnetcorev2_inprocess.dll'
} | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 (Join-Path $env:RUNNER_TEMP 'instrumented-iis-assembly.json')
Write-Host "MANAGED_ONLY_IIS_BUILD=PASS TFM=$TargetFramework SDK=$expectedSdk SHA256=$hash ASSEMBLY=$assembly"
