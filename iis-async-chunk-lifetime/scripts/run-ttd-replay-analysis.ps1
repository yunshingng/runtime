[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$LabRoot,
    [Parameter(Mandatory=$true)][string]$TracePath,
    [Parameter(Mandatory=$true)][string]$NativeLogPath,
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [int]$OnlySequence = 0,
    [int]$ReturnSequence = 0,
    [int]$ReturnStep = 0,
    [int]$PostGcSequence = 0,
    [int]$PostGcStep = 0,
    [int]$CompletionEntrySequence = 0,
    [int]$CompletionEntryStep = 0,
    [int]$CompletionExitSequence = 0,
    [int]$CompletionExitStep = 0
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

foreach ($path in @($TracePath,$NativeLogPath)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Required TTD input does not exist: $path"
    }
}
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null

if ($OnlySequence -gt 0) {
    $filteredNativeLog = Join-Path $OutputDirectory ("managed-pending-sequence-$OnlySequence.log")
    $matchingPending = @(Get-Content -LiteralPath $NativeLogPath | Where-Object {
        $_ -match ("event=PENDING sequence=" + [regex]::Escape([string]$OnlySequence) + '(?:\s|$)')
    })
    if ($matchingPending.Count -ne 1) {
        throw "Expected exactly one PENDING record for sequence $OnlySequence; found $($matchingPending.Count)."
    }
    $matchingPending | Set-Content -LiteralPath $filteredNativeLog -Encoding UTF8
    $NativeLogPath = $filteredNativeLog
    Write-Host "TTD_ONLY_SEQUENCE=$OnlySequence"
}

$repo = Join-Path $env:RUNNER_TEMP 'WinDbg-Samples'
if (Test-Path $repo) { Remove-Item -LiteralPath $repo -Recurse -Force }
git clone --depth 1 https://github.com/microsoft/WinDbg-Samples.git $repo
if ($LASTEXITCODE -ne 0) { throw "Could not clone Microsoft WinDbg-Samples: $LASTEXITCODE" }

$sample = Join-Path $repo 'TTD\ReplayApi\TraceAnalysis'
$sampleSource = Join-Path $sample 'TraceAnalysis.cpp'
$customSource = Join-Path $LabRoot 'ttd-replay\IisTtdReplayAnalyzer.cpp'
if (-not (Test-Path $sampleSource) -or -not (Test-Path $customSource)) {
    throw 'Microsoft TraceAnalysis sample or custom IisTtdReplayAnalyzer.cpp was not found.'
}
Copy-Item -LiteralPath $customSource -Destination $sampleSource -Force

$nuget = Get-Command nuget.exe -ErrorAction SilentlyContinue
if (-not $nuget) {
    $nugetPath = Join-Path $env:RUNNER_TEMP 'nuget.exe'
    Invoke-WebRequest -Uri 'https://dist.nuget.org/win-x86-commandline/latest/nuget.exe' -OutFile $nugetPath
    $signature = Get-AuthenticodeSignature -FilePath $nugetPath
    if ($signature.Status -ne 'Valid') { throw "NuGet Authenticode signature invalid: $($signature.Status)" }
} else {
    $nugetPath = $nuget.Source
}

$solution = Join-Path $sample 'TraceAnalysis.sln'
& $nugetPath restore $solution -NonInteractive -Verbosity normal
if ($LASTEXITCODE -ne 0) { throw "TTD Replay API NuGet restore failed: $LASTEXITCODE" }

# TraceAnalysis.vcxproj copies TTDReplay.dll from GetTtd\TTDDownload\x64
# during MSBuild. Populate the exact project-relative directory before building.
$projectTtdRuntime = Join-Path (Split-Path $sample -Parent) 'GetTtd\TTDDownload'
$ttdGetScript = Join-Path $repo 'TTD\ReplayApi\GetTtd\Get-Ttd.ps1'
if (-not (Test-Path $ttdGetScript)) { throw "Microsoft TTD runtime download script missing: $ttdGetScript" }

# The upstream helper retains only TTDReplay*.dll, then removes all subdirectories.
# Current MSIX layouts place those DLLs below VFS; flatten the two required DLLs
# into each architecture directory before that cleanup so the sample project can
# consume its documented GetTtd\TTDDownload\x64 paths.
$ttdGetText = Get-Content -LiteralPath $ttdGetScript -Raw
$cleanupAnchor = '# Remove subdirectories' + [Environment]::NewLine + '    Get-ChildItem -Directory $msixOutDir | Remove-Item -Recurse -Force'
$flattenCleanup = @'
# Flatten the two replay runtime DLLs before deleting the package's VFS subdirectories.
    $replayRuntimeFiles = @(Get-ChildItem -LiteralPath $msixOutDir -Recurse -File | Where-Object { $_.Name -in $ttdReplayFiles })
    foreach ($runtimeFile in $replayRuntimeFiles) {
        $flatPath = Join-Path $msixOutDir $runtimeFile.Name
        if ($runtimeFile.FullName -ne $flatPath) {
            Copy-Item -LiteralPath $runtimeFile.FullName -Destination $flatPath -Force
        }
    }

    # Remove subdirectories
    Get-ChildItem -Directory $msixOutDir | Remove-Item -Recurse -Force
'@
if (-not $ttdGetText.Contains($cleanupAnchor)) { throw 'Upstream TTD extraction cleanup anchor changed; refusing to patch silently.' }
$ttdGetText = $ttdGetText.Replace($cleanupAnchor, $flattenCleanup.TrimEnd())
[IO.File]::WriteAllText($ttdGetScript, $ttdGetText, [Text.UTF8Encoding]::new($false))

$existingBundle = Join-Path $env:RUNNER_TEMP 'ttd-bin\TempTtd\ttd.zip'
if (Test-Path -LiteralPath $existingBundle -PathType Leaf) {
    & $ttdGetScript -OutDir $projectTtdRuntime -Arch x64 -MsixBundle $existingBundle
} else {
    & $ttdGetScript -OutDir $projectTtdRuntime -Arch x64
}
if ($LASTEXITCODE -ne 0) { throw "TTD Replay runtime extraction failed: $LASTEXITCODE" }
$projectReplayDll = Join-Path $projectTtdRuntime 'x64\TTDReplay.dll'
if (-not (Test-Path -LiteralPath $projectReplayDll -PathType Leaf)) {
    throw "TTD Replay DLL missing at the project import path: $projectReplayDll"
}
Write-Host "TTD_REPLAY_PROJECT_DLL=$projectReplayDll"

$msbuild = Get-Command msbuild.exe -ErrorAction SilentlyContinue
if (-not $msbuild) {
    $vswhere = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $candidates = @(& $vswhere -latest -products '*' -requires Microsoft.Component.MSBuild -find 'MSBuild\**\Bin\MSBuild.exe' 2>$null)
        $candidate = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if ($candidate) { $msbuild = [pscustomobject]@{ Source = $candidate } }
    }
}
if (-not $msbuild -or -not (Test-Path -LiteralPath $msbuild.Source)) {
    throw 'MSBuild.exe was not found through PATH or Visual Studio vswhere.'
}
Write-Host "TTD_REPLAY_MSBUILD=$($msbuild.Source)"
& $msbuild.Source $solution /m /t:Build /p:Configuration=Release /p:Platform=x64 /p:RestorePackagesConfig=true /verbosity:minimal
if ($LASTEXITCODE -ne 0) { throw "TTD Replay API analyzer build failed: $LASTEXITCODE" }

$exe = Join-Path $sample 'out\x64-Release\TraceAnalysis.exe'
if (-not (Test-Path $exe)) { throw "TTD Replay analyzer executable not found: $exe" }

# Microsoft ships the Replay Engine DLLs separately from the NuGet headers/libs.
$ttdRuntime = Join-Path $env:RUNNER_TEMP 'ttd-replay-runtime'
$ttdGetScript = Join-Path $repo 'TTD\ReplayApi\GetTtd\Get-Ttd.ps1'
if (-not (Test-Path $ttdGetScript)) { throw "Microsoft TTD runtime download script missing: $ttdGetScript" }
$existingBundle = Join-Path $env:RUNNER_TEMP 'ttd-bin\TempTtd\ttd.zip'
if (Test-Path -LiteralPath $existingBundle -PathType Leaf) {
    & $ttdGetScript -OutDir $ttdRuntime -Arch x64 -MsixBundle $existingBundle
} else {
    & $ttdGetScript -OutDir $ttdRuntime -Arch x64
}
if ($LASTEXITCODE -ne 0) { throw "TTD Replay runtime extraction failed: $LASTEXITCODE" }
$runtimeFiles = @('TTDReplay.dll','TTDReplayCPU.dll')
foreach ($name in $runtimeFiles) {
    $source = Join-Path (Join-Path $ttdRuntime 'x64') $name
    if (-not (Test-Path $source)) { throw "TTD runtime DLL missing: $source" }
    Copy-Item -LiteralPath $source -Destination (Split-Path -Parent $exe) -Force
}

$csv = Join-Path $OutputDirectory 'descriptor-accesses.csv'
$stdout = Join-Path $OutputDirectory 'ttd-replay-stdout.txt'
$stderr = Join-Path $OutputDirectory 'ttd-replay-stderr.txt'
$arguments = @($TracePath,$NativeLogPath,$csv)
$knownPositionValues = @($ReturnSequence,$ReturnStep,$PostGcSequence,$PostGcStep,$CompletionEntrySequence,$CompletionEntryStep,$CompletionExitSequence,$CompletionExitStep)
if (@($knownPositionValues | Where-Object { $_ -gt 0 }).Count -gt 0) {
    if (@($knownPositionValues | Where-Object { $_ -le 0 }).Count -gt 0) {
        throw 'All eight known TTD marker coordinates must be supplied together.'
    }
    $arguments += @($knownPositionValues | ForEach-Object { [string]$_ })
    Write-Host ("TTD_BOUNDED_REPLAY=return:{0}:{1} completionExit:{2}:{3}" -f $ReturnSequence,$ReturnStep,$CompletionExitSequence,$CompletionExitStep)
}
$process = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -Wait -NoNewWindow -RedirectStandardOutput $stdout -RedirectStandardError $stderr
if ($process.ExitCode -ne 0) {
    $out = if (Test-Path $stdout) { Get-Content -Raw $stdout } else { '' }
    $err = if (Test-Path $stderr) { Get-Content -Raw $stderr } else { '' }
    throw "TTD Replay analyzer failed with $($process.ExitCode). stdout=$out stderr=$err"
}
if (-not (Test-Path $csv)) { throw 'TTD Replay analyzer did not create descriptor-accesses.csv.' }

$csvRows = @(Import-Csv -LiteralPath $csv)
$ancmReads = @($csvRows | Where-Object { $_.access -eq 'READ' -and $_.module -match 'aspnetcorev2_inprocess' })
$ancmWrites = @($csvRows | Where-Object { $_.access -eq 'WRITE' -and $_.module -match 'aspnetcorev2_inprocess' })
$summary = [ordered]@{
    traceFile = [IO.Path]::GetFileName($TracePath)
    nativeLogFile = [IO.Path]::GetFileName($NativeLogPath)
    markerPairs = ((Get-Content -Raw $stdout | Select-String -Pattern 'markerPairs=(\d+)' -AllMatches).Matches | ForEach-Object { [int]$_.Groups[1].Value } | Select-Object -First 1)
    descriptorAccessRows = $csvRows.Count
    ancmDescriptorReads = $ancmReads.Count
    ancmDescriptorWrites = $ancmWrites.Count
    csv = [IO.Path]::GetFileName($csv)
    stdout = [IO.Path]::GetFileName($stdout)
    stderr = [IO.Path]::GetFileName($stderr)
}
$summaryPath = Join-Path $OutputDirectory 'ttd-replay-summary.json'
$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $summaryPath -Encoding UTF8
Write-Host 'TTD_REPLAY_ANALYSIS=PASS'
Get-Content -Raw $summaryPath
