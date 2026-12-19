#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$LabRoot,
    [Parameter(Mandatory=$true)][string]$AspNetCoreRoot,
    [string]$RuntimeVersion = '10.0.16',
    [ValidateSet('net10.0','net11.0')][string]$TargetFramework = 'net10.0',
    [int]$Port = 8080,
    [int]$ClientSeconds = 30,
    [switch]$UseStockAssembly,
    [string]$NativeBridgeDiagnosticPath = '',
    [switch]$PoisonPendingDescriptors,
    [switch]$DelayedPoisonPendingDescriptors,
    [switch]$PostReturnStackDescriptorPoison,
    [switch]$ControlledDescriptorPointerProbe,
    [string]$TtdExecutablePath = '',
    [string]$TtdTracePath = '',
    [ValidatePattern('^[a-z0-9-]+$')][string]$EvidenceName = 'instrumented'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:OS -ne 'Windows_NT') { throw 'Windows is required.' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator rights required.' }
Import-Module WebAdministration -ErrorAction Stop

function Say([string]$Message) { Write-Host "[IIS-LIFETIME-RUNNER] $Message" }

# Use .NET Framework directly: the IIS harness runs under Windows PowerShell 5.1,
# whose PSModulePath may be inherited from the PowerShell 7 workflow parent.
function Get-FileSha256([string]$Path) {
    $stream = [System.IO.File]::OpenRead($Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha.ComputeHash($stream)
        return ([System.BitConverter]::ToString($digest)).Replace('-', '')
    }
    finally {
        $sha.Dispose()
        $stream.Dispose()
    }
}

$siteName = 'IisAsyncChunkLifetimeLab'
$poolName = 'IisAsyncChunkLifetimeLab'
$publish = Join-Path $env:RUNNER_TEMP "iis-chunk-lifetime-publish-$EvidenceName"
$evidenceRoot = Join-Path (Join-Path $LabRoot 'evidence') $EvidenceName
$dumps = Join-Path $evidenceRoot 'dumps'
$logs = Join-Path $publish 'logs'
New-Item -ItemType Directory -Force -Path $evidenceRoot,$dumps | Out-Null

$siteCreated = $false
$poolCreated = $false
$werKey = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\w3wp.exe'
$werBackup = Join-Path $evidenceRoot 'wer-previous.reg'
$werAbsent = Join-Path $evidenceRoot 'wer-key-did-not-exist.txt'
$werChanged = $false
$runtimeAssemblyPath = $null
$runtimeAssemblyBackup = Join-Path $evidenceRoot 'Microsoft.AspNetCore.Server.IIS.original.dll'
$runtimePdbPath = $null
$runtimePdbBackup = Join-Path $evidenceRoot 'Microsoft.AspNetCore.Server.IIS.original.pdb'
$runtimeAssemblyReplaced = $false
$nativeBridgeDestination = $null
$nativeBridgeBackup = Join-Path $evidenceRoot 'aspnetcorev2_inprocess.original.dll'
$nativeBridgeReplaced = $false
$nativeBridgeHash = $null
$nativeTraceDirectory = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab'
$nativePendingLog = Join-Path $nativeTraceDirectory 'iis-native-pending.log'
$poisonMarkerPath = Join-Path $nativeTraceDirectory 'enable-descriptor-poison'
$delayedPoisonMarkerPath = Join-Path $nativeTraceDirectory 'enable-delayed-descriptor-poison'
$readProbeMarkerPath = Join-Path $nativeTraceDirectory 'enable-readonly-descriptor-probe'
$forceGcMarkerPath = Join-Path $nativeTraceDirectory 'enable-force-descriptor-gc'
$workerPid = $null
$ttdProcess = $null
$caseFailures = [System.Collections.Generic.List[string]]::new()
$stage = 'initialization'
$poisonCaseResults = [System.Collections.Generic.List[string]]::new()

if ($PoisonPendingDescriptors -and (-not $UseStockAssembly -or -not $NativeBridgeDiagnosticPath)) {
    throw 'Immediate descriptor poison mode requires the stock managed assembly and the diagnostic native bridge.'
}
if ($DelayedPoisonPendingDescriptors -and ($UseStockAssembly -or -not $NativeBridgeDiagnosticPath)) {
    throw 'Delayed descriptor poison mode requires the instrumented managed assembly and the diagnostic native bridge.'
}
if ($PoisonPendingDescriptors -and $DelayedPoisonPendingDescriptors) {
    throw 'Immediate and delayed descriptor poison modes are mutually exclusive.'
}
if ($PostReturnStackDescriptorPoison -and ($UseStockAssembly -or $DelayedPoisonPendingDescriptors -or $PoisonPendingDescriptors -or $TtdTracePath -or $ControlledDescriptorPointerProbe)) {
    throw 'Post-return stack descriptor poison mode requires managed instrumentation and must run without the TTD recorder or controlled-pointer mode.'
}
if ($ControlledDescriptorPointerProbe -and ($UseStockAssembly -or $DelayedPoisonPendingDescriptors -or $PoisonPendingDescriptors -or $PostReturnStackDescriptorPoison -or $TtdTracePath)) {
    throw 'Controlled descriptor pointer probe requires managed instrumentation and must run alone without TTD or other poison modes.'
}

try {
    $stage = 'collect-os-and-runtime'
    Say "STAGE=$stage"
    $os = Get-CimInstance Win32_OperatingSystem
    $manifest = $null
    if (-not $UseStockAssembly) {
        $manifestPath = Join-Path $env:RUNNER_TEMP 'instrumented-iis-assembly.json'
        if (-not (Test-Path $manifestPath)) { throw 'Instrumented IIS build manifest missing.' }
        $manifest = Get-Content -Raw $manifestPath | ConvertFrom-Json
    }

    $sdks = @(& dotnet --list-sdks 2>&1)
    $runtimes = @(& dotnet --list-runtimes 2>&1)
    if (-not ($runtimes | Where-Object { $_ -match "^Microsoft\.AspNetCore\.App $([regex]::Escape($RuntimeVersion)) " })) {
        throw "Microsoft.AspNetCore.App $RuntimeVersion is not installed."
    }
    # ANCM resolves its in-process handler from hostfxr native search directories.
    # Shared-framework packaging places native assets below runtimes\win-x64\native.
    $shared = Join-Path $env:ProgramFiles "dotnet\shared\Microsoft.AspNetCore.App\$RuntimeVersion"
    $nativeCandidates = @(Get-ChildItem -LiteralPath $shared -Filter 'aspnetcorev2_inprocess.dll' -File -Recurse -ErrorAction SilentlyContinue)
    $nativeBridgeRuntimePath = $null
    if ($nativeCandidates.Count -eq 1) {
        $nativeBridgeRuntimePath = $nativeCandidates[0].FullName
    } elseif ($nativeCandidates.Count -gt 1) {
        $preferred = @($nativeCandidates | Where-Object { $_.FullName -match '\\runtimes\\win-x64\\native\\aspnetcorev2_inprocess\.dll$' })
        if ($preferred.Count -eq 1) {
            $nativeBridgeRuntimePath = $preferred[0].FullName
        } elseif ($NativeBridgeDiagnosticPath) {
            throw "Multiple in-process native handler candidates found under $shared; refusing ambiguous replacement."
        }
    }
    if ($NativeBridgeDiagnosticPath -and -not $nativeBridgeRuntimePath) {
        throw "In-process native handler for Microsoft.AspNetCore.App $RuntimeVersion was not found under: $shared"
    }
    $programFilesX86 = [Environment]::GetFolderPath('ProgramFilesX86')
    $ancm = @("$env:ProgramFiles\IIS\Asp.Net Core Module\V2\aspnetcorev2.dll", "$programFilesX86\IIS\Asp.Net Core Module\V2\aspnetcorev2.dll") |
        Where-Object { Test-Path $_ }
    if (-not $ancm) { throw 'ASP.NET Core Module V2 is missing.' }

    if ($NativeBridgeDiagnosticPath) {
        if (-not (Test-Path $NativeBridgeDiagnosticPath)) { throw "Diagnostic native bridge not found: $NativeBridgeDiagnosticPath" }
        $nativeBridgeDestination = $nativeBridgeRuntimePath
        if (-not (Test-Path $nativeBridgeDestination)) { throw "Installed in-process native bridge not found: $nativeBridgeDestination" }
        Copy-Item $nativeBridgeDestination $nativeBridgeBackup -Force
        $nativeBridgeReplaced = $true
        $originalNativeHash = (Get-FileSha256 $nativeBridgeDestination)
        Remove-Item $nativePendingLog -Force -ErrorAction SilentlyContinue
        & iisreset.exe /stop | Out-File (Join-Path $evidenceRoot 'iisreset-native-stop.txt')
        if ($LASTEXITCODE -ne 0) { throw 'iisreset /stop failed before native bridge replacement.' }
        Copy-Item $NativeBridgeDiagnosticPath $nativeBridgeDestination -Force
        $nativeBridgeHash = (Get-FileSha256 $nativeBridgeDestination)
        if ($nativeBridgeHash -ne (Get-FileSha256 $NativeBridgeDiagnosticPath)) { throw 'Diagnostic native bridge copy hash mismatch.' }
        [ordered]@{ originalSha256 = $originalNativeHash; diagnosticSha256 = $nativeBridgeHash; path = $nativeBridgeDestination } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'native-bridge-install.json')
        & iisreset.exe /start | Out-File (Join-Path $evidenceRoot 'iisreset-native-start.txt')
        if ($LASTEXITCODE -ne 0) { throw 'iisreset /start failed after native bridge replacement.' }
    }

    $stage = 'select-runtime-assembly'
    Say "STAGE=$stage"
    $runtimeAssemblyPath = Join-Path $shared 'Microsoft.AspNetCore.Server.IIS.dll'
    $runtimePdbPath = Join-Path $shared 'Microsoft.AspNetCore.Server.IIS.pdb'
    if (-not (Test-Path $runtimeAssemblyPath)) { throw "IIS shared assembly not found: $runtimeAssemblyPath" }

    $originalAssemblyHash = (Get-FileSha256 $runtimeAssemblyPath)
    $expectedLoadedHash = $originalAssemblyHash
    $instrumentedHash = $null
    if (-not $UseStockAssembly) {
        $instrumented = [string]$manifest.assemblySource
        if (-not (Test-Path $instrumented)) { throw "Instrumented assembly not found: $instrumented" }
        $instrumentedHash = (Get-FileSha256 $instrumented)
        if ($instrumentedHash -ne $manifest.assemblySha256) { throw 'Instrumented assembly SHA-256 does not match build manifest.' }

        Copy-Item $runtimeAssemblyPath $runtimeAssemblyBackup -Force
        if (Test-Path $runtimePdbPath) { Copy-Item $runtimePdbPath $runtimePdbBackup -Force }
        $runtimeAssemblyReplaced = $true
        Copy-Item $instrumented $runtimeAssemblyPath -Force
        if ($manifest.pdbSource -and (Test-Path $manifest.pdbSource)) { Copy-Item $manifest.pdbSource $runtimePdbPath -Force }
        $expectedLoadedHash = $instrumentedHash
        $installedHash = (Get-FileSha256 $runtimeAssemblyPath)
        if ($installedHash -ne $instrumentedHash) { throw 'Instrumented assembly SHA-256 mismatch after installation.' }
    }

    $stage = 'publish-test-app'
    Say "STAGE=$stage"
    $project = Join-Path $LabRoot 'src\IisAsyncChunkLifetimeLab.csproj'
    $publishExitCode = -1
    # Use the exact ASP.NET Core checkout's pinned SDK. The runtime/runtime root
    # global.json pins an unrelated preview SDK and must not govern this test app.
    Push-Location -LiteralPath $AspNetCoreRoot
    try {
        & dotnet publish $project -c Release -f $TargetFramework "-p:TargetFramework=$TargetFramework" "-p:ImportDirectoryBuildProps=false" "-p:ImportDirectoryBuildTargets=false" -o $publish 2>&1 |
            Tee-Object -FilePath (Join-Path $evidenceRoot 'dotnet-publish.log')
        $publishExitCode = $LASTEXITCODE
    }
    finally {
        Pop-Location
    }
    if ($publishExitCode -ne 0) { throw "dotnet publish failed with exit code $publishExitCode" }

    New-Item -ItemType Directory -Force -Path $logs | Out-Null
    $stage = 'configure-web-config'
    Say "STAGE=$stage"
    $webConfigPath = Join-Path $publish 'web.config'
    $webConfig = Get-Content -Raw $webConfigPath
    $webConfig = $webConfig -replace 'stdoutLogEnabled="false"','stdoutLogEnabled="true"'
    $webConfig = $webConfig -replace 'stdoutLogFile="[^"]*"','stdoutLogFile=".\logs\stdout"'
    if ($webConfig -notmatch 'hostingModel="inprocess"') { throw 'Published web.config is not InProcess.' }
    Set-Content -LiteralPath $webConfigPath -Value $webConfig -Encoding UTF8

    if (Get-Website -Name $siteName -ErrorAction SilentlyContinue) { throw "IIS site $siteName already exists; refusing to replace it." }
    if (Get-Item "IIS:\AppPools\$poolName" -ErrorAction SilentlyContinue) { throw "IIS app pool $poolName already exists; refusing to replace it." }
    $portUsed = Get-Website | ForEach-Object { $_.Bindings.Collection } |
        Where-Object { $_.protocol -eq 'http' -and $_.bindingInformation -match ":$($Port):" }
    if ($portUsed) { throw "IIS port $Port is already bound." }

    $stage = 'create-app-pool'
    Say "STAGE=$stage"
    New-WebAppPool -Name $poolName | Out-Null
    $poolCreated = $true
    # Explicitly let the IIS worker read the managed-only poison/GC marker files.
    if (Test-Path -LiteralPath $nativeTraceDirectory) {
        $markerReadGrant = 'IIS AppPool\' + $poolName + ':(OI)(CI)RX'
        & icacls.exe $nativeTraceDirectory /grant $markerReadGrant /T | Out-File (Join-Path $evidenceRoot 'marker-directory-acl.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Could not grant the application pool read access to the marker directory.' }
    }
    if ($NativeBridgeDiagnosticPath) {
        New-Item -ItemType Directory -Force -Path $nativeTraceDirectory | Out-Null
        foreach ($marker in @($poisonMarkerPath,$delayedPoisonMarkerPath,$readProbeMarkerPath,$forceGcMarkerPath)) {
            if (Test-Path $marker) { Remove-Item $marker -Force -ErrorAction SilentlyContinue }
        }
        if (-not $TtdTracePath) {
            'Enable diagnostic ReadProcessMemory sampling for this non-TTD run.' |
                Set-Content -Encoding UTF8 $readProbeMarkerPath
            Say 'READ_ONLY_DESCRIPTOR_PROBE=ENABLED (disabled automatically for TTD runs)'
        } else {
            Say 'READ_ONLY_DESCRIPTOR_PROBE=DISABLED (TTD must contain only natural IIS/ANCM accesses)'
        }
        $nativeTraceGrant = 'IIS AppPool\' + $poolName + ':(OI)(CI)M'
        & icacls.exe $nativeTraceDirectory /grant $nativeTraceGrant | Out-File (Join-Path $evidenceRoot 'native-trace-acl.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Could not grant the application pool access to the native trace directory.' }
    }
    Set-ItemProperty "IIS:\AppPools\$poolName" -Name managedRuntimeVersion -Value ''
    Set-ItemProperty "IIS:\AppPools\$poolName" -Name enable32BitAppOnWin64 -Value $false
    $stage = 'create-loopback-site'
    Say "STAGE=$stage"
    New-Website -Name $siteName -PhysicalPath $publish -IPAddress '127.0.0.1' -Port $Port -ApplicationPool $poolName | Out-Null
    $siteCreated = $true
    $readGrant = 'IIS AppPool\' + $poolName + ':(OI)(CI)RX'
    $logGrant = 'IIS AppPool\' + $poolName + ':(OI)(CI)M'
    & icacls.exe $publish /grant $readGrant /T | Out-File (Join-Path $evidenceRoot 'publish-acl.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Failed to set IIS app-pool read ACL.' }
    & icacls.exe $logs /grant $logGrant /T | Out-File (Join-Path $evidenceRoot 'logs-acl.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Failed to set IIS stdout-log ACL.' }

    $stage = 'configure-windows-error-reporting'
    Say "STAGE=$stage"
    if (Test-Path $werKey) {
        reg.exe export 'HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\w3wp.exe' $werBackup /y |
            Out-File (Join-Path $evidenceRoot 'wer-export.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Could not back up existing WER configuration.' }
    } else {
        'WER key did not exist before this test.' | Set-Content -Encoding UTF8 $werAbsent
    }
    $werChanged = $true
    New-Item -Path $werKey -Force | Out-Null
    New-ItemProperty -Path $werKey -Name DumpFolder -Value $dumps -PropertyType ExpandString -Force | Out-Null
    New-ItemProperty -Path $werKey -Name DumpCount -Value 5 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $werKey -Name DumpType -Value 2 -PropertyType DWord -Force | Out-Null
    & icacls.exe $dumps /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' |
        Out-File (Join-Path $evidenceRoot 'dump-acl.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Could not set WER dump directory ACL.' }

    $os | Select-Object Caption,Version,BuildNumber |
        ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'os.json')
    [ordered]@{
        sdk = $sdks
        runtimes = $runtimes
        runtime = $RuntimeVersion
        targetFramework = $TargetFramework
        iisModule = $ancm
        assemblyMode = $(if ($UseStockAssembly) { 'stock-unmodified' } else { 'instrumented-diagnostic' })
        loadedAssemblySha256 = $expectedLoadedHash
        instrumentedAssemblySha256 = $instrumentedHash
        originalAssemblySha256 = $originalAssemblyHash
        nativeBridgeMode = $(if ($NativeBridgeDiagnosticPath) { 'diagnostic-ANCM-bridge' } else { 'installed-ANCM-bridge' })
        descriptorPoisonEnabled = [bool]$PoisonPendingDescriptors
        delayedDescriptorPoisonEnabled = [bool]$DelayedPoisonPendingDescriptors
        nativeBridgeSha256 = $nativeBridgeHash
        iisSite = $siteName
        appPool = $poolName
        binding = "http://127.0.0.1:$Port"
        hostingModel = 'InProcess'
    } | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'environment.json')

    $stage = 'start-app-pool'
    Say "STAGE=$stage"
    Start-WebAppPool -Name $poolName
    $stage = 'start-iis-site'
    Say "STAGE=$stage"
    Start-Website -Name $siteName
    $baseUrl = "http://127.0.0.1:$Port"
    $stage = 'loopback-health-check'
    Say "STAGE=$stage"
    $health = Invoke-RestMethod "$baseUrl/healthz" -TimeoutSec 30
    $workerPid = [int]$health.pid
    $health | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'health.json')
    if ($health.iisServerAssemblySha256 -ne $expectedLoadedHash) {
        throw 'The running IIS app did not load the expected IIS server assembly hash.'
    }
    Say "IIS In-Process health check passed; mode=$(if ($UseStockAssembly) {'stock-unmodified'} else {'instrumented-diagnostic'}); PID=$($health.pid); runtime=$($health.framework); TFM=$TargetFramework"
    if ($TtdTracePath) {
        $stage = 'attach-ttd-to-w3wp'
        Say "STAGE=$stage"
        if (-not $TtdExecutablePath -or -not (Test-Path $TtdExecutablePath)) { throw 'TTD executable path is missing or invalid.' }
        $ttdDirectory = Split-Path -Parent $TtdTracePath
        New-Item -ItemType Directory -Force -Path $ttdDirectory | Out-Null
        if (Test-Path $TtdTracePath) { Remove-Item $TtdTracePath -Force }
        $ttdStdout = Join-Path $evidenceRoot 'ttd-recorder.out.txt'
        $ttdStderr = Join-Path $evidenceRoot 'ttd-recorder.err.txt'
        $ttdArgs = @('-noUI','-accepteula','-ring','-maxFile','1024','-attach',"$workerPid",'-out',$TtdTracePath)
        $ttdProcess = Start-Process -FilePath $TtdExecutablePath -ArgumentList $ttdArgs -PassThru -WindowStyle Hidden -RedirectStandardOutput $ttdStdout -RedirectStandardError $ttdStderr
        Start-Sleep -Seconds 5
        if ($ttdProcess.HasExited) { throw "TTD recorder exited during attach: $($ttdProcess.ExitCode); $(Get-Content $ttdStderr -Raw -ErrorAction SilentlyContinue)" }
        Say "TTD recording attached to w3wp PID=$workerPid"
    }
    if ($PoisonPendingDescriptors) {
        'Enable controlled descriptor poison for the following loopback-only response cases.' |
            Set-Content -Encoding UTF8 $poisonMarkerPath
        Say 'CONTROLLED_DESCRIPTOR_POISON=ENABLED (loopback-only test process)'
    }
    if ($DelayedPoisonPendingDescriptors) {
        'Enable delayed descriptor poison only after the managed InvokeOperation return marker.' |
            Set-Content -Encoding UTF8 $delayedPoisonMarkerPath
        Say 'DELAYED_DESCRIPTOR_POISON=ARMED (post-managed-return, loopback-only test process)'
    }
    if ($DelayedPoisonPendingDescriptors) {
        'Force full compacting GC after InvokeOperation returns and before releasing the native probe.' |
            Set-Content -Encoding UTF8 $forceGcMarkerPath
        Say 'FORCED_DESCRIPTOR_GC=ARMED (heap-only, after managed InvokeOperation return)'
    }

    $python = Get-Command python.exe -ErrorAction SilentlyContinue
    if (-not $python) { $python = Get-Command py.exe -ErrorAction Stop }
    $slow = Join-Path $LabRoot 'scripts\slow_client.py'
    $gc = Join-Path $LabRoot 'scripts\gc_pressure.py'

    function Run-PressureCase([string]$Name,[string]$Path,[int]$Clients) {
        Say "Starting $Name"
        $out = Join-Path $evidenceRoot "$Name-client.out.txt"
        $err = Join-Path $evidenceRoot "$Name-client.err.txt"
        if ($python.Name -eq 'py.exe') {
            $arguments = @('-3',$slow,'--url',"$baseUrl$Path",'--clients',"$Clients",'--seconds',"$ClientSeconds")
        } else {
            $arguments = @($slow,'--url',"$baseUrl$Path",'--clients',"$Clients",'--seconds',"$ClientSeconds")
        }
        $client = Start-Process -FilePath $python.Source -ArgumentList $arguments -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err
        Start-Sleep -Seconds 3
        if ($client.HasExited) { throw "$Name slow client exited early: $(Get-Content $err -Raw)" }

        if ($python.Name -eq 'py.exe') { $gcArgs = @('-3',$gc,'--url',"$baseUrl/gc-pressure?seconds=20") }
        else { $gcArgs = @($gc,'--url',"$baseUrl/gc-pressure?seconds=20") }
        & $python.Source @gcArgs 2>&1 | Tee-Object -FilePath (Join-Path $evidenceRoot "$Name-gc-pressure.txt")
        if ($LASTEXITCODE -ne 0) { Write-Warning "$Name GC pressure client returned $LASTEXITCODE" }

        if (-not $client.WaitForExit(($ClientSeconds + 20) * 1000)) {
            Stop-Process -Id $client.Id -Force -ErrorAction SilentlyContinue
            throw "$Name slow client timed out."
        }
        "exitCode=$($client.ExitCode)" | Set-Content (Join-Path $evidenceRoot "$Name-client-exit.txt")
    }

    function Run-IntegrityCase(
        [string]$Name,
        [string]$Path,
        [string]$Mode,
        [int]$Clients = 4,
        [int]$Size = 65536,
        [int]$Iterations = 128,
        [int]$Segments = 256,
        [int]$SegmentSize = 65536
    ) {
        $client = $null
        $pressureProcess = $null
        try {
        if ($Path -like '/stream-segments*') {
            $routeMatch = [regex]::Match($Path, '(?:\?|&)segments=(\d+)&segmentSize=(\d+)')
            if (-not $routeMatch.Success) { throw "Cannot parse stream-segments parameters from $Path" }
            $routeSegments = [int]$routeMatch.Groups[1].Value
            $routeSegmentSize = [int]$routeMatch.Groups[2].Value
            if ($routeSegments -ne $Segments -or $routeSegmentSize -ne $SegmentSize) {
                throw "Response test configuration mismatch: URL has segments=$routeSegments segmentSize=$routeSegmentSize but verifier expects segments=$Segments segmentSize=$SegmentSize"
            }
        }
        Say "Starting response-integrity case $Name"
        $clientScript = Join-Path $LabRoot 'scripts\response-integrity.py'
        $out = Join-Path $evidenceRoot "$Name-integrity.txt"
        $err = Join-Path $evidenceRoot "$Name-integrity.err.txt"
        $integrityArgs = @()
        if ($python.Name -eq 'py.exe') { $integrityArgs += '-3' }
        $integrityDelayMs = if ($TtdTracePath) { 100 } else { 10 }
        $integrityArgs += @($clientScript,'--url',"$baseUrl$Path",'--mode',$Mode,
            '--clients',"$Clients",'--delay-ms',"$integrityDelayMs",'--receive-buffer','32768')
        if ($Mode -eq 'stream' -or $Mode -eq 'buffered-stream') {
            $integrityArgs += @('--size',"$Size",'--iterations',"$Iterations")
        } else {
            $integrityArgs += @('--segments',"$Segments",'--segment-size',"$SegmentSize")
        }

        # For the delayed lifetime probe, begin natural allocation pressure before
        # starting the response so it overlaps the post-return pending window.
        if ($DelayedPoisonPendingDescriptors) {
            $pressureOut = Join-Path $evidenceRoot "$Name-gc-pressure.txt"
            $pressureErr = Join-Path $evidenceRoot "$Name-gc-pressure.err.txt"
            $pressureArgs = @()
            if ($python.Name -eq 'py.exe') { $pressureArgs += '-3' }
            $pressureArgs += @($gc,'--url',"$baseUrl/gc-pressure?seconds=20")
            $pressureProcess = Start-Process -FilePath $python.Source -ArgumentList $pressureArgs -PassThru -NoNewWindow -RedirectStandardOutput $pressureOut -RedirectStandardError $pressureErr
            Start-Sleep -Seconds 1
        }

        # Keep slow readers active while the app performs concurrent allocation pressure.
        $client = Start-Process -FilePath $python.Source -ArgumentList $integrityArgs -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err
        $clientStartupCheckMs = if ($TtdTracePath) { 250 } else { 2000 }
        Start-Sleep -Milliseconds $clientStartupCheckMs
        if ($client.HasExited) {
            $client.Refresh()
            $earlyOutput = if (Test-Path $out) { Get-Content -Raw $out } else { '' }
            if ($client.ExitCode -eq 0) {
                throw "$Name response completed before the GC-pressure overlap; this sample did not establish sustained backpressure: $earlyOutput"
            }
            throw "$Name response client failed before the GC-pressure overlap: $(Get-Content $err -Raw)"
        }

        if (-not $DelayedPoisonPendingDescriptors) {
            # Run a GC pressure window during the in-flight response for non-delayed tests.
            $gcSeconds = if ($PoisonPendingDescriptors -or $DelayedPoisonPendingDescriptors -or $PostReturnStackDescriptorPoison -or $TtdTracePath) { 3 } else { 20 }
            $gcArgs = @()
            if ($python.Name -eq 'py.exe') { $gcArgs += '-3' }
            $gcArgs += @($gc,'--url',"$baseUrl/gc-pressure?seconds=$gcSeconds")
            & $python.Source @gcArgs 2>&1 | Tee-Object -FilePath (Join-Path $evidenceRoot "$Name-gc-pressure.txt")
            if ($LASTEXITCODE -ne 0) { Write-Warning "$Name GC pressure client returned $LASTEXITCODE" }
        }

        $integrityTimeout = if ($TtdTracePath) { 90000 } else { 60000 }
        if (-not $client.WaitForExit($integrityTimeout)) {
            Stop-Process -Id $client.Id -Force -ErrorAction SilentlyContinue
            if ($Name -eq 'ttd-stack-post-return-descriptor-poison') {
                "RESULT=TIMEOUT_AFTER_POST_RETURN_DESCRIPTOR_POISON timeoutMs=$integrityTimeout" |
                    Add-Content -LiteralPath $out -Encoding UTF8
            }
            throw "$Name response integrity client timed out after ${integrityTimeout}ms."
        }
        if ($pressureProcess) {
            if (-not $pressureProcess.WaitForExit(30000)) {
                Stop-Process -Id $pressureProcess.Id -Force -ErrorAction SilentlyContinue
                throw "$Name concurrent GC pressure process timed out."
            }
            "exitCode=$($pressureProcess.ExitCode)" | Set-Content (Join-Path $evidenceRoot "$Name-gc-pressure-exit.txt")
        }
        $integrityOutput = if (Test-Path $out) { Get-Content -Raw $out } else { '' }
        $integrityError = if (Test-Path $err) { Get-Content -Raw $err } else { '' }
        "processExitCode=$($client.ExitCode); resultMarker=$([bool]($integrityOutput -match '(?m)^RESULT=PASS\b'))" |
            Set-Content (Join-Path $evidenceRoot "$Name-integrity-exit.txt")
        if ($integrityOutput -notmatch '(?m)^RESULT=PASS\b' -or $integrityOutput -match '(?m)^RESULT=FAIL') {
            throw "Response integrity test failed: $Name. $integrityOutput $integrityError"
        }
        if ($Name -eq 'ttd-stack-post-return-descriptor-poison') {
            [void]$poisonCaseResults.Add('ttd-stack-post-return-descriptor-poison=NO_CORRUPTION')
        }
        if ($Mode -eq 'poison-segments') {
            $poisonEffectMatch = [regex]::Match($integrityOutput,'(?m)^DESCRIPTOR_POISON_EFFECT=(ALL_Z|PARTIAL_Z|NONE_ORIGINAL_S)\b')
            if (-not $poisonEffectMatch.Success) {
                throw "Poison response client did not report a descriptor effect: $integrityOutput"
            }
            [void]$poisonCaseResults.Add("$Name=$($poisonEffectMatch.Groups[1].Value)")
        } elseif ($Mode -eq 'structure-poison-segments') {
            $structureEffectMatch = [regex]::Match($integrityOutput,'(?m)^DESCRIPTOR_STRUCTURE_POISON_EFFECT=(TRUNCATED_ALL_Z|NONE_ORIGINAL_S|FULL_LENGTH_ALL_Z|MIXED_OR_OTHER)\b')
            if (-not $structureEffectMatch.Success) {
                throw "Structure-poison client did not report a descriptor effect: $integrityOutput"
            }
            [void]$poisonCaseResults.Add("$Name=$($structureEffectMatch.Groups[1].Value)")
        }
        } catch {
            if ($client -and -not $client.HasExited) {
                Stop-Process -Id $client.Id -Force -ErrorAction SilentlyContinue
            }
            if ($pressureProcess -and -not $pressureProcess.HasExited) {
                Stop-Process -Id $pressureProcess.Id -Force -ErrorAction SilentlyContinue
            }
            $failure = "${Name}: $($_.Exception.Message)"
            if ($Name -eq 'ttd-stack-post-return-descriptor-poison') {
                $poisonOutput = if (Test-Path $out) { Get-Content -Raw $out } else { '' }
                if ($poisonOutput -match '(?m)^RESULT=FAIL\b') {
                    [void]$poisonCaseResults.Add('ttd-stack-post-return-descriptor-poison=RESPONSE_CORRUPTED')
                    Write-Warning "POST_RETURN_DESCRIPTOR_POISON_CORRUPTED_RESPONSE: $poisonOutput"
                } elseif ($poisonOutput -match '(?m)^RESULT=TIMEOUT_AFTER_POST_RETURN_DESCRIPTOR_POISON\b') {
                    [void]$poisonCaseResults.Add('ttd-stack-post-return-descriptor-poison=TIMEOUT_AFTER_POISON')
                    $healthAfterPoison = [ordered]@{
                        outcome = 'UNAVAILABLE'
                        expectedWorkerPid = $workerPid
                    }
                    try {
                        $healthResponse = Invoke-RestMethod "$baseUrl/healthz" -TimeoutSec 5
                        $healthAfterPoison = [ordered]@{
                            outcome = 'RESPONSIVE'
                            expectedWorkerPid = $workerPid
                            actualWorkerPid = [int]$healthResponse.pid
                            sameWorker = ([int]$healthResponse.pid -eq [int]$workerPid)
                            runtime = $healthResponse.framework
                        }
                    } catch {
                        $healthAfterPoison.error = $_.Exception.Message
                    }
                    $healthAfterPoison | ConvertTo-Json -Depth 4 |
                        Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'post-return-poison-health.json')
                    [void]$caseFailures.Add("Post-return descriptor poison timed out after $integrityTimeout ms; health=$($healthAfterPoison | ConvertTo-Json -Compress)")
                    Write-Warning $caseFailures[$caseFailures.Count - 1]
                } else {
                    [void]$caseFailures.Add("Post-return descriptor poison had no interpretable response corruption or timeout: $poisonOutput $($_.Exception.Message)")
                    Write-Warning $caseFailures[$caseFailures.Count - 1]
                }
            } elseif ($Mode -in @('poison-segments','structure-poison-segments')) {
                [void]$poisonCaseResults.Add("$Name=NO_POISON_EFFECT ($($_.Exception.Message))")
                Write-Warning "Controlled poison did not produce the marker pattern: $failure"
            } else {
                [void]$caseFailures.Add($failure)
                Write-Warning $failure
            }
        }
    }

    if ($UseStockAssembly) {
        # The Pipe sequence exposes separate stack/heap descriptor counts; assert
        # threshold classes rather than brittle exact counts.
        if ($PoisonPendingDescriptors) {
            Run-IntegrityCase 'structure-poison-stack-descriptor-control' '/stream-segments?segments=120&segmentSize=32768' 'structure-poison-segments' 1 65536 128 120 32768
            Run-IntegrityCase 'structure-poison-heap-descriptor-control' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
        } else {
            Run-IntegrityCase 'stock-stack-integrity' '/stream-segments?segments=120&segmentSize=32768' 'segments' 4 65536 128 120 32768
            Run-IntegrityCase 'stock-heap-integrity' '/stream-segments?segments=243&segmentSize=65536' 'segments' 4 65536 128 243 65536
            if (-not $NativeBridgeDiagnosticPath) {
                # Buffered controls belong only to the uninstrumented baseline. Including
                # them in the native trace run could contaminate pending-write counts.
                Run-IntegrityCase 'stock-buffered-stack-control' '/stream-segments?buffered=1&segments=120&segmentSize=32768' 'segments' 4 65536 128 120 32768
                Run-IntegrityCase 'stock-buffered-heap-control' '/stream-segments?buffered=1&segments=243&segmentSize=65536' 'segments' 4 65536 128 243 65536
            }
        }
    } elseif ($DelayedPoisonPendingDescriptors) {
        # Instrumented managed observer supplies an exact InvokeOperation-return marker.
        # The native worker mutates only if the post-return descriptor bytes still match
        # the captured snapshot, avoiding writes into unrelated reused stack/heap objects.
        Run-IntegrityCase 'delayed-structure-poison-stack-descriptor' '/stream-segments?segments=120&segmentSize=32768' 'structure-poison-segments' 1 65536 128 120 32768
        Run-IntegrityCase 'delayed-structure-poison-heap-descriptor' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
    } elseif ($ControlledDescriptorPointerProbe) {
        # Compare an unmodified response with a response whose expired stack
        # HTTP_DATA_CHUNK entries are redirected to a benign pinned test string.
        # Only a loopback client can trigger this diagnostic.
        $controlledMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-controlled-descriptor-pointer-probe'
        $controlledMarkerDirectory = Split-Path -Parent $controlledMarkerPath
        New-Item -ItemType Directory -Force -Path $controlledMarkerDirectory | Out-Null
        $controlledMarkerDirectoryGrant = 'IIS AppPool\' + $poolName + ':(OI)(CI)RX'
        & icacls.exe $controlledMarkerDirectory /grant $controlledMarkerDirectoryGrant |
            Out-File (Join-Path $evidenceRoot 'controlled-pointer-directory-acl.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Could not grant the application pool access to the controlled-pointer marker directory.' }
        $controlledClient = Join-Path $LabRoot 'scripts\controlled-pointer-client.py'
        if (-not (Test-Path -LiteralPath $controlledClient)) { throw "Controlled pointer client missing: $controlledClient" }

        function Invoke-ControlledPointerClient([string]$Name, [int]$Segments, [int]$SegmentSize) {
            $out = Join-Path $evidenceRoot "$Name.out.txt"
            $err = Join-Path $evidenceRoot "$Name.err.txt"
            $args = @()
            if ($python.Name -eq 'py.exe') { $args += '-3' }
            $url = "$baseUrl/stream-segments?segments=$Segments&segmentSize=$SegmentSize"
            $args += @($controlledClient,'--url',$url,'--read-delay-ms','2000','--timeout','45')
            $proc = Start-Process -FilePath $python.Source -ArgumentList $args -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err
            if (-not $proc.WaitForExit(45000)) {
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                throw "$Name timed out after 45 seconds."
            }
            $stdout = if (Test-Path $out) { Get-Content -Raw $out } else { '' }
            $stderr = if (Test-Path $err) { Get-Content -Raw $err } else { '' }
            $proc.Refresh()
            if ($stdout -notmatch '(?m)^RESULT=OBSERVED\\b' -and $stdout -notmatch '(?m)^RESULT=TRANSPORT_ERROR\\b') {
                throw "$Name produced no machine-readable result (exit=$($proc.ExitCode)): $stdout $stderr"
            }
            return $stdout
        }

        $stackBaseline = Invoke-ControlledPointerClient 'controlled-pointer-stack-baseline' 120 131072
        $heapBaseline = Invoke-ControlledPointerClient 'controlled-pointer-heap-baseline' 243 65536
        foreach ($baseline in @(@{name='stack';output=$stackBaseline},@{name='heap';output=$heapBaseline})) {
            if ($baseline.output -notmatch '(?m)^RESULT=OBSERVED\\b' -or
                $baseline.output -match '(?m)^RESULT=TRANSPORT_ERROR\\b' -or
                $baseline.output -match '(?m)^markerFound=true\\b') {
                throw "Controlled pointer $($baseline.name) baseline was not clean: $($baseline.output)"
            }
        }

        'Redirect expired HTTP_DATA_CHUNK entries to a pinned benign marker buffer after InvokeOperation returns.' |
            Set-Content -Encoding UTF8 $controlledMarkerPath
        $controlledMarkerGrant = 'IIS AppPool\\' + $poolName + ':R'
        & icacls.exe $controlledMarkerPath /grant $controlledMarkerGrant |
            Out-File (Join-Path $evidenceRoot 'controlled-pointer-marker-acl.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Could not grant the application pool access to the controlled-pointer marker.' }

        try {
            $stackProbe = Invoke-ControlledPointerClient 'controlled-pointer-stack-after-return' 120 131072
            $heapProbe = Invoke-ControlledPointerClient 'controlled-pointer-heap-after-return' 243 65536
        } finally {
            Remove-Item $controlledMarkerPath -Force -ErrorAction SilentlyContinue
        }

        $stdoutFiles = @(Get-ChildItem -LiteralPath $logs -Filter 'stdout*.log' -File -ErrorAction SilentlyContinue)
        $managedLines = @($stdoutFiles | ForEach-Object { Get-Content -LiteralPath $_.FullName })
        $controlledEvents = @($managedLines | Where-Object { $_ -match 'IIS-CONTROLLED-POINTER-PROBE' })
        $pendingEvents = @($managedLines | Where-Object {
            $_ -match '\\[IIS-CHUNK-LIFETIME-OBSERVER\\]' -and $_ -match 'pending=true'
        })

        function Get-ControlledProbeResult([string]$Branch, [string]$Baseline, [string]$Probe) {
            $markerMatch = [regex]::Match($Probe,'(?m)^markerFound=(true|false)\\b')
            $markerCountMatch = [regex]::Match($Probe,'(?m)^markerCount=(\\d+)\\b')
            $transportFailed = $Probe -match '(?m)^RESULT=TRANSPORT_ERROR\\b'
            if (-not $transportFailed -and (-not $markerMatch.Success -or -not $markerCountMatch.Success)) {
                throw "Controlled pointer $Branch client did not return machine-readable marker evidence: $Probe"
            }
            $markerFound = $markerMatch.Success -and $markerMatch.Groups[1].Value -eq 'true'
            $markerCount = if ($markerCountMatch.Success) { [int]$markerCountMatch.Groups[1].Value } else { 0 }
            $events = @($controlledEvents | Where-Object {
                $_ -match "IIS-CONTROLLED-POINTER-PROBE branch=$Branch " -and
                $_ -match 'snapshotMatch=true layoutValid=true applied=true'
            })
            $pending = @($pendingEvents | Where-Object { $_ -match "branch=$Branch " })
            $health = [ordered]@{ outcome = 'NOT_CHECKED'; expectedWorkerPid = $workerPid }
            if ($transportFailed) {
                try {
                    $healthResponse = Invoke-RestMethod "$baseUrl/healthz" -TimeoutSec 5
                    $health = [ordered]@{
                        outcome = 'RESPONSIVE'
                        expectedWorkerPid = $workerPid
                        actualWorkerPid = [int]$healthResponse.pid
                        sameWorker = ([int]$healthResponse.pid -eq [int]$workerPid)
                    }
                } catch {
                    $health = [ordered]@{
                        outcome = 'UNRESPONSIVE'
                        expectedWorkerPid = $workerPid
                        error = $_.Exception.Message
                    }
                }
            }

            $outcome = if ($pending.Count -eq 0 -or $events.Count -eq 0) {
                'INCONCLUSIVE_NO_MATCHED_PENDING_REWRITE'
            } elseif ($transportFailed -and $health.outcome -eq 'UNRESPONSIVE') {
                'WORKER_UNRESPONSIVE_AFTER_PROBE'
            } elseif ($transportFailed) {
                'REQUEST_TRANSPORT_ERROR_WORKER_RESPONSIVE'
            } elseif ($markerFound) {
                'CONTROLLED_STALE_DESCRIPTOR_POINTER_CONSUMED'
            } else {
                'NO_STALE_DESCRIPTOR_CONSUMPTION_OBSERVED'
            }

            return [ordered]@{
                branch = $Branch
                outcome = $outcome
                baseline = $Baseline.Trim()
                probe = $Probe.Trim()
                markerFound = $markerFound
                markerCount = $markerCount
                controlledPointerRewriteEvents = $events.Count
                pendingWritesObserved = $pending.Count
                workerHealthAfterTransportError = $health
            }
        }

        $stackResult = Get-ControlledProbeResult 'stack' $stackBaseline $stackProbe
        $heapResult = Get-ControlledProbeResult 'heap' $heapBaseline $heapProbe
        $allResults = @($stackResult,$heapResult)
        $anyMarker = @($allResults | Where-Object { $_.markerFound }).Count -gt 0
        $inconclusive = @($allResults | Where-Object { $_.outcome -eq 'INCONCLUSIVE_NO_MATCHED_PENDING_REWRITE' }).Count -gt 0
        $anyWorkerFailure = @($allResults | Where-Object { $_.outcome -eq 'WORKER_UNRESPONSIVE_AFTER_PROBE' }).Count -gt 0
        $anyTransportError = @($allResults | Where-Object { $_.outcome -eq 'REQUEST_TRANSPORT_ERROR_WORKER_RESPONSIVE' }).Count -gt 0
        $outcome = if ($anyMarker) {
            'CONTROLLED_STALE_DESCRIPTOR_POINTER_CONSUMED'
        } elseif ($anyWorkerFailure) {
            'WORKER_UNRESPONSIVE_AFTER_PROBE'
        } elseif ($anyTransportError) {
            'REQUEST_TRANSPORT_ERROR_WORKER_RESPONSIVE'
        } elseif ($inconclusive) {
            'INCONCLUSIVE_ONE_OR_MORE_BRANCHES'
        } else {
            'NO_STALE_DESCRIPTOR_CONSUMPTION_OBSERVED'
        }

        [ordered]@{
            outcome = $outcome
            stack = $stackResult
            heap = $heapResult
            marker = 'IIS_HTTP_DATA_CHUNK_STALE_POINTER_PROBE_7F31D9'
            target = 'loopback-only IIS In-Process worker'
            interpretation = $(if ($anyMarker) {
                'A loopback response contains the marker targeted by a post-return descriptor rewrite. This demonstrates stale descriptor consumption on at least one branch; inspect native instruction attribution before final impact classification.'
            } elseif ($inconclusive) {
                'At least one branch did not produce both a pending write and a snapshot-matched descriptor rewrite; no conclusion can be drawn for that branch.'
            } elseif ($anyWorkerFailure) {
                'The request failed and the IIS worker health endpoint became unavailable; inspect crash evidence before attributing the failure.'
            } elseif ($anyTransportError) {
                'A request transport error occurred while the worker remained responsive; this is not by itself proof of UAF.'
            } else {
                'Neither the stack nor heap response contained the marker after snapshot-matched pointer substitution; delayed consumption was not observed for either tested branch.'
            })
        } | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'controlled-pointer-probe-result.json')
        $stackRewrites = $stackResult.controlledPointerRewriteEvents
        $heapRewrites = $heapResult.controlledPointerRewriteEvents
        Say "CONTROLLED_POINTER_PROBE=$outcome STACK_REWRITES=$stackRewrites HEAP_REWRITES=$heapRewrites STACK_MARKER=$($stackResult.markerCount) HEAP_MARKER=$($heapResult.markerCount)"
    } elseif ($PostReturnStackDescriptorPoison) {
        # Runtime behavior proof independent of TTD: compare a clean response to one
        # whose stack descriptors are cleared after InvokeOperation returns.
        $stage = 'post-return-poison-baseline'
        Say "STAGE=$stage"
        Run-IntegrityCase 'post-return-stack-baseline' '/stream-segments?segments=120&segmentSize=32768' 'segments' 1 65536 128 120 32768
        $postReturnStackPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors'
        'Clear expired stack descriptor bytes after managed return.' | Set-Content -Encoding UTF8 $postReturnStackPoisonMarkerPath
        $poisonMarkerReadGrant = 'IIS AppPool\' + $poolName + ':R'
        & icacls.exe $postReturnStackPoisonMarkerPath /grant $poisonMarkerReadGrant |
            Out-File (Join-Path $evidenceRoot 'post-return-marker-acl.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Could not grant the application pool read access to the post-return poison marker.' }
        try {
            $stage = 'post-return-poison-stack-request'
            Say "STAGE=$stage"
            Run-IntegrityCase 'ttd-stack-post-return-descriptor-poison' '/stream-segments?segments=120&segmentSize=32768' 'segments' 1 65536 128 120 32768
        } finally {
            Remove-Item $postReturnStackPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }
        # Stack-only behavior proof intentionally omits the independent heap branch.
        Say 'STAGE=post-return-heap-control-skipped-stack-only-proof'
    } elseif ($TtdTracePath) {
        # Establish a clean response baseline against the stock ANCM before poisoning.
        $stage = 'run-stack-baseline'
        Say "STAGE=$stage"
        Run-IntegrityCase 'ttd-stack-baseline' '/stream-segments?segments=120&segmentSize=4096' 'segments' 1 65536 128 120 4096
        # Clear only expired stack descriptor bytes after InvokeOperation has returned.
        $postReturnStackPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors'
        'Clear expired stack descriptor bytes after managed return.' | Set-Content -Encoding UTF8 $postReturnStackPoisonMarkerPath
        $poisonMarkerReadGrant = 'IIS AppPool\' + $poolName + ':R'
        & icacls.exe $postReturnStackPoisonMarkerPath /grant $poisonMarkerReadGrant |
            Out-File (Join-Path $evidenceRoot 'post-return-marker-acl.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Could not grant the application pool read access to the post-return poison marker.' }
        try {
            $stage = 'run-post-return-stack-poison'
            Say "STAGE=$stage"
            Run-IntegrityCase 'ttd-stack-post-return-descriptor-poison' '/stream-segments?segments=120&segmentSize=4096' 'segments' 1 65536 128 120 4096
        } finally {
            Remove-Item $postReturnStackPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }
        # Compare the heap descriptor path without intentional mutation.
        $stage = 'run-heap-natural-control'
        Say "STAGE=$stage"
        Run-IntegrityCase 'ttd-heap-natural-request' '/stream-segments?segments=243&segmentSize=4096' 'segments' 1 65536 128 243 4096
    } else {
        try { Run-PressureCase 'stackalloc' '/stream-segments?segments=120&segmentSize=32768' 8 }
        catch { [void]$caseFailures.Add("instrumented-stack-pressure: $($_.Exception.Message)"); Write-Warning $caseFailures[$caseFailures.Count - 1] }
        try { Run-PressureCase 'heap-array' '/stream-segments?segments=243&segmentSize=65536' 2 }
        catch { [void]$caseFailures.Add("instrumented-heap-pressure: $($_.Exception.Message)"); Write-Warning $caseFailures[$caseFailures.Count - 1] }
        Run-IntegrityCase 'instrumented-stack-integrity' '/stream-segments?segments=120&segmentSize=32768' 'segments' 4 65536 128 120 32768
        Run-IntegrityCase 'instrumented-heap-integrity' '/stream-segments?segments=243&segmentSize=65536' 'segments' 4 65536 128 243 65536
    }
    Say 'Buffered-control path is intentionally excluded from this diagnostic build to avoid perturbing a path outside the documented no-buffering lifetime contract.'
    # The instrumented stale-pointer diagnostic is only applied to explicitly unbuffered paths.
    # Run the buffered control separately with the unmodified IIS shared-framework assembly.

    Start-Sleep -Seconds 4
    Get-ChildItem $logs -Filter 'stdout*.log' -ErrorAction SilentlyContinue |
        ForEach-Object { Copy-Item $_.FullName (Join-Path $evidenceRoot $_.Name) -Force }
    Get-ChildItem $logs -Filter 'stdout*.log' -ErrorAction SilentlyContinue |
        Select-String -Pattern 'IIS-CHUNK-LIFETIME' |
        ForEach-Object { $_.Line } | Set-Content (Join-Path $evidenceRoot 'instrumentation-markers.txt')

    $events = Get-WinEvent -FilterHashtable @{ LogName='Application'; StartTime=(Get-Date).AddMinutes(-30) } -ErrorAction SilentlyContinue |
        Where-Object { $_.Id -in @(1000,1001) -and $_.Message -match 'w3wp' }
    $events | Select-Object TimeCreated,Id,ProviderName,Message | Format-List |
        Out-File (Join-Path $evidenceRoot 'w3wp-application-events.txt')
    Get-ChildItem $dumps -Filter '*.dmp' -ErrorAction SilentlyContinue |
        Select-Object Name,Length,LastWriteTime |
        Export-Csv -NoTypeInformation (Join-Path $evidenceRoot 'dumps.csv')

    $markerPath = Join-Path $evidenceRoot 'instrumentation-markers.txt'
    [string[]]$markers = @()
    if ($NativeBridgeDiagnosticPath -and (Test-Path $nativePendingLog)) {
        Copy-Item $nativePendingLog (Join-Path $evidenceRoot 'native-pending.log') -Force
    }
    $nativeWriteResultLines = @()
    $nativeSynchronousWriteLines = @()
    $nativePendingLines = @()
    $nativeCompletionLines = @()
    $nativeStaleProbeLines = @()
    $nativeStaleProbeChangedLines = @()
    $nativeStaleProbeUnreadableLines = @()
    $nativeStaleProbeStablePendingLines = @()
    $nativeStaleProbeStablePendingChangedLines = @()
    $nativePendingStackLines = @()
    $nativePendingHeapLines = @()
    $nativePoisonAfterReturnLines = @()
    $nativePoisonImmediateLines = @()
    $nativePoisonStablePendingLines = @()
    $nativePoisonStackLines = @()
    $nativePoisonHeapLines = @()
    $nativeDelayedPoisonLines = @()
    $nativeDelayedPoisonStableLines = @()
    $nativeDelayedPoisonWriteLines = @()
    $nativeCorrelatedCompletions = 0
    $nativeUnmatchedCompletionCount = 0
    $nativeTraceLines = @()
    $nativeDescriptorPoisonedChunks = 0
    $nativeEvidencePath = Join-Path $evidenceRoot 'native-pending.log'
    if (Test-Path $nativeEvidencePath) {
        $nativeTraceLines = @(Get-Content $nativeEvidencePath)
        $nativeWriteResultLines = @($nativeTraceLines | Where-Object { $_ -match 'IIS-NATIVE-PENDING-TRACE event=WRITE_RESULT' })
        $nativeSynchronousWriteLines = @($nativeWriteResultLines | Where-Object { $_ -match 'completionExpected=false' })
        $nativePendingLines = @($nativeTraceLines | Where-Object { $_ -match 'IIS-NATIVE-PENDING-TRACE event=PENDING .*pending=true' })
        $nativeCompletionLines = @($nativeTraceLines | Where-Object { $_ -match 'IIS-NATIVE-PENDING-TRACE event=COMPLETION' })
        $nativeStaleProbeLines = @($nativeTraceLines | Where-Object { $_ -match 'IIS-NATIVE-PENDING-TRACE event=STALE_PROBE' })
        $nativeStaleProbeChangedLines = @($nativeStaleProbeLines | Where-Object { $_ -match 'changed=true' })
        $nativeStaleProbeUnreadableLines = @($nativeStaleProbeLines | Where-Object { $_ -match 'readable=false' })
        $nativeStaleProbeStablePendingLines = @($nativeStaleProbeLines | Where-Object { $_ -match 'callbackNotEnteredBefore=true' -and $_ -match 'callbackNotEnteredAfter=true' })
        $nativeStaleProbeStablePendingChangedLines = @($nativeStaleProbeStablePendingLines | Where-Object { $_ -match 'changed=true' })
        $poisonChunkCounts = @($nativeTraceLines | ForEach-Object { if ($_ -match 'event=DESCRIPTOR_POISON_IMMEDIATE_AFTER_API_RETURN.*poisoned=(\d+)') { [int]$Matches[1] } })
        if ($poisonChunkCounts.Count -gt 0) { $nativeDescriptorPoisonedChunks = ($poisonChunkCounts | Measure-Object -Sum).Sum }
        $nativePoisonImmediateLines = @($nativeTraceLines | Where-Object { $_ -match 'event=DESCRIPTOR_POISON_IMMEDIATE_AFTER_API_RETURN' })
        $nativePoisonAfterReturnLines = $nativePoisonImmediateLines
        $nativePoisonStablePendingLines = @($nativePoisonImmediateLines | Where-Object { $_ -match 'callbackNotEnteredBefore=true' -and $_ -match 'callbackNotEnteredAfter=true' -and $_ -match 'poisoned=(\d+)' -and [int]$Matches[1] -gt 0 })
        $nativePoisonStackLines = @($nativePoisonStablePendingLines | Where-Object { $_ -match 'chunks=(\d+)' -and [int]$Matches[1] -ge 8 -and [int]$Matches[1] -lt 128 })
        $nativePoisonHeapLines = @($nativePoisonStablePendingLines | Where-Object { $_ -match 'chunks=(\d+)' -and [int]$Matches[1] -ge 128 })
        $nativeDelayedPoisonLines = @($nativeTraceLines | Where-Object { $_ -match 'event=DESCRIPTOR_POISON_AFTER_RETURN' })
        $nativeDelayedPoisonStableLines = @($nativeDelayedPoisonLines | Where-Object { $_ -match 'managedReturnObserved=true' -and $_ -match 'pending=true' -and $_ -match 'callbackNotEnteredBefore=true' -and $_ -match 'callbackNotEnteredAfter=true' })
        $nativeDelayedPoisonWriteLines = @($nativeDelayedPoisonStableLines | Where-Object { $_ -match 'writeSucceeded=true' -and $_ -match 'snapshotMatches=true' })
        $nativePendingStackLines = @($nativePendingLines | Where-Object { if ($_ -match 'chunks=(\d+)') { $chunkCount = [int]$Matches[1]; $chunkCount -ge 8 -and $chunkCount -lt 128 } })
        $nativePendingHeapLines = @($nativePendingLines | Where-Object { $_ -match 'chunks=(\d+)' -and [int]$Matches[1] -ge 128 })
        $pendingSequences = @($nativePendingLines | ForEach-Object { if ($_ -match 'sequence=(\d+)') { $Matches[1] } } | Sort-Object -Unique)
        $completionSequences = @($nativeCompletionLines | ForEach-Object { if ($_ -match 'sequence=(\d+)') { $Matches[1] } } | Sort-Object -Unique)
        $nativeCorrelatedCompletions = @($pendingSequences | Where-Object { $completionSequences -contains $_ }).Count
    }
    if ($NativeBridgeDiagnosticPath) {
        if ($nativeWriteResultLines.Count -eq 0) {
            [void]$caseFailures.Add('Native bridge emitted no WriteEntityChunks result records; patched ANCM load is unverified.')
        } else {
            if ($nativePendingLines.Count -eq 0) {
                [void]$caseFailures.Add('No completionExpected=true WriteEntityChunks call was observed; this workload did not establish the pending lifetime condition.')
            }
            if ($nativePendingStackLines.Count -eq 0) {
                [void]$caseFailures.Add('No native pending write with fewer than 128 descriptors was observed for the stackalloc branch.')
            }
            if ($nativePendingHeapLines.Count -eq 0) {
                [void]$caseFailures.Add('No native pending write with at least 128 descriptors was observed for the heap-array branch.')
            }
            $nativeUnmatchedCompletionCount = [Math]::Max(0, $nativePendingLines.Count - $nativeCorrelatedCompletions)
            if ($nativeCorrelatedCompletions -eq 0) {
                [void]$caseFailures.Add('No pending WriteEntityChunks operation could be paired with an AsyncCompletion callback.')
            }
            elseif ($nativeUnmatchedCompletionCount -gt 1) {
                [void]$caseFailures.Add("Only $nativeCorrelatedCompletions of $($nativePendingLines.Count) native pending writes had a matching AsyncCompletion callback; $nativeUnmatchedCompletionCount unmatched pending records exceeds the one-record diagnostic tolerance.")
            }
            elseif ($nativeUnmatchedCompletionCount -gt 0) {
                Say "NATIVE_TRACE_NOTE=$nativeUnmatchedCompletionCount pending record lacked a native completion log; the TTD analyzer will exclude records without a complete native interval."
            }
            if ($DelayedPoisonPendingDescriptors) {
                if ($nativeDelayedPoisonLines.Count -eq 0) {
                    [void]$caseFailures.Add('No delayed descriptor probe was recorded after the managed InvokeOperation return marker.')
                }
                if ($nativeDelayedPoisonStableLines.Count -eq 0) {
                    [void]$caseFailures.Add('No delayed descriptor probe remained pending before and after the probe; no post-return poison window was established.')
                }
                if ($nativeDelayedPoisonWriteLines.Count -eq 0) {
                    Say 'DELAYED_DESCRIPTOR_POISON_NOTE=No snapshot-matching descriptor region was safely mutated after managed return; this is inconclusive for stale-pointer consumption.'
                }
                if (-not (@($poisonCaseResults | Where-Object { $_ -match '^delayed-poison-stack-descriptor=(ALL_Z|PARTIAL_Z|NONE_ORIGINAL_S|NO_POISON_EFFECT)' }).Count)) {
                    [void]$caseFailures.Add('The delayed stack descriptor response had no interpretable result.')
                }
                if (-not (@($poisonCaseResults | Where-Object { $_ -match '^delayed-poison-heap-descriptor=(ALL_Z|PARTIAL_Z|NONE_ORIGINAL_S|NO_POISON_EFFECT)' }).Count)) {
                    [void]$caseFailures.Add('The delayed heap descriptor response had no interpretable result.')
                }
            }
            if ($PoisonPendingDescriptors) {
                if ($nativePoisonStackLines.Count -eq 0) {
                    [void]$caseFailures.Add('No immediate post-WriteEntityChunks descriptor mutation was observed while the stackalloc write remained pending.')
                }
                if ($nativePoisonHeapLines.Count -eq 0) {
                    [void]$caseFailures.Add('No immediate post-WriteEntityChunks descriptor mutation was observed while the heap-array write remained pending.')
                }
                if (-not (@($poisonCaseResults | Where-Object { $_ -match '^poison-stack-descriptor-control=(ALL_Z|PARTIAL_Z|NONE_ORIGINAL_S|NO_POISON_EFFECT)' }).Count)) {
                    [void]$caseFailures.Add('The stackalloc immediate-poison response produced no interpretable result.')
                }
                if (-not (@($poisonCaseResults | Where-Object { $_ -match '^poison-heap-descriptor-control=(ALL_Z|PARTIAL_Z|NONE_ORIGINAL_S|NO_POISON_EFFECT)' }).Count)) {
                    [void]$caseFailures.Add('The heap-array immediate-poison response produced no interpretable result.')
                }
            }
        }
    }

    if (Test-Path $markerPath) { $markers = [IO.File]::ReadAllLines($markerPath) }
    $pending = @($markers | Where-Object { $_ -match 'pending=true' })
    $stack = @($pending | Where-Object { $_ -match 'branch=stack' })
    $heap = @($pending | Where-Object { $_ -match 'branch=heap' })
    $heapCollected = @($heap | Where-Object { $_ -match 'weakAliveAfterGC=False' })
    $stackReturned = @($stack | Where-Object { $_ -match 'methodReturned=True|bytesChangedAfterReturn=True' })
    $stackSmall = @($stack | Where-Object { if ($_ -match 'chunks=(\d+)') { $chunkCount = [int]$Matches[1]; $chunkCount -ge 8 -and $chunkCount -lt 128 } })
    $heapLarge = @($heap | Where-Object { $_ -match 'chunks=(\d+)' -and [int]$Matches[1] -ge 128 })
    $descriptorSizes = @($markers | ForEach-Object { if ($_ -match 'descriptorSize=(\d+)') { [int]$Matches[1] } } | Sort-Object -Unique)
    $dmp = @(Get-ChildItem $dumps -Filter '*.dmp' -ErrorAction SilentlyContinue)
    if (-not $UseStockAssembly) {
        if ($stack.Count -eq 0) { [void]$caseFailures.Add('No pending stack-descriptor samples were observed.') }
        if ($heap.Count -eq 0) { [void]$caseFailures.Add('No pending heap-descriptor samples were observed.') }
        if ($stackSmall.Count -eq 0) { [void]$caseFailures.Add('No pending stack-branch sample below the 128-descriptor threshold was observed.') }
        if ($heapLarge.Count -eq 0) { [void]$caseFailures.Add('No pending heap-branch sample at or above the 128-descriptor threshold was observed.') }
    }
    if ($caseFailures.Count -gt 0) {
        $caseFailures | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'test-case-failures.txt')
    } else {
        'NONE' | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'test-case-failures.txt')
    }

    [ordered]@{
        timestamp = (Get-Date).ToString('o')
        healthCheck = 'PASS'
        hostingModel = 'InProcess'
        runtime = $RuntimeVersion
        assemblyMode = $(if ($UseStockAssembly) { 'stock-unmodified' } else { 'instrumented-diagnostic' })
        loadedAssemblySha256 = $expectedLoadedHash
        pendingWritesObserved = $pending.Count
        nativeBridgeWriteEntityChunksCallsObserved = $nativeWriteResultLines.Count
        nativeBridgeSynchronousWritesObserved = $nativeSynchronousWriteLines.Count
        nativeBridgePendingWritesObserved = $nativePendingLines.Count
        nativeDescriptorPoisonEvents = $nativeTraceLines | Where-Object { $_ -match 'event=DESCRIPTOR_POISON_AFTER_RETURN' } | Measure-Object | Select-Object -ExpandProperty Count
        nativeDescriptorPoisonedChunks = $nativeDescriptorPoisonedChunks
        nativeDescriptorPoisonMutationMode = 'immediate-after-WriteEntityChunks-return-before-managed-return'
        nativeDescriptorPoisonImmediateEvents = $nativePoisonImmediateLines.Count
        nativeDescriptorPoisonStablePending = $nativePoisonStablePendingLines.Count
        nativeDescriptorPoisonStackWrites = $nativePoisonStackLines.Count
        nativeDescriptorPoisonHeapWrites = $nativePoisonHeapLines.Count
        nativeDelayedDescriptorPoisonEvents = $nativeDelayedPoisonLines.Count
        nativeDelayedDescriptorPoisonStablePending = $nativeDelayedPoisonStableLines.Count
        nativeDelayedDescriptorPoisonSuccessfulWrites = $nativeDelayedPoisonWriteLines.Count
        nativePendingStackBranchWrites = $nativePendingStackLines.Count
        nativePendingHeapBranchWrites = $nativePendingHeapLines.Count
        nativeBridgeCompletionCallbacksObserved = $nativeCompletionLines.Count
        nativePendingCompletionPairs = $nativeCorrelatedCompletions
        nativePendingUnmatchedCompletionRecords = $nativeUnmatchedCompletionCount
        nativeDescriptorStaleProbeSamples = $nativeStaleProbeLines.Count
        nativeDescriptorChangedWhilePending = $nativeStaleProbeChangedLines.Count
        nativeDescriptorUnreadableWhilePending = $nativeStaleProbeUnreadableLines.Count
        nativeDescriptorSamplesBracketedByNoCompletion = $nativeStaleProbeStablePendingLines.Count
        nativeDescriptorChangedWhileCompletionNotEntered = $nativeStaleProbeStablePendingChangedLines.Count
        descriptorPoisonEnabled = [bool]$PoisonPendingDescriptors
        delayedDescriptorPoisonEnabled = [bool]$DelayedPoisonPendingDescriptors
        descriptorPoisonResults = @($poisonCaseResults)
        stackPending = $stack.Count
        stackDescriptorsOutOfScopeWhilePending = $stackReturned.Count
        stackSamplesBelow128 = $stackSmall.Count
        heapSamplesAtLeast128 = $heapLarge.Count
        descriptorElementSizes = $descriptorSizes
        pointerReadAfterReturn = $false
        heapPending = $heap.Count
        heapArrayCollectedWhilePending = $heapCollected.Count
        w3wpCrashDumps = $dmp.Count
        w3wpApplicationEvents = @($events).Count
        testCaseFailures = $caseFailures.Count
        diagnosticMarkerFile = 'instrumentation-markers.txt'
        diagnosticMarkerCount = $markers.Count
    } | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'validation-summary.json')

    if ($caseFailures.Count -gt 0) {
        $caseFailures | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'test-case-failures.txt')
        throw "Validation completed with $($caseFailures.Count) test failure(s); see test-case-failures.txt and collected crash/event evidence."
    }

    if ($pending.Count -eq 0 -and -not $UseStockAssembly) { Say 'INCONCLUSIVE: no completionExpected=true writes were observed.' }
    if ($heapCollected.Count -gt 0) { Say 'OBSERVED: heap descriptor array WeakReference was dead after forced GC in the pending diagnostic window.' }
    if ($stackReturned.Count -gt 0) { Say 'OBSERVED: stack descriptor lifetime ended when InvokeOperation returned while completion was still pending; no stale pointer read was performed.' }
}
catch {
    $caught = $_
    $hresultUnsigned = ([long]$caught.Exception.HResult -band 4294967295)
    [ordered]@{
        stage = $stage
        message = $caught.Exception.Message
        exceptionType = $caught.Exception.GetType().FullName
        hresult = ('0x{0:X8}' -f $hresultUnsigned)
        scriptStackTrace = $caught.ScriptStackTrace
        position = $caught.InvocationInfo.PositionMessage
        exception = $caught.Exception.ToString()
    } | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'harness-exception-details.json')
    Say "FAIL_STAGE=$stage TYPE=$($caught.Exception.GetType().FullName) HRESULT=0x$('{0:X8}' -f $hresultUnsigned) MESSAGE=$($caught.Exception.Message)"
    if (Test-Path -LiteralPath $logs) {
        Get-ChildItem -LiteralPath $logs -Filter 'stdout*.log' -File -ErrorAction SilentlyContinue | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $evidenceRoot ('failure-' + $_.Name)) -Force
        }
    }
    if ($ttdProcess) {
        $ttdStdout = Join-Path $evidenceRoot 'ttd-recorder.out.txt'
        $ttdStderr = Join-Path $evidenceRoot 'ttd-recorder.err.txt'
    }
    throw
}
finally {
    if (Test-Path $poisonMarkerPath) { Remove-Item $poisonMarkerPath -Force -ErrorAction SilentlyContinue }
    $controlledMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-controlled-descriptor-pointer-probe'
    if (Test-Path $controlledMarkerPath) { Remove-Item $controlledMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $delayedPoisonMarkerPath) { Remove-Item $delayedPoisonMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $readProbeMarkerPath) { Remove-Item $readProbeMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $forceGcMarkerPath) { Remove-Item $forceGcMarkerPath -Force -ErrorAction SilentlyContinue }
    $postReturnStackPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors'
    if (Test-Path $postReturnStackPoisonMarkerPath) { Remove-Item $postReturnStackPoisonMarkerPath -Force -ErrorAction SilentlyContinue }
    # Terminate only the worker PID returned by this private loopback test app
    # before asking IIS to stop the pool; a stale-pointer regression may leave it
    # blocked, and Stop-WebAppPool can otherwise wait indefinitely for that worker.
    if ($workerPid) {
        $worker = Get-Process -Id $workerPid -ErrorAction SilentlyContinue
        if ($worker) {
            Stop-Process -Id $workerPid -Force -ErrorAction SilentlyContinue
            try { Wait-Process -Id $workerPid -Timeout 20 -ErrorAction SilentlyContinue } catch {}
        }
    }
    if ($siteCreated) { Stop-Website -Name $siteName -ErrorAction SilentlyContinue; Remove-Website -Name $siteName -ErrorAction SilentlyContinue }
    if ($poolCreated) { Stop-WebAppPool -Name $poolName -ErrorAction SilentlyContinue }
    if ($ttdProcess) {
        if (-not $ttdProcess.WaitForExit(180000)) {
            Stop-Process -Id $ttdProcess.Id -Force -ErrorAction SilentlyContinue
            throw 'TTD recorder did not finalize after the IIS worker exited.'
        }
        "exitCode=$($ttdProcess.ExitCode)" | Set-Content (Join-Path $evidenceRoot 'ttd-recorder-exit.txt')
        if ($TtdTracePath -and (Test-Path $TtdTracePath)) {
            Copy-Item $TtdTracePath (Join-Path $evidenceRoot 'iis-worker.ttd.run') -Force
            Say "TTD trace finalized; bytes=$((Get-Item $TtdTracePath).Length)"
        } else {
            throw 'TTD recorder exited without producing a trace file.'
        }
    }
    if ($poolCreated) { Remove-WebAppPool -Name $poolName -ErrorAction SilentlyContinue }

    if ($nativeBridgeReplaced -and (Test-Path $nativeBridgeBackup) -and $nativeBridgeDestination) {
        & iisreset.exe /stop | Out-File (Join-Path $evidenceRoot 'iisreset-native-restore-stop.txt')
        if ($LASTEXITCODE -ne 0) { throw 'iisreset /stop failed before restoring original native bridge.' }
        Copy-Item $nativeBridgeBackup $nativeBridgeDestination -Force
        $restoredNativeHash = (Get-FileSha256 $nativeBridgeDestination)
        $expectedNativeHash = (Get-FileSha256 $nativeBridgeBackup)
        if ($restoredNativeHash -ne $expectedNativeHash) { throw 'Original native bridge restore hash mismatch.' }
        & iisreset.exe /start | Out-File (Join-Path $evidenceRoot 'iisreset-native-restore-start.txt')
        if ($LASTEXITCODE -ne 0) { throw 'iisreset /start failed after restoring original native bridge.' }
        Say 'Restored original aspnetcorev2_inprocess.dll.'
    }
    if ($NativeBridgeDiagnosticPath -and (Test-Path $nativePendingLog)) {
        Remove-Item $nativePendingLog -Force -ErrorAction SilentlyContinue
        Remove-Item $nativeTraceDirectory -Force -ErrorAction SilentlyContinue
    }

    if ($runtimeAssemblyReplaced -and (Test-Path $runtimeAssemblyBackup)) {
        $restoredSuccessfully = $false
        for ($attempt = 1; $attempt -le 10; $attempt++) {
            try {
                Copy-Item $runtimeAssemblyBackup $runtimeAssemblyPath -Force -ErrorAction Stop
                $restoredSuccessfully = $true
                break
            } catch {
                Start-Sleep -Seconds 2
            }
        }
        if (-not $restoredSuccessfully) {
            throw "Original IIS assembly remained locked after stopping test worker PID $workerPid; original backup is preserved at $runtimeAssemblyBackup."
        }
        if (Test-Path $runtimePdbBackup) {
            Copy-Item $runtimePdbBackup $runtimePdbPath -Force
        } elseif ($runtimePdbPath -and (Test-Path $runtimePdbPath)) {
            Remove-Item $runtimePdbPath -Force
        }
        $restored = (Get-FileSha256 $runtimeAssemblyPath)
        $expected = (Get-FileSha256 $runtimeAssemblyBackup)
        if ($restored -ne $expected) { throw 'Original IIS server assembly restore hash mismatch.' }
        Say 'Restored original Microsoft.AspNetCore.Server.IIS.dll.'
    }

    if ($werChanged) {
        if (Test-Path $werBackup) {
            Remove-Item $werKey -Recurse -Force -ErrorAction SilentlyContinue
            reg.exe import $werBackup | Out-File (Join-Path $evidenceRoot 'wer-restore.txt')
        } else {
            Remove-Item $werKey -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}