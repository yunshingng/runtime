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
    [string]$TtdExecutablePath = '',
    [string]$TtdTracePath = '',
    [switch]$FiberStaleDescriptorProbe,
    [switch]$DirectStackTtdProbe,
    [switch]$DirectHeapTtdProbe,
    [ValidatePattern('^[a-z0-9-]+$')][string]$EvidenceName = 'instrumented'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:OS -ne 'Windows_NT') { throw 'Windows is required.' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator rights required.' }
Import-Module WebAdministration -ErrorAction Stop

function Say([string]$Message) { Write-Host "[IIS-LIFETIME-RUNNER] $Message" }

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
$fiberProbeMarkerPath = Join-Path $nativeTraceDirectory 'enable-fiber-stale-descriptor-probe'
$nativePendingLog = Join-Path $nativeTraceDirectory 'iis-native-pending.log'
$poisonMarkerPath = Join-Path $nativeTraceDirectory 'enable-descriptor-poison'
$delayedPoisonMarkerPath = Join-Path $nativeTraceDirectory 'enable-delayed-descriptor-poison'
$readProbeMarkerPath = Join-Path $nativeTraceDirectory 'enable-readonly-descriptor-probe'
$forceGcMarkerPath = Join-Path $nativeTraceDirectory 'enable-force-descriptor-gc'
$heapPoisonMarkerPath = Join-Path $nativeTraceDirectory 'enable-poison-heap-descriptors'
$workerPid = $null
$ttdProcess = $null
$caseFailures = [System.Collections.Generic.List[string]]::new()
$directStackPoisonAppliedCount = 0
$directHeapPoisonAppliedCount = 0
$directHeapPoisonSkippedCount = 0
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
if ($PostReturnStackDescriptorPoison -and ($UseStockAssembly -or $DelayedPoisonPendingDescriptors -or $PoisonPendingDescriptors -or $TtdTracePath)) {
    throw 'Post-return stack descriptor poison mode requires managed instrumentation and must run without the TTD recorder.'
}
if ($FiberStaleDescriptorProbe -and ($UseStockAssembly -or $NativeBridgeDiagnosticPath -or $PoisonPendingDescriptors -or $DelayedPoisonPendingDescriptors -or $PostReturnStackDescriptorPoison)) {
    throw 'Fiber stale-descriptor probe requires the managed diagnostic assembly, installed ANCM, and no TTD or other poison mode.'
}
if ($DirectStackTtdProbe -and (-not $TtdTracePath -or $UseStockAssembly -or $FiberStaleDescriptorProbe -or $NativeBridgeDiagnosticPath -or $PoisonPendingDescriptors -or $DelayedPoisonPendingDescriptors -or $PostReturnStackDescriptorPoison -or $DirectHeapTtdProbe)) {
    throw 'Direct stack TTD probe requires the instrumented managed assembly, TTD recording, installed original ANCM, and no Fiber/poison mode.'
}
if ($DirectHeapTtdProbe -and (-not $TtdTracePath -or $UseStockAssembly -or $FiberStaleDescriptorProbe -or $NativeBridgeDiagnosticPath -or $PoisonPendingDescriptors -or $DelayedPoisonPendingDescriptors -or $PostReturnStackDescriptorPoison -or $DirectStackTtdProbe)) {
    throw 'Direct heap TTD probe requires the instrumented managed assembly, TTD recording, installed original ANCM, and no other poison mode.'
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
        $originalNativeHash = (Get-FileHash $nativeBridgeDestination -Algorithm SHA256).Hash
        Remove-Item $nativePendingLog -Force -ErrorAction SilentlyContinue
        & iisreset.exe /stop | Out-File (Join-Path $evidenceRoot 'iisreset-native-stop.txt')
        if ($LASTEXITCODE -ne 0) { throw 'iisreset /stop failed before native bridge replacement.' }
        Copy-Item $NativeBridgeDiagnosticPath $nativeBridgeDestination -Force
        $nativeBridgeHash = (Get-FileHash $nativeBridgeDestination -Algorithm SHA256).Hash
        if ($nativeBridgeHash -ne (Get-FileHash $NativeBridgeDiagnosticPath -Algorithm SHA256).Hash) { throw 'Diagnostic native bridge copy hash mismatch.' }
        [ordered]@{ originalSha256 = $originalNativeHash; diagnosticSha256 = $nativeBridgeHash; path = $nativeBridgeDestination } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'native-bridge-install.json')
        & iisreset.exe /start | Out-File (Join-Path $evidenceRoot 'iisreset-native-start.txt')
        if ($LASTEXITCODE -ne 0) { throw 'iisreset /start failed after native bridge replacement.' }
    }

    $stage = 'select-runtime-assembly'
    Say "STAGE=$stage"
    $runtimeAssemblyPath = Join-Path $shared 'Microsoft.AspNetCore.Server.IIS.dll'
    $runtimePdbPath = Join-Path $shared 'Microsoft.AspNetCore.Server.IIS.pdb'
    if (-not (Test-Path $runtimeAssemblyPath)) { throw "IIS shared assembly not found: $runtimeAssemblyPath" }

    $originalAssemblyHash = (Get-FileHash $runtimeAssemblyPath -Algorithm SHA256).Hash
    $expectedLoadedHash = $originalAssemblyHash
    $instrumentedHash = $null
    if (-not $UseStockAssembly) {
        $instrumented = [string]$manifest.assemblySource
        if (-not (Test-Path $instrumented)) { throw "Instrumented assembly not found: $instrumented" }
        $instrumentedHash = (Get-FileHash $instrumented -Algorithm SHA256).Hash
        if ($instrumentedHash -ne $manifest.assemblySha256) { throw 'Instrumented assembly SHA-256 does not match build manifest.' }

        Copy-Item $runtimeAssemblyPath $runtimeAssemblyBackup -Force
        if (Test-Path $runtimePdbPath) { Copy-Item $runtimePdbPath $runtimePdbBackup -Force }
        $runtimeAssemblyReplaced = $true
        Copy-Item $instrumented $runtimeAssemblyPath -Force
        if ($manifest.pdbSource -and (Test-Path $manifest.pdbSource)) { Copy-Item $manifest.pdbSource $runtimePdbPath -Force }
        $expectedLoadedHash = $instrumentedHash
        $installedHash = (Get-FileHash $runtimeAssemblyPath -Algorithm SHA256).Hash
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

    if (-not $env:IIS_GUARD_PROBE_DLL -or -not (Test-Path -LiteralPath $env:IIS_GUARD_PROBE_DLL)) {
        throw 'Native IIS guard-probe DLL is missing; refusing to run the PAGE_GUARD validation without the native VEH.'
    }
    $guardProbeDestination = Join-Path $publish 'IisGuardProbe.dll'
    Copy-Item -LiteralPath $env:IIS_GUARD_PROBE_DLL -Destination $guardProbeDestination -Force
    $guardProbeHash = (Get-FileHash -LiteralPath $guardProbeDestination -Algorithm SHA256).Hash
    if ($env:IIS_GUARD_PROBE_SHA256 -and $guardProbeHash -ne $env:IIS_GUARD_PROBE_SHA256) {
        throw 'Native IIS guard-probe DLL SHA-256 mismatch after publishing.'
    }
    [ordered]@{ path=$guardProbeDestination; sha256=$guardProbeHash; nativeVeh=$true } |
        ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'native-guard-probe.json')
    Say "NATIVE_GUARD_PROBE_COPIED=$guardProbeDestination SHA256=$guardProbeHash"
if ($FiberStaleDescriptorProbe) {
    if (-not $env:IIS_FIBER_PROBE_DLL -or -not (Test-Path -LiteralPath $env:IIS_FIBER_PROBE_DLL)) {
        throw 'Native Fiber stale-descriptor probe DLL is missing.'
    }
    $fiberProbeDestination = Join-Path $publish 'IisFiberProbe.dll'
    Copy-Item -LiteralPath $env:IIS_FIBER_PROBE_DLL -Destination $fiberProbeDestination -Force
    $fiberProbeHash = (Get-FileHash -LiteralPath $fiberProbeDestination -Algorithm SHA256).Hash
    if ($env:IIS_FIBER_PROBE_SHA256 -and $fiberProbeHash -ne $env:IIS_FIBER_PROBE_SHA256) {
        throw 'Native Fiber probe DLL SHA-256 mismatch after publishing.'
    }
    [ordered]@{ path=$fiberProbeDestination; sha256=$fiberProbeHash; nativeFiberStackReclaim=$true } |
        ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'native-fiber-probe.json')
    Say "NATIVE_FIBER_PROBE_COPIED=$fiberProbeDestination SHA256=$fiberProbeHash"
}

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
    if ($FiberStaleDescriptorProbe) {
        New-Item -ItemType Directory -Force -Path $nativeTraceDirectory | Out-Null
        $fiberMarkerGrant = 'IIS AppPool\' + $poolName + ':(OI)(CI)RX'
        & icacls.exe $nativeTraceDirectory /grant $fiberMarkerGrant | Out-File (Join-Path $evidenceRoot 'fiber-marker-acl.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Could not grant the application pool read access to the Fiber probe marker.' }
        'Use the original installed ANCM export with descriptors from a disposable Fiber stack.' |
            Set-Content -Encoding UTF8 $fiberProbeMarkerPath
        if (-not (Test-Path -LiteralPath $fiberProbeMarkerPath)) { throw 'Fiber probe marker was not created.' }
        Say 'FIBER_STALE_DESCRIPTOR_PROBE=ARMED'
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
        $ttdArgs = @('-noUI','-accepteula','-ring','-maxFile','2048','-attach',"$workerPid",'-out',$TtdTracePath)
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
        Say "Starting response-integrity case $Name"
        $clientScript = Join-Path $LabRoot 'scripts\response-integrity.py'
        $out = Join-Path $evidenceRoot "$Name-integrity.txt"
        $err = Join-Path $evidenceRoot "$Name-integrity.err.txt"
        $integrityArgs = @()
        if ($python.Name -eq 'py.exe') { $integrityArgs += '-3' }
        $integrityArgs += @($clientScript,'--url',"$baseUrl$Path",'--mode',$Mode,
            '--clients',"$Clients",'--delay-ms','5','--receive-buffer','32768')
        if ($Mode -eq 'stream' -or $Mode -eq 'buffered-stream' -or $Mode -eq 'structure-poison-stream') {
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
        Start-Sleep -Seconds 2
        if ($client.HasExited) { throw "$Name response client exited early: $(Get-Content $err -Raw)" }

        if (-not $DelayedPoisonPendingDescriptors -and -not $DirectStackTtdProbe -and -not $DirectHeapTtdProbe -and $Name -notlike 'post-return-*') {
            # For the focused post-return lifetime matrix, keep only the target HTTP request
            # active so every captured descriptor sequence maps unambiguously to that response.
            # The force-descriptor-GC marker still collects after each pending operation.
            # Other diagnostic cases retain the separate allocation-pressure endpoint.
            $gcSeconds = if ($PoisonPendingDescriptors -or $TtdTracePath) { 3 } else { 20 }
            $gcArgs = @()
            if ($python.Name -eq 'py.exe') { $gcArgs += '-3' }
            $gcArgs += @($gc,'--url',"$baseUrl/gc-pressure?seconds=$gcSeconds")
            & $python.Source @gcArgs 2>&1 | Tee-Object -FilePath (Join-Path $evidenceRoot "$Name-gc-pressure.txt")
            if ($LASTEXITCODE -ne 0) { Write-Warning "$Name GC pressure client returned $LASTEXITCODE" }
        }

        $integrityTimeout = if ($TtdTracePath) { 600000 } else { 120000 }
        if (-not $client.WaitForExit($integrityTimeout)) {
            Stop-Process -Id $client.Id -Force -ErrorAction SilentlyContinue
            throw "$Name response integrity client timed out."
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
        foreach ($markerLine in @($integrityOutput -split '\r?\n' | Where-Object {
            $_ -match '^(RESULT=|DESCRIPTOR_STRUCTURE_POISON_EFFECT=|DESCRIPTOR_POISON_EFFECT=|bytes=|receivedBytes=)'
        })) {
            Write-Host "RESPONSE_MARKER[$Name] $markerLine"
        }
        # The managed instrumentation records whether the original expired
        # HTTP_DATA_CHUNK fields actually matched the snapshot and were replaced.
        # Surface those records so NONE_ORIGINAL_S cannot be mistaken for a
        # failed/no-op poison setup.
        $managedMarkerFiles = @(Get-ChildItem -LiteralPath $evidenceRoot -Filter 'captured-stdout*.log' -File -ErrorAction SilentlyContinue)
        foreach ($markerFile in $managedMarkerFiles) {
            $managedMarkers = @(Select-String -LiteralPath $markerFile.FullName -Pattern 'IIS-POST-RETURN-STACK-DESCRIPTOR-(REPLACED|REPLACE-SKIPPED)-INLINE' -ErrorAction SilentlyContinue)
            foreach ($managedMarker in ($managedMarkers | Select-Object -Last 50)) {
                Write-Host "MANAGED_POISON_MARKER[$Name] $($managedMarker.Line)"
            }
        }
        "processExitCode=$($client.ExitCode); resultMarker=$([bool]($integrityOutput -match '(?m)^RESULT=PASS\b'))" |
            Set-Content (Join-Path $evidenceRoot "$Name-integrity-exit.txt")
        if ($integrityOutput -notmatch '(?m)^RESULT=PASS\b' -or $integrityOutput -match '(?m)^RESULT=FAIL') {
            throw "Response integrity test failed: $Name. $integrityOutput $integrityError"
        }
        if ($Name -eq 'ttd-stack-post-return-descriptor-poison' -and $Mode -ne 'structure-poison-stream') {
            [void]$poisonCaseResults.Add('ttd-stack-post-return-descriptor-poison=NO_CORRUPTION')
        }
        if ($Mode -eq 'poison-segments') {
            $poisonEffectMatch = [regex]::Match($integrityOutput,'(?m)^DESCRIPTOR_POISON_EFFECT=(ALL_Z|PARTIAL_Z|NONE_ORIGINAL_S)\b')
            if (-not $poisonEffectMatch.Success) {
                throw "Poison response client did not report a descriptor effect: $integrityOutput"
            }
            [void]$poisonCaseResults.Add("$Name=$($poisonEffectMatch.Groups[1].Value)")
        } elseif ($Mode -eq 'structure-poison-segments' -or $Mode -eq 'structure-poison-stream') {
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
                } else {
                    [void]$caseFailures.Add("Post-return descriptor poison had no interpretable response corruption: $poisonOutput $($_.Exception.Message)")
                    Write-Warning $caseFailures[$caseFailures.Count - 1]
                }
            } elseif ($Mode -in @('poison-segments','structure-poison-segments','structure-poison-stream')) {
                [void]$poisonCaseResults.Add("$Name=NO_POISON_EFFECT ($($_.Exception.Message))")
                Write-Warning "Controlled poison did not produce the marker pattern: $failure"
            } else {
                [void]$caseFailures.Add($failure)
                Write-Warning $failure
            }
        }
    }

    if ($DirectStackTtdProbe) {
        $stage = 'direct-production-stackalloc-post-return-poison-112-chunk-ttd-probe'
        Say "STAGE=$stage"

        # This is the exact production stackalloc pointer captured by the managed
        # instrumenter. The marker activates a one-shot pBuffer rewrite in
        # AsyncIOOperation.Invoke immediately after InvokeOperation returns pending.
        # No Fiber copy or alternate native descriptor array is used.
        New-Item -ItemType Directory -Force -Path $nativeTraceDirectory | Out-Null
        $directStackPoisonMarkerPath = Join-Path $nativeTraceDirectory 'enable-poison-stack-descriptors'
        $directStackPoisonGrant = 'IIS AppPool\' + $poolName + ':(OI)(CI)RX'
        & icacls.exe $nativeTraceDirectory /grant $directStackPoisonGrant |
            Out-File (Join-Path $evidenceRoot 'direct-stack-poison-marker-acl.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Could not grant the app pool read access to the direct stack-poison marker.' }
        if (Test-Path -LiteralPath $directStackPoisonMarkerPath) {
            Remove-Item -LiteralPath $directStackPoisonMarkerPath -Force
        }
        'Rewrite the original production stackalloc HTTP_DATA_CHUNK pBuffer fields after InvokeOperation returns.' |
            Set-Content -LiteralPath $directStackPoisonMarkerPath -Encoding UTF8
        if (-not (Test-Path -LiteralPath $directStackPoisonMarkerPath)) {
            throw 'Direct production stack-poison marker was not created.'
        }

        try {
            Run-IntegrityCase 'direct-production-stackalloc-post-return-poison-112-chunks' '/stream-segments?segments=19&segmentSize=458752' 'structure-poison-segments' 1 65536 128 19 458752
        } finally {
            Remove-Item -LiteralPath $directStackPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }

        # A response consisting only of S is a meaningful negative only when the
        # exact production descriptor rewrite was logged. Otherwise the test is
        # inconclusive (e.g. the callback won the race or the marker was unreadable).
        Start-Sleep -Seconds 2
        $directStackLogFiles = @(Get-ChildItem -LiteralPath $logs -Filter 'stdout*.log' -File -ErrorAction SilentlyContinue)
        $directStackLogText = ($directStackLogFiles | ForEach-Object {
            Get-Content -LiteralPath $_.FullName -Raw -ErrorAction SilentlyContinue
        }) -join "`n"
        $directStackPoisonAppliedCount = [regex]::Matches(
            $directStackLogText,
            'IIS-POST-RETURN-STACK-DESCRIPTOR-REPLACED-INLINE'
        ).Count
        $directStackPoisonSkippedCount = [regex]::Matches(
            $directStackLogText,
            'IIS-POST-RETURN-STACK-DESCRIPTOR-REPLACE-SKIPPED-INLINE'
        ).Count
        Say "DIRECT_PRODUCTION_STACK_POISON_APPLIED=$directStackPoisonAppliedCount SKIPPED=$directStackPoisonSkippedCount"
        if ($directStackPoisonAppliedCount -lt 1) {
            throw 'No confirmed overwrite of the exact production stackalloc descriptor array occurred; stale-descriptor consumption result is inconclusive.'
        }
    } elseif ($DirectHeapTtdProbe) {
        $stage = 'direct-production-heap-fixed-scope-post-return-poison-force-gc-224-chunks-ttd-probe'
        Say "STAGE=$stage"

        New-Item -ItemType Directory -Force -Path $nativeTraceDirectory | Out-Null
        $heapPoisonGrant = 'IIS AppPool\' + $poolName + ':(OI)(CI)RX'
        & icacls.exe $nativeTraceDirectory /grant $heapPoisonGrant |
            Out-File (Join-Path $evidenceRoot 'direct-heap-poison-marker-acl.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Could not grant the app pool read access to heap diagnostic markers.' }

        foreach ($marker in @($heapPoisonMarkerPath,$forceGcMarkerPath)) {
            if (Test-Path -LiteralPath $marker) { Remove-Item -LiteralPath $marker -Force }
        }
        'Replace pBuffer pointers in the original heap HTTP_DATA_CHUNK array after fixed() exits.' |
            Set-Content -LiteralPath $heapPoisonMarkerPath -Encoding UTF8
        'Force compacting GC immediately after InvokeOperation returns pending.' |
            Set-Content -LiteralPath $forceGcMarkerPath -Encoding UTF8

        try {
            # Pipe emits 224 non-empty chunks from 225 logical segments; this selects
            # the >=128 heap descriptor path using one response write.
            Run-IntegrityCase 'direct-production-heap-descriptor-poison-224-chunks' '/stream-segments?segments=225&segmentSize=4096&batchSegments=225' 'structure-poison-segments' 1 65536 128 225 4096
        } finally {
            Remove-Item -LiteralPath $heapPoisonMarkerPath -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $forceGcMarkerPath -Force -ErrorAction SilentlyContinue
        }

        Start-Sleep -Seconds 2
        $heapLogFiles = @(Get-ChildItem -LiteralPath $logs -Filter 'stdout*.log' -File -ErrorAction SilentlyContinue)
        $heapLogText = ($heapLogFiles | ForEach-Object {
            Get-Content -LiteralPath $_.FullName -Raw -ErrorAction SilentlyContinue
        }) -join "`n"
        $directHeapPoisonAppliedCount = [regex]::Matches($heapLogText,'IIS-POST-RETURN-HEAP-DESCRIPTOR-REPLACED').Count
        $directHeapPoisonSkippedCount = [regex]::Matches($heapLogText,'IIS-POST-RETURN-HEAP-DESCRIPTOR-REPLACE-SKIPPED').Count
                $heapObserverLines = @([regex]::Matches($heapLogText,'(?m)^\[IIS-CHUNK-LIFETIME-OBSERVER\].*
        Say "STAGE=$stage"
        Run-IntegrityCase 'fiber-stack-reclaim-descriptor-probe' '/stream-segments?segments=19&segmentSize=458752' 'structure-poison-segments' 1 65536 128 19 458752
    } elseif ($UseStockAssembly) {
        # The Pipe sequence exposes separate stack/heap descriptor counts; assert
        # threshold classes rather than brittle exact counts.
        if ($PoisonPendingDescriptors) {
            Run-IntegrityCase 'structure-poison-stack-descriptor-control' '/stream-segments?segments=19&segmentSize=1048576' 'structure-poison-segments' 1 65536 128 19 1048576
            Run-IntegrityCase 'structure-poison-heap-descriptor-control' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
        } else {
            Run-IntegrityCase 'stock-stack-integrity' '/stream-segments?segments=19&segmentSize=1048576' 'segments' 4 65536 128 19 1048576
            Run-IntegrityCase 'stock-heap-integrity' '/stream-segments?segments=243&segmentSize=65536' 'segments' 4 65536 128 243 65536
            if (-not $NativeBridgeDiagnosticPath) {
                # Buffered controls belong only to the uninstrumented baseline. Including
                # them in the native trace run could contaminate pending-write counts.
                Run-IntegrityCase 'stock-buffered-stack-control' '/stream-segments?buffered=1&segments=19&segmentSize=1048576' 'segments' 4 65536 128 19 1048576
                Run-IntegrityCase 'stock-buffered-heap-control' '/stream-segments?buffered=1&segments=243&segmentSize=65536' 'segments' 4 65536 128 243 65536
            }
        }
    } elseif ($DelayedPoisonPendingDescriptors) {
        # Instrumented managed observer supplies an exact InvokeOperation-return marker.
        # The native worker mutates only if the post-return descriptor bytes still match
        # the captured snapshot, avoiding writes into unrelated reused stack/heap objects.
        Run-IntegrityCase 'delayed-structure-poison-stack-descriptor' '/stream-segments?segments=19&segmentSize=1048576' 'structure-poison-segments' 1 65536 128 19 1048576
        Run-IntegrityCase 'delayed-structure-poison-heap-descriptor' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
    } elseif ($PostReturnStackDescriptorPoison) {
        # Runtime behavior proof independent of TTD: compare a clean response to one
        # whose stack descriptors are cleared after InvokeOperation returns.
        $stage = 'post-return-poison-baseline'
        Say "STAGE=$stage"
        Run-IntegrityCase 'post-return-stack-baseline' '/stream?size=65536&iterations=304' 'stream' 1 65536 304
        # Use dedicated descriptor pages so the exact pointer passed to IIS remains mapped
        # while PAGE_GUARD captures any native read after the managed InvokeOperation return.
        $stackGuardMarkerPath = Join-Path $nativeTraceDirectory 'enable-guard-page-descriptors'
        $heapGuardMarkerPath = Join-Path $nativeTraceDirectory 'enable-guard-page-heap-descriptors'
        $guardPoisonMarkerPath = Join-Path $publish 'enable-guard-page-descriptor-poison'
        New-Item -ItemType Directory -Force -Path $nativeTraceDirectory | Out-Null
        $guardMarkerReadGrant = 'IIS AppPool\' + $poolName + ':(OI)(CI)RX'
        & icacls.exe $nativeTraceDirectory /grant $guardMarkerReadGrant | Out-File (Join-Path $evidenceRoot 'guard-marker-acl.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Could not grant the IIS app pool read access to guard-page marker files.' }

        try {
            'Use a dedicated guarded descriptor backing for the stack branch.' | Set-Content -Encoding UTF8 $stackGuardMarkerPath
            if (-not (Test-Path -LiteralPath $stackGuardMarkerPath)) { throw "Stack guard marker was not created: $stackGuardMarkerPath" }
            $stage = 'post-return-stack-guard-control'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-stack-guard-control' '/stream?size=65536&iterations=304' 'stream' 1 65536 304

            'Replace returned descriptors with safe Z-backed descriptors after managed return.' | Set-Content -Encoding UTF8 $guardPoisonMarkerPath
            if (-not (Test-Path -LiteralPath $guardPoisonMarkerPath)) { throw "Descriptor poison marker was not created: $guardPoisonMarkerPath" }
            $stage = 'post-return-stack-guard-poison'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-stack-guard-poison' '/stream?size=65536&iterations=304' 'structure-poison-stream' 1 65536 304
        } finally {
            Remove-Item $stackGuardMarkerPath,$guardPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }

        $stage = 'post-return-heap-natural-control'
        Say "STAGE=$stage"
        Run-IntegrityCase 'post-return-heap-natural-control' '/stream-segments?segments=243&segmentSize=65536' 'segments' 1 65536 128 243 65536

        try {
            'Use a dedicated guarded descriptor backing for the heap branch.' | Set-Content -Encoding UTF8 $heapGuardMarkerPath
            if (-not (Test-Path -LiteralPath $heapGuardMarkerPath)) { throw "Heap guard marker was not created: $heapGuardMarkerPath" }
            $stage = 'post-return-heap-guard-control'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-heap-guard-control' '/stream-segments?segments=243&segmentSize=65536' 'segments' 1 65536 128 243 65536

            'Replace returned descriptors with safe Z-backed descriptors after managed return.' | Set-Content -Encoding UTF8 $guardPoisonMarkerPath
            $stage = 'post-return-heap-guard-poison'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-heap-guard-poison' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
        } finally {
            Remove-Item $heapGuardMarkerPath,$guardPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }

        # Exercise the separate WebSocketWriteOperation -> HttpWebsocketsWriteBytes native path.
        # It shares AsyncWriteOperationBase, so the same exact descriptor-page VEH guard applies.
        $stage = 'post-return-websocket-native-guard'
        Say "STAGE=$stage"
        $wsClient = Join-Path $LabRoot 'scripts\websocket-slow-client.py'
        $wsOut = Join-Path $evidenceRoot 'post-return-websocket-integrity.txt'
        $wsErr = Join-Path $evidenceRoot 'post-return-websocket-integrity.err.txt'
        $wsArgs = @()
        if ($python.Name -eq 'py.exe') { $wsArgs += '-3' }
        $wsArgs += @($wsClient,'--url',"$($baseUrl -replace '^http','ws')/websocket-stream?size=16777216&iterations=4",'--delay-ms','5','--receive-buffer','32768')
        $wsProcess = Start-Process -FilePath $python.Source -ArgumentList $wsArgs -PassThru -NoNewWindow -RedirectStandardOutput $wsOut -RedirectStandardError $wsErr
        if (-not $wsProcess.WaitForExit(240000)) {
            Stop-Process -Id $wsProcess.Id -Force -ErrorAction SilentlyContinue
            throw 'WebSocket slow-reader validation timed out.'
        }
        $wsOutput = if (Test-Path $wsOut) { Get-Content -Raw $wsOut } else { '' }
        $wsError = if (Test-Path $wsErr) { Get-Content -Raw $wsErr } else { '' }
        if ($wsProcess.ExitCode -ne 0 -or $wsOutput -notmatch '(?m)^WEBSOCKET_RESULT=PASS\b') {
            throw "WebSocket native-path validation failed: $wsOutput $wsError"
        }
        Write-Host "WEBSOCKET_NATIVE_PATH=$wsOutput"
    } elseif ($TtdTracePath) {
        # Establish a clean response baseline against the stock ANCM before poisoning.
        $stage = 'run-stack-baseline'
        Say "STAGE=$stage"
        Run-IntegrityCase 'ttd-stack-baseline-batched-112-chunks' '/stream-segments?segments=21&segmentSize=458752&batchSegments=7' 'segments' 1 65536 128 21 458752
        # Clear only expired stack descriptor bytes after InvokeOperation has returned.
        $postReturnStackPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors'
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $postReturnStackPoisonMarkerPath) | Out-Null
    foreach ($guardMarker in @((Join-Path $nativeTraceDirectory 'enable-guard-page-descriptors'),(Join-Path $nativeTraceDirectory 'enable-guard-page-heap-descriptors'))) {
        if (Test-Path $guardMarker) { Remove-Item $guardMarker -Force -ErrorAction SilentlyContinue }
    }
        'Replace expired stack descriptor pBuffer fields with the pinned Z payload after managed return.' | Set-Content -Encoding UTF8 $postReturnStackPoisonMarkerPath
        try {
            $stage = 'run-post-return-stack-poison-112-chunks'
            Say "STAGE=$stage"
            Run-IntegrityCase 'ttd-stack-post-return-descriptor-poison-batched-112-chunks' '/stream-segments?segments=21&segmentSize=458752&batchSegments=7' 'structure-poison-segments' 1 65536 128 21 458752
        } finally {
            Remove-Item $postReturnStackPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }
        # Compare the heap descriptor path without intentional mutation.
        $stage = 'run-heap-natural-control'
        Say "STAGE=$stage"
        Run-IntegrityCase 'ttd-heap-natural-request' '/stream-segments?segments=243&segmentSize=65536' 'segments' 1 65536 128 243 65536

        # Poison the ORIGINAL managed descriptor array immediately after fixed() exits.
        $heapPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-heap-descriptors'
        'Overwrite original heap descriptors after fixed() scope exit.' | Set-Content -Encoding UTF8 $heapPoisonMarkerPath
        try {
            $stage = 'run-heap-post-fixed-poison'
            Say "STAGE=$stage"
            Run-IntegrityCase 'ttd-heap-post-fixed-poison' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
        } finally {
            Remove-Item $heapPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }

        # Exercise WebSocketWriteOperation -> HttpWebsocketsWriteBytes while TTD records
        # the original stack/array descriptor addresses (no guard-page substitution).
        $stage = 'ttd-websocket-native-write'
        Say "STAGE=$stage"
        $wsClient = Join-Path $LabRoot 'scripts\websocket-slow-client.py'
        $wsOut = Join-Path $evidenceRoot 'ttd-websocket-integrity.txt'
        $wsErr = Join-Path $evidenceRoot 'ttd-websocket-integrity.err.txt'
        $wsArgs = @()
        if ($python.Name -eq 'py.exe') { $wsArgs += '-3' }
        $wsArgs += @($wsClient,'--url',"$($baseUrl -replace '^http','ws')/websocket-stream?size=16777216&iterations=4",'--delay-ms','5','--receive-buffer','32768')
        $wsHeapPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-heap-descriptors'
        'Overwrite original WebSocket descriptor arrays after fixed() exits.' | Set-Content -Encoding UTF8 $wsHeapPoisonMarkerPath
        try {
            $wsProcess = Start-Process -FilePath $python.Source -ArgumentList $wsArgs -PassThru -NoNewWindow -RedirectStandardOutput $wsOut -RedirectStandardError $wsErr
            if (-not $wsProcess.WaitForExit(240000)) {
                Stop-Process -Id $wsProcess.Id -Force -ErrorAction SilentlyContinue
                throw 'TTD WebSocket native-write validation timed out.'
            }
            $wsOutput = if (Test-Path $wsOut) { Get-Content -Raw $wsOut } else { '' }
            $wsError = if (Test-Path $wsErr) { Get-Content -Raw $wsErr } else { '' }
            if ($wsOutput -notmatch '(?m)^WEBSOCKET_RESULT=PASS\b') {
                throw "TTD WebSocket native-write validation failed: exitCode=$($wsProcess.ExitCode) $wsOutput $wsError"
            }
            Write-Host "TTD_WEBSOCKET_NATIVE_PATH=$wsOutput exitCode=$($wsProcess.ExitCode)"
        } finally {
            Remove-Item $wsHeapPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }    } else {
        try { Run-PressureCase 'stackalloc' '/stream-segments?segments=19&segmentSize=1048576' 8 }
        catch { [void]$caseFailures.Add("instrumented-stack-pressure: $($_.Exception.Message)"); Write-Warning $caseFailures[$caseFailures.Count - 1] }
        try { Run-PressureCase 'heap-array' '/stream-segments?segments=243&segmentSize=65536' 2 }
        catch { [void]$caseFailures.Add("instrumented-heap-pressure: $($_.Exception.Message)"); Write-Warning $caseFailures[$caseFailures.Count - 1] }
        Run-IntegrityCase 'instrumented-stack-integrity' '/stream-segments?segments=19&segmentSize=1048576' 'segments' 4 65536 128 19 1048576
        Run-IntegrityCase 'instrumented-heap-integrity' '/stream-segments?segments=243&segmentSize=65536' 'segments' 4 65536 128 243 65536
    }
    Say 'Buffered-control path is intentionally excluded from this diagnostic build to avoid perturbing a path outside the documented no-buffering lifetime contract.'
    # The instrumented stale-pointer diagnostic is only applied to explicitly unbuffered paths.
    # Run the buffered control separately with the unmodified IIS shared-framework assembly.

    Start-Sleep -Seconds 4
    Get-ChildItem $logs -Filter 'stdout*.log' -ErrorAction SilentlyContinue |
        ForEach-Object { Copy-Item $_.FullName (Join-Path $evidenceRoot $_.Name) -Force }
    $diagnosticLog = Join-Path $logs 'iis-lifetime-diagnostics.log'
    if (Test-Path -LiteralPath $diagnosticLog) {
        Copy-Item -LiteralPath $diagnosticLog -Destination (Join-Path $evidenceRoot 'iis-lifetime-diagnostics.log') -Force
    }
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
    if ($DirectStackTtdProbe) {
        # One response may be split into multiple pending native writes; the GC
        # pressure side-request is disabled for this exact TTD run. Select by the
        # expected 112-descriptor production stackalloc shape, not a brittle global
        # "one pending operation" count.
        $directStackTarget = @($stack | Where-Object {
            $_ -match 'chunks=(\d+)' -and [int]$Matches[1] -eq 112
        })
        if ($directStackTarget.Count -eq 0) {
            [void]$caseFailures.Add("No pending production stackalloc write with the expected 112 descriptors was observed; stack=$($stack.Count), allPending=$($pending.Count).")
        }
        if (@($stack | Where-Object { $_ -notmatch 'chunks=(\d+)' -or [int]$Matches[1] -ge 128 }).Count -gt 0) {
            [void]$caseFailures.Add('A direct production stack sample did not stay below the 128-descriptor stackalloc threshold.')
        }
    } elseif ($FiberStaleDescriptorProbe) {
        if ($stack.Count -eq 0) { [void]$caseFailures.Add('No pending stack-descriptor samples were observed by the Fiber probe workload.') }
        if ($stackSmall.Count -eq 0) { [void]$caseFailures.Add('No pending stack-branch sample below the 128-descriptor threshold was observed by the Fiber probe workload.') }
    } elseif (-not $UseStockAssembly) {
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
        fiberStaleDescriptorProbeEnabled = [bool]$FiberStaleDescriptorProbe
        directStackTtdProbeEnabled = [bool]$DirectStackTtdProbe
        directHeapTtdProbeEnabled = [bool]$DirectHeapTtdProbe
        directHeapPostFixedPoisonApplied = $directHeapPoisonAppliedCount
        directHeapPostFixedPoisonSkipped = $directHeapPoisonSkippedCount
        directStackPostReturnPoisonApplied = $directStackPoisonAppliedCount
        directStackPostReturnPoisonEnabled = [bool]$DirectStackTtdProbe
        fiberStaleDescriptorProbeResult = $(if ($poisonCaseResults.Count -gt 0 -and $poisonCaseResults[$poisonCaseResults.Count - 1] -match 'FULL_LENGTH_ALL_Z|TRUNCATED_ALL_Z|MIXED_OR_OTHER') { $poisonCaseResults[$poisonCaseResults.Count - 1] } elseif ($FiberStaleDescriptorProbe) { 'NO_STALE_DESCRIPTOR_EFFECT_OBSERVED' } else { 'NOT_RUN' })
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
    [ordered]@{ stage=$stage; message=$caught.Exception.Message; exceptionType=$caught.Exception.GetType().FullName; hresult=('0x{0:X8}' -f $hresultUnsigned); scriptStackTrace=$caught.ScriptStackTrace; position=$caught.InvocationInfo.PositionMessage; exception=$caught.Exception.ToString() } | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'harness-exception-details.json')
    Say "FAIL_STAGE=$stage TYPE=$($caught.Exception.GetType().FullName) HRESULT=0x$('{0:X8}' -f $hresultUnsigned) MESSAGE=$($caught.Exception.Message)"
    if (Test-Path -LiteralPath $logs) { Get-ChildItem -LiteralPath $logs -Filter 'stdout*.log' -File -ErrorAction SilentlyContinue | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $evidenceRoot ('failure-' + $_.Name)) -Force } }
    throw
}
finally {
    if (Test-Path $fiberProbeMarkerPath) { Remove-Item $fiberProbeMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $poisonMarkerPath) { Remove-Item $poisonMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $delayedPoisonMarkerPath) { Remove-Item $delayedPoisonMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $readProbeMarkerPath) { Remove-Item $readProbeMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $forceGcMarkerPath) { Remove-Item $forceGcMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $heapPoisonMarkerPath) { Remove-Item $heapPoisonMarkerPath -Force -ErrorAction SilentlyContinue }
    $postReturnStackPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors'
    if (Test-Path $postReturnStackPoisonMarkerPath) { Remove-Item $postReturnStackPoisonMarkerPath -Force -ErrorAction SilentlyContinue }
    if ($siteCreated) { Stop-Website -Name $siteName -ErrorAction SilentlyContinue; Remove-Website -Name $siteName -ErrorAction SilentlyContinue }
    if ($poolCreated) { Stop-WebAppPool -Name $poolName -ErrorAction SilentlyContinue }

    # IIS can keep the managed assembly mapped after the site stops. Terminate only
    # the worker PID returned by this private loopback test app, then wait for file unlock.
    if ($workerPid) {
        $worker = Get-Process -Id $workerPid -ErrorAction SilentlyContinue
        if ($worker) {
            Stop-Process -Id $workerPid -Force -ErrorAction SilentlyContinue
            try { Wait-Process -Id $workerPid -Timeout 20 -ErrorAction SilentlyContinue } catch {}
        }
    }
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
        $restoredNativeHash = (Get-FileHash $nativeBridgeDestination -Algorithm SHA256).Hash
        $expectedNativeHash = (Get-FileHash $nativeBridgeBackup -Algorithm SHA256).Hash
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
        $restored = (Get-FileHash $runtimeAssemblyPath -Algorithm SHA256).Hash
        $expected = (Get-FileHash $runtimeAssemblyBackup -Algorithm SHA256).Hash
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
}) | ForEach-Object { $_.Value })
        $targetHeapLines = @($heapObserverLines | Where-Object { $_ -match 'branch=heap chunks=224(?:\s|$)' })
        $forcedHeapGcLines = @($targetHeapLines | Where-Object { $_ -match 'forcedGcExecuted=true' })
        $invalidatedHeapLines = @($forcedHeapGcLines | Where-Object {
            $_ -match 'weakAliveAfterGC=false' -or $_ -match 'descriptorMovedAfterGC=true'
        })
        Say "DIRECT_PRODUCTION_HEAP_POISON_APPLIED=$directHeapPoisonAppliedCount SKIPPED=$directHeapPoisonSkippedCount TARGETS=$($targetHeapLines.Count) FORCED_GC=$($forcedHeapGcLines.Count) INVALIDATED=$($invalidatedHeapLines.Count)"
        if ($directHeapPoisonAppliedCount -lt 1) {
            throw 'No confirmed overwrite of the exact production heap HTTP_DATA_CHUNK array occurred; stale-descriptor consumption result is inconclusive.'
        }
        if ($targetHeapLines.Count -lt 1 -or $forcedHeapGcLines.Count -lt 1) {
            throw 'No confirmed 224-chunk pending heap operation completed the forced-GC diagnostic window.'
        }
    } elseif ($FiberStaleDescriptorProbe) {
        $stage = 'fiber-stack-reclaim-descriptor-probe'
        Say "STAGE=$stage"
        Run-IntegrityCase 'fiber-stack-reclaim-descriptor-probe' '/stream-segments?segments=19&segmentSize=458752' 'structure-poison-segments' 1 65536 128 19 458752
    } elseif ($UseStockAssembly) {
        # The Pipe sequence exposes separate stack/heap descriptor counts; assert
        # threshold classes rather than brittle exact counts.
        if ($PoisonPendingDescriptors) {
            Run-IntegrityCase 'structure-poison-stack-descriptor-control' '/stream-segments?segments=19&segmentSize=1048576' 'structure-poison-segments' 1 65536 128 19 1048576
            Run-IntegrityCase 'structure-poison-heap-descriptor-control' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
        } else {
            Run-IntegrityCase 'stock-stack-integrity' '/stream-segments?segments=19&segmentSize=1048576' 'segments' 4 65536 128 19 1048576
            Run-IntegrityCase 'stock-heap-integrity' '/stream-segments?segments=243&segmentSize=65536' 'segments' 4 65536 128 243 65536
            if (-not $NativeBridgeDiagnosticPath) {
                # Buffered controls belong only to the uninstrumented baseline. Including
                # them in the native trace run could contaminate pending-write counts.
                Run-IntegrityCase 'stock-buffered-stack-control' '/stream-segments?buffered=1&segments=19&segmentSize=1048576' 'segments' 4 65536 128 19 1048576
                Run-IntegrityCase 'stock-buffered-heap-control' '/stream-segments?buffered=1&segments=243&segmentSize=65536' 'segments' 4 65536 128 243 65536
            }
        }
    } elseif ($DelayedPoisonPendingDescriptors) {
        # Instrumented managed observer supplies an exact InvokeOperation-return marker.
        # The native worker mutates only if the post-return descriptor bytes still match
        # the captured snapshot, avoiding writes into unrelated reused stack/heap objects.
        Run-IntegrityCase 'delayed-structure-poison-stack-descriptor' '/stream-segments?segments=19&segmentSize=1048576' 'structure-poison-segments' 1 65536 128 19 1048576
        Run-IntegrityCase 'delayed-structure-poison-heap-descriptor' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
    } elseif ($PostReturnStackDescriptorPoison) {
        # Runtime behavior proof independent of TTD: compare a clean response to one
        # whose stack descriptors are cleared after InvokeOperation returns.
        $stage = 'post-return-poison-baseline'
        Say "STAGE=$stage"
        Run-IntegrityCase 'post-return-stack-baseline' '/stream?size=65536&iterations=304' 'stream' 1 65536 304
        # Use dedicated descriptor pages so the exact pointer passed to IIS remains mapped
        # while PAGE_GUARD captures any native read after the managed InvokeOperation return.
        $stackGuardMarkerPath = Join-Path $nativeTraceDirectory 'enable-guard-page-descriptors'
        $heapGuardMarkerPath = Join-Path $nativeTraceDirectory 'enable-guard-page-heap-descriptors'
        $guardPoisonMarkerPath = Join-Path $publish 'enable-guard-page-descriptor-poison'
        New-Item -ItemType Directory -Force -Path $nativeTraceDirectory | Out-Null
        $guardMarkerReadGrant = 'IIS AppPool\' + $poolName + ':(OI)(CI)RX'
        & icacls.exe $nativeTraceDirectory /grant $guardMarkerReadGrant | Out-File (Join-Path $evidenceRoot 'guard-marker-acl.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Could not grant the IIS app pool read access to guard-page marker files.' }

        try {
            'Use a dedicated guarded descriptor backing for the stack branch.' | Set-Content -Encoding UTF8 $stackGuardMarkerPath
            if (-not (Test-Path -LiteralPath $stackGuardMarkerPath)) { throw "Stack guard marker was not created: $stackGuardMarkerPath" }
            $stage = 'post-return-stack-guard-control'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-stack-guard-control' '/stream?size=65536&iterations=304' 'stream' 1 65536 304

            'Replace returned descriptors with safe Z-backed descriptors after managed return.' | Set-Content -Encoding UTF8 $guardPoisonMarkerPath
            if (-not (Test-Path -LiteralPath $guardPoisonMarkerPath)) { throw "Descriptor poison marker was not created: $guardPoisonMarkerPath" }
            $stage = 'post-return-stack-guard-poison'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-stack-guard-poison' '/stream?size=65536&iterations=304' 'structure-poison-stream' 1 65536 304
        } finally {
            Remove-Item $stackGuardMarkerPath,$guardPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }

        $stage = 'post-return-heap-natural-control'
        Say "STAGE=$stage"
        Run-IntegrityCase 'post-return-heap-natural-control' '/stream-segments?segments=243&segmentSize=65536' 'segments' 1 65536 128 243 65536

        try {
            'Use a dedicated guarded descriptor backing for the heap branch.' | Set-Content -Encoding UTF8 $heapGuardMarkerPath
            if (-not (Test-Path -LiteralPath $heapGuardMarkerPath)) { throw "Heap guard marker was not created: $heapGuardMarkerPath" }
            $stage = 'post-return-heap-guard-control'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-heap-guard-control' '/stream-segments?segments=243&segmentSize=65536' 'segments' 1 65536 128 243 65536

            'Replace returned descriptors with safe Z-backed descriptors after managed return.' | Set-Content -Encoding UTF8 $guardPoisonMarkerPath
            $stage = 'post-return-heap-guard-poison'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-heap-guard-poison' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
        } finally {
            Remove-Item $heapGuardMarkerPath,$guardPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }

        # Exercise the separate WebSocketWriteOperation -> HttpWebsocketsWriteBytes native path.
        # It shares AsyncWriteOperationBase, so the same exact descriptor-page VEH guard applies.
        $stage = 'post-return-websocket-native-guard'
        Say "STAGE=$stage"
        $wsClient = Join-Path $LabRoot 'scripts\websocket-slow-client.py'
        $wsOut = Join-Path $evidenceRoot 'post-return-websocket-integrity.txt'
        $wsErr = Join-Path $evidenceRoot 'post-return-websocket-integrity.err.txt'
        $wsArgs = @()
        if ($python.Name -eq 'py.exe') { $wsArgs += '-3' }
        $wsArgs += @($wsClient,'--url',"$($baseUrl -replace '^http','ws')/websocket-stream?size=16777216&iterations=4",'--delay-ms','5','--receive-buffer','32768')
        $wsProcess = Start-Process -FilePath $python.Source -ArgumentList $wsArgs -PassThru -NoNewWindow -RedirectStandardOutput $wsOut -RedirectStandardError $wsErr
        if (-not $wsProcess.WaitForExit(240000)) {
            Stop-Process -Id $wsProcess.Id -Force -ErrorAction SilentlyContinue
            throw 'WebSocket slow-reader validation timed out.'
        }
        $wsOutput = if (Test-Path $wsOut) { Get-Content -Raw $wsOut } else { '' }
        $wsError = if (Test-Path $wsErr) { Get-Content -Raw $wsErr } else { '' }
        if ($wsProcess.ExitCode -ne 0 -or $wsOutput -notmatch '(?m)^WEBSOCKET_RESULT=PASS\b') {
            throw "WebSocket native-path validation failed: $wsOutput $wsError"
        }
        Write-Host "WEBSOCKET_NATIVE_PATH=$wsOutput"
    } elseif ($TtdTracePath) {
        # Establish a clean response baseline against the stock ANCM before poisoning.
        $stage = 'run-stack-baseline'
        Say "STAGE=$stage"
        Run-IntegrityCase 'ttd-stack-baseline-batched-112-chunks' '/stream-segments?segments=21&segmentSize=458752&batchSegments=7' 'segments' 1 65536 128 21 458752
        # Clear only expired stack descriptor bytes after InvokeOperation has returned.
        $postReturnStackPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors'
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $postReturnStackPoisonMarkerPath) | Out-Null
    foreach ($guardMarker in @((Join-Path $nativeTraceDirectory 'enable-guard-page-descriptors'),(Join-Path $nativeTraceDirectory 'enable-guard-page-heap-descriptors'))) {
        if (Test-Path $guardMarker) { Remove-Item $guardMarker -Force -ErrorAction SilentlyContinue }
    }
        'Replace expired stack descriptor pBuffer fields with the pinned Z payload after managed return.' | Set-Content -Encoding UTF8 $postReturnStackPoisonMarkerPath
        try {
            $stage = 'run-post-return-stack-poison-112-chunks'
            Say "STAGE=$stage"
            Run-IntegrityCase 'ttd-stack-post-return-descriptor-poison-batched-112-chunks' '/stream-segments?segments=21&segmentSize=458752&batchSegments=7' 'structure-poison-segments' 1 65536 128 21 458752
        } finally {
            Remove-Item $postReturnStackPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }
        # Compare the heap descriptor path without intentional mutation.
        $stage = 'run-heap-natural-control'
        Say "STAGE=$stage"
        Run-IntegrityCase 'ttd-heap-natural-request' '/stream-segments?segments=243&segmentSize=65536' 'segments' 1 65536 128 243 65536

        # Poison the ORIGINAL managed descriptor array immediately after fixed() exits.
        $heapPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-heap-descriptors'
        'Overwrite original heap descriptors after fixed() scope exit.' | Set-Content -Encoding UTF8 $heapPoisonMarkerPath
        try {
            $stage = 'run-heap-post-fixed-poison'
            Say "STAGE=$stage"
            Run-IntegrityCase 'ttd-heap-post-fixed-poison' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
        } finally {
            Remove-Item $heapPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }

        # Exercise WebSocketWriteOperation -> HttpWebsocketsWriteBytes while TTD records
        # the original stack/array descriptor addresses (no guard-page substitution).
        $stage = 'ttd-websocket-native-write'
        Say "STAGE=$stage"
        $wsClient = Join-Path $LabRoot 'scripts\websocket-slow-client.py'
        $wsOut = Join-Path $evidenceRoot 'ttd-websocket-integrity.txt'
        $wsErr = Join-Path $evidenceRoot 'ttd-websocket-integrity.err.txt'
        $wsArgs = @()
        if ($python.Name -eq 'py.exe') { $wsArgs += '-3' }
        $wsArgs += @($wsClient,'--url',"$($baseUrl -replace '^http','ws')/websocket-stream?size=16777216&iterations=4",'--delay-ms','5','--receive-buffer','32768')
        $wsHeapPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-heap-descriptors'
        'Overwrite original WebSocket descriptor arrays after fixed() exits.' | Set-Content -Encoding UTF8 $wsHeapPoisonMarkerPath
        try {
            $wsProcess = Start-Process -FilePath $python.Source -ArgumentList $wsArgs -PassThru -NoNewWindow -RedirectStandardOutput $wsOut -RedirectStandardError $wsErr
            if (-not $wsProcess.WaitForExit(240000)) {
                Stop-Process -Id $wsProcess.Id -Force -ErrorAction SilentlyContinue
                throw 'TTD WebSocket native-write validation timed out.'
            }
            $wsOutput = if (Test-Path $wsOut) { Get-Content -Raw $wsOut } else { '' }
            $wsError = if (Test-Path $wsErr) { Get-Content -Raw $wsErr } else { '' }
            if ($wsOutput -notmatch '(?m)^WEBSOCKET_RESULT=PASS\b') {
                throw "TTD WebSocket native-write validation failed: exitCode=$($wsProcess.ExitCode) $wsOutput $wsError"
            }
            Write-Host "TTD_WEBSOCKET_NATIVE_PATH=$wsOutput exitCode=$($wsProcess.ExitCode)"
        } finally {
            Remove-Item $wsHeapPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }    } else {
        try { Run-PressureCase 'stackalloc' '/stream-segments?segments=19&segmentSize=1048576' 8 }
        catch { [void]$caseFailures.Add("instrumented-stack-pressure: $($_.Exception.Message)"); Write-Warning $caseFailures[$caseFailures.Count - 1] }
        try { Run-PressureCase 'heap-array' '/stream-segments?segments=243&segmentSize=65536' 2 }
        catch { [void]$caseFailures.Add("instrumented-heap-pressure: $($_.Exception.Message)"); Write-Warning $caseFailures[$caseFailures.Count - 1] }
        Run-IntegrityCase 'instrumented-stack-integrity' '/stream-segments?segments=19&segmentSize=1048576' 'segments' 4 65536 128 19 1048576
        Run-IntegrityCase 'instrumented-heap-integrity' '/stream-segments?segments=243&segmentSize=65536' 'segments' 4 65536 128 243 65536
    }
    Say 'Buffered-control path is intentionally excluded from this diagnostic build to avoid perturbing a path outside the documented no-buffering lifetime contract.'
    # The instrumented stale-pointer diagnostic is only applied to explicitly unbuffered paths.
    # Run the buffered control separately with the unmodified IIS shared-framework assembly.

    Start-Sleep -Seconds 4
    Get-ChildItem $logs -Filter 'stdout*.log' -ErrorAction SilentlyContinue |
        ForEach-Object { Copy-Item $_.FullName (Join-Path $evidenceRoot $_.Name) -Force }
    $diagnosticLog = Join-Path $logs 'iis-lifetime-diagnostics.log'
    if (Test-Path -LiteralPath $diagnosticLog) {
        Copy-Item -LiteralPath $diagnosticLog -Destination (Join-Path $evidenceRoot 'iis-lifetime-diagnostics.log') -Force
    }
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
    if ($DirectStackTtdProbe) {
        # One response may be split into multiple pending native writes; the GC
        # pressure side-request is disabled for this exact TTD run. Select by the
        # expected 112-descriptor production stackalloc shape, not a brittle global
        # "one pending operation" count.
        $directStackTarget = @($stack | Where-Object {
            $_ -match 'chunks=(\d+)' -and [int]$Matches[1] -eq 112
        })
        if ($directStackTarget.Count -eq 0) {
            [void]$caseFailures.Add("No pending production stackalloc write with the expected 112 descriptors was observed; stack=$($stack.Count), allPending=$($pending.Count).")
        }
        if (@($stack | Where-Object { $_ -notmatch 'chunks=(\d+)' -or [int]$Matches[1] -ge 128 }).Count -gt 0) {
            [void]$caseFailures.Add('A direct production stack sample did not stay below the 128-descriptor stackalloc threshold.')
        }
    } elseif ($FiberStaleDescriptorProbe) {
        if ($stack.Count -eq 0) { [void]$caseFailures.Add('No pending stack-descriptor samples were observed by the Fiber probe workload.') }
        if ($stackSmall.Count -eq 0) { [void]$caseFailures.Add('No pending stack-branch sample below the 128-descriptor threshold was observed by the Fiber probe workload.') }
    } elseif (-not $UseStockAssembly) {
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
        fiberStaleDescriptorProbeEnabled = [bool]$FiberStaleDescriptorProbe
        directStackTtdProbeEnabled = [bool]$DirectStackTtdProbe
        directStackPostReturnPoisonApplied = $directStackPoisonAppliedCount
        directStackPostReturnPoisonEnabled = [bool]$DirectStackTtdProbe
        fiberStaleDescriptorProbeResult = $(if ($poisonCaseResults.Count -gt 0 -and $poisonCaseResults[$poisonCaseResults.Count - 1] -match 'FULL_LENGTH_ALL_Z|TRUNCATED_ALL_Z|MIXED_OR_OTHER') { $poisonCaseResults[$poisonCaseResults.Count - 1] } elseif ($FiberStaleDescriptorProbe) { 'NO_STALE_DESCRIPTOR_EFFECT_OBSERVED' } else { 'NOT_RUN' })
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
    [ordered]@{ stage=$stage; message=$caught.Exception.Message; exceptionType=$caught.Exception.GetType().FullName; hresult=('0x{0:X8}' -f $hresultUnsigned); scriptStackTrace=$caught.ScriptStackTrace; position=$caught.InvocationInfo.PositionMessage; exception=$caught.Exception.ToString() } | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'harness-exception-details.json')
    Say "FAIL_STAGE=$stage TYPE=$($caught.Exception.GetType().FullName) HRESULT=0x$('{0:X8}' -f $hresultUnsigned) MESSAGE=$($caught.Exception.Message)"
    if (Test-Path -LiteralPath $logs) { Get-ChildItem -LiteralPath $logs -Filter 'stdout*.log' -File -ErrorAction SilentlyContinue | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $evidenceRoot ('failure-' + $_.Name)) -Force } }
    throw
}
finally {
    if (Test-Path $fiberProbeMarkerPath) { Remove-Item $fiberProbeMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $poisonMarkerPath) { Remove-Item $poisonMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $delayedPoisonMarkerPath) { Remove-Item $delayedPoisonMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $readProbeMarkerPath) { Remove-Item $readProbeMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $forceGcMarkerPath) { Remove-Item $forceGcMarkerPath -Force -ErrorAction SilentlyContinue }
    $postReturnStackPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors'
    if (Test-Path $postReturnStackPoisonMarkerPath) { Remove-Item $postReturnStackPoisonMarkerPath -Force -ErrorAction SilentlyContinue }
    if ($siteCreated) { Stop-Website -Name $siteName -ErrorAction SilentlyContinue; Remove-Website -Name $siteName -ErrorAction SilentlyContinue }
    if ($poolCreated) { Stop-WebAppPool -Name $poolName -ErrorAction SilentlyContinue }

    # IIS can keep the managed assembly mapped after the site stops. Terminate only
    # the worker PID returned by this private loopback test app, then wait for file unlock.
    if ($workerPid) {
        $worker = Get-Process -Id $workerPid -ErrorAction SilentlyContinue
        if ($worker) {
            Stop-Process -Id $workerPid -Force -ErrorAction SilentlyContinue
            try { Wait-Process -Id $workerPid -Timeout 20 -ErrorAction SilentlyContinue } catch {}
        }
    }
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
        $restoredNativeHash = (Get-FileHash $nativeBridgeDestination -Algorithm SHA256).Hash
        $expectedNativeHash = (Get-FileHash $nativeBridgeBackup -Algorithm SHA256).Hash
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
        $restored = (Get-FileHash $runtimeAssemblyPath -Algorithm SHA256).Hash
        $expected = (Get-FileHash $runtimeAssemblyBackup -Algorithm SHA256).Hash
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
}) | ForEach-Object { $_.Value })
        $targetHeapLines = @($heapObserverLines | Where-Object { $_ -match 'branch=heap chunks=224(?:\s|$)' })
        $forcedHeapGcLines = @($targetHeapLines | Where-Object { $_ -match 'forcedGcExecuted=true' })
        $invalidatedHeapLines = @($forcedHeapGcLines | Where-Object { $_ -match 'weakAliveAfterGC=false' -or $_ -match 'descriptorMovedAfterGC=true' })
        Say "DIRECT_PRODUCTION_HEAP_POISON_APPLIED=$directHeapPoisonAppliedCount SKIPPED=$directHeapPoisonSkippedCount TARGETS=$($targetHeapLines.Count) FORCED_GC=$($forcedHeapGcLines.Count) INVALIDATED=$($invalidatedHeapLines.Count)"
        if ($directHeapPoisonAppliedCount -lt 1) {
            throw 'No confirmed overwrite of the exact production heap HTTP_DATA_CHUNK array occurred; stale-descriptor consumption result is inconclusive.'
        }
        if ($targetHeapLines.Count -lt 1 -or $forcedHeapGcLines.Count -lt 1) {
            throw 'No confirmed 224-chunk pending heap operation completed the forced-GC diagnostic window.'
        }
    } elseif ($FiberStaleDescriptorProbe) {
        Say "STAGE=$stage"
        Run-IntegrityCase 'fiber-stack-reclaim-descriptor-probe' '/stream-segments?segments=19&segmentSize=458752' 'structure-poison-segments' 1 65536 128 19 458752
    } elseif ($UseStockAssembly) {
        # The Pipe sequence exposes separate stack/heap descriptor counts; assert
        # threshold classes rather than brittle exact counts.
        if ($PoisonPendingDescriptors) {
            Run-IntegrityCase 'structure-poison-stack-descriptor-control' '/stream-segments?segments=19&segmentSize=1048576' 'structure-poison-segments' 1 65536 128 19 1048576
            Run-IntegrityCase 'structure-poison-heap-descriptor-control' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
        } else {
            Run-IntegrityCase 'stock-stack-integrity' '/stream-segments?segments=19&segmentSize=1048576' 'segments' 4 65536 128 19 1048576
            Run-IntegrityCase 'stock-heap-integrity' '/stream-segments?segments=243&segmentSize=65536' 'segments' 4 65536 128 243 65536
            if (-not $NativeBridgeDiagnosticPath) {
                # Buffered controls belong only to the uninstrumented baseline. Including
                # them in the native trace run could contaminate pending-write counts.
                Run-IntegrityCase 'stock-buffered-stack-control' '/stream-segments?buffered=1&segments=19&segmentSize=1048576' 'segments' 4 65536 128 19 1048576
                Run-IntegrityCase 'stock-buffered-heap-control' '/stream-segments?buffered=1&segments=243&segmentSize=65536' 'segments' 4 65536 128 243 65536
            }
        }
    } elseif ($DelayedPoisonPendingDescriptors) {
        # Instrumented managed observer supplies an exact InvokeOperation-return marker.
        # The native worker mutates only if the post-return descriptor bytes still match
        # the captured snapshot, avoiding writes into unrelated reused stack/heap objects.
        Run-IntegrityCase 'delayed-structure-poison-stack-descriptor' '/stream-segments?segments=19&segmentSize=1048576' 'structure-poison-segments' 1 65536 128 19 1048576
        Run-IntegrityCase 'delayed-structure-poison-heap-descriptor' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
    } elseif ($PostReturnStackDescriptorPoison) {
        # Runtime behavior proof independent of TTD: compare a clean response to one
        # whose stack descriptors are cleared after InvokeOperation returns.
        $stage = 'post-return-poison-baseline'
        Say "STAGE=$stage"
        Run-IntegrityCase 'post-return-stack-baseline' '/stream?size=65536&iterations=304' 'stream' 1 65536 304
        # Use dedicated descriptor pages so the exact pointer passed to IIS remains mapped
        # while PAGE_GUARD captures any native read after the managed InvokeOperation return.
        $stackGuardMarkerPath = Join-Path $nativeTraceDirectory 'enable-guard-page-descriptors'
        $heapGuardMarkerPath = Join-Path $nativeTraceDirectory 'enable-guard-page-heap-descriptors'
        $guardPoisonMarkerPath = Join-Path $publish 'enable-guard-page-descriptor-poison'
        New-Item -ItemType Directory -Force -Path $nativeTraceDirectory | Out-Null
        $guardMarkerReadGrant = 'IIS AppPool\' + $poolName + ':(OI)(CI)RX'
        & icacls.exe $nativeTraceDirectory /grant $guardMarkerReadGrant | Out-File (Join-Path $evidenceRoot 'guard-marker-acl.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Could not grant the IIS app pool read access to guard-page marker files.' }

        try {
            'Use a dedicated guarded descriptor backing for the stack branch.' | Set-Content -Encoding UTF8 $stackGuardMarkerPath
            if (-not (Test-Path -LiteralPath $stackGuardMarkerPath)) { throw "Stack guard marker was not created: $stackGuardMarkerPath" }
            $stage = 'post-return-stack-guard-control'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-stack-guard-control' '/stream?size=65536&iterations=304' 'stream' 1 65536 304

            'Replace returned descriptors with safe Z-backed descriptors after managed return.' | Set-Content -Encoding UTF8 $guardPoisonMarkerPath
            if (-not (Test-Path -LiteralPath $guardPoisonMarkerPath)) { throw "Descriptor poison marker was not created: $guardPoisonMarkerPath" }
            $stage = 'post-return-stack-guard-poison'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-stack-guard-poison' '/stream?size=65536&iterations=304' 'structure-poison-stream' 1 65536 304
        } finally {
            Remove-Item $stackGuardMarkerPath,$guardPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }

        $stage = 'post-return-heap-natural-control'
        Say "STAGE=$stage"
        Run-IntegrityCase 'post-return-heap-natural-control' '/stream-segments?segments=243&segmentSize=65536' 'segments' 1 65536 128 243 65536

        try {
            'Use a dedicated guarded descriptor backing for the heap branch.' | Set-Content -Encoding UTF8 $heapGuardMarkerPath
            if (-not (Test-Path -LiteralPath $heapGuardMarkerPath)) { throw "Heap guard marker was not created: $heapGuardMarkerPath" }
            $stage = 'post-return-heap-guard-control'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-heap-guard-control' '/stream-segments?segments=243&segmentSize=65536' 'segments' 1 65536 128 243 65536

            'Replace returned descriptors with safe Z-backed descriptors after managed return.' | Set-Content -Encoding UTF8 $guardPoisonMarkerPath
            $stage = 'post-return-heap-guard-poison'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-heap-guard-poison' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
        } finally {
            Remove-Item $heapGuardMarkerPath,$guardPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }

        # Exercise the separate WebSocketWriteOperation -> HttpWebsocketsWriteBytes native path.
        # It shares AsyncWriteOperationBase, so the same exact descriptor-page VEH guard applies.
        $stage = 'post-return-websocket-native-guard'
        Say "STAGE=$stage"
        $wsClient = Join-Path $LabRoot 'scripts\websocket-slow-client.py'
        $wsOut = Join-Path $evidenceRoot 'post-return-websocket-integrity.txt'
        $wsErr = Join-Path $evidenceRoot 'post-return-websocket-integrity.err.txt'
        $wsArgs = @()
        if ($python.Name -eq 'py.exe') { $wsArgs += '-3' }
        $wsArgs += @($wsClient,'--url',"$($baseUrl -replace '^http','ws')/websocket-stream?size=16777216&iterations=4",'--delay-ms','5','--receive-buffer','32768')
        $wsProcess = Start-Process -FilePath $python.Source -ArgumentList $wsArgs -PassThru -NoNewWindow -RedirectStandardOutput $wsOut -RedirectStandardError $wsErr
        if (-not $wsProcess.WaitForExit(240000)) {
            Stop-Process -Id $wsProcess.Id -Force -ErrorAction SilentlyContinue
            throw 'WebSocket slow-reader validation timed out.'
        }
        $wsOutput = if (Test-Path $wsOut) { Get-Content -Raw $wsOut } else { '' }
        $wsError = if (Test-Path $wsErr) { Get-Content -Raw $wsErr } else { '' }
        if ($wsProcess.ExitCode -ne 0 -or $wsOutput -notmatch '(?m)^WEBSOCKET_RESULT=PASS\b') {
            throw "WebSocket native-path validation failed: $wsOutput $wsError"
        }
        Write-Host "WEBSOCKET_NATIVE_PATH=$wsOutput"
    } elseif ($TtdTracePath) {
        # Establish a clean response baseline against the stock ANCM before poisoning.
        $stage = 'run-stack-baseline'
        Say "STAGE=$stage"
        Run-IntegrityCase 'ttd-stack-baseline-batched-112-chunks' '/stream-segments?segments=21&segmentSize=458752&batchSegments=7' 'segments' 1 65536 128 21 458752
        # Clear only expired stack descriptor bytes after InvokeOperation has returned.
        $postReturnStackPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors'
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $postReturnStackPoisonMarkerPath) | Out-Null
    foreach ($guardMarker in @((Join-Path $nativeTraceDirectory 'enable-guard-page-descriptors'),(Join-Path $nativeTraceDirectory 'enable-guard-page-heap-descriptors'))) {
        if (Test-Path $guardMarker) { Remove-Item $guardMarker -Force -ErrorAction SilentlyContinue }
    }
        'Replace expired stack descriptor pBuffer fields with the pinned Z payload after managed return.' | Set-Content -Encoding UTF8 $postReturnStackPoisonMarkerPath
        try {
            $stage = 'run-post-return-stack-poison-112-chunks'
            Say "STAGE=$stage"
            Run-IntegrityCase 'ttd-stack-post-return-descriptor-poison-batched-112-chunks' '/stream-segments?segments=21&segmentSize=458752&batchSegments=7' 'structure-poison-segments' 1 65536 128 21 458752
        } finally {
            Remove-Item $postReturnStackPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }
        # Compare the heap descriptor path without intentional mutation.
        $stage = 'run-heap-natural-control'
        Say "STAGE=$stage"
        Run-IntegrityCase 'ttd-heap-natural-request' '/stream-segments?segments=243&segmentSize=65536' 'segments' 1 65536 128 243 65536

        # Poison the ORIGINAL managed descriptor array immediately after fixed() exits.
        $heapPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-heap-descriptors'
        'Overwrite original heap descriptors after fixed() scope exit.' | Set-Content -Encoding UTF8 $heapPoisonMarkerPath
        try {
            $stage = 'run-heap-post-fixed-poison'
            Say "STAGE=$stage"
            Run-IntegrityCase 'ttd-heap-post-fixed-poison' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
        } finally {
            Remove-Item $heapPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }

        # Exercise WebSocketWriteOperation -> HttpWebsocketsWriteBytes while TTD records
        # the original stack/array descriptor addresses (no guard-page substitution).
        $stage = 'ttd-websocket-native-write'
        Say "STAGE=$stage"
        $wsClient = Join-Path $LabRoot 'scripts\websocket-slow-client.py'
        $wsOut = Join-Path $evidenceRoot 'ttd-websocket-integrity.txt'
        $wsErr = Join-Path $evidenceRoot 'ttd-websocket-integrity.err.txt'
        $wsArgs = @()
        if ($python.Name -eq 'py.exe') { $wsArgs += '-3' }
        $wsArgs += @($wsClient,'--url',"$($baseUrl -replace '^http','ws')/websocket-stream?size=16777216&iterations=4",'--delay-ms','5','--receive-buffer','32768')
        $wsHeapPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-heap-descriptors'
        'Overwrite original WebSocket descriptor arrays after fixed() exits.' | Set-Content -Encoding UTF8 $wsHeapPoisonMarkerPath
        try {
            $wsProcess = Start-Process -FilePath $python.Source -ArgumentList $wsArgs -PassThru -NoNewWindow -RedirectStandardOutput $wsOut -RedirectStandardError $wsErr
            if (-not $wsProcess.WaitForExit(240000)) {
                Stop-Process -Id $wsProcess.Id -Force -ErrorAction SilentlyContinue
                throw 'TTD WebSocket native-write validation timed out.'
            }
            $wsOutput = if (Test-Path $wsOut) { Get-Content -Raw $wsOut } else { '' }
            $wsError = if (Test-Path $wsErr) { Get-Content -Raw $wsErr } else { '' }
            if ($wsOutput -notmatch '(?m)^WEBSOCKET_RESULT=PASS\b') {
                throw "TTD WebSocket native-write validation failed: exitCode=$($wsProcess.ExitCode) $wsOutput $wsError"
            }
            Write-Host "TTD_WEBSOCKET_NATIVE_PATH=$wsOutput exitCode=$($wsProcess.ExitCode)"
        } finally {
            Remove-Item $wsHeapPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }    } else {
        try { Run-PressureCase 'stackalloc' '/stream-segments?segments=19&segmentSize=1048576' 8 }
        catch { [void]$caseFailures.Add("instrumented-stack-pressure: $($_.Exception.Message)"); Write-Warning $caseFailures[$caseFailures.Count - 1] }
        try { Run-PressureCase 'heap-array' '/stream-segments?segments=243&segmentSize=65536' 2 }
        catch { [void]$caseFailures.Add("instrumented-heap-pressure: $($_.Exception.Message)"); Write-Warning $caseFailures[$caseFailures.Count - 1] }
        Run-IntegrityCase 'instrumented-stack-integrity' '/stream-segments?segments=19&segmentSize=1048576' 'segments' 4 65536 128 19 1048576
        Run-IntegrityCase 'instrumented-heap-integrity' '/stream-segments?segments=243&segmentSize=65536' 'segments' 4 65536 128 243 65536
    }
    Say 'Buffered-control path is intentionally excluded from this diagnostic build to avoid perturbing a path outside the documented no-buffering lifetime contract.'
    # The instrumented stale-pointer diagnostic is only applied to explicitly unbuffered paths.
    # Run the buffered control separately with the unmodified IIS shared-framework assembly.

    Start-Sleep -Seconds 4
    Get-ChildItem $logs -Filter 'stdout*.log' -ErrorAction SilentlyContinue |
        ForEach-Object { Copy-Item $_.FullName (Join-Path $evidenceRoot $_.Name) -Force }
    $diagnosticLog = Join-Path $logs 'iis-lifetime-diagnostics.log'
    if (Test-Path -LiteralPath $diagnosticLog) {
        Copy-Item -LiteralPath $diagnosticLog -Destination (Join-Path $evidenceRoot 'iis-lifetime-diagnostics.log') -Force
    }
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
    if ($DirectStackTtdProbe) {
        # One response may be split into multiple pending native writes; the GC
        # pressure side-request is disabled for this exact TTD run. Select by the
        # expected 112-descriptor production stackalloc shape, not a brittle global
        # "one pending operation" count.
        $directStackTarget = @($stack | Where-Object {
            $_ -match 'chunks=(\d+)' -and [int]$Matches[1] -eq 112
        })
        if ($directStackTarget.Count -eq 0) {
            [void]$caseFailures.Add("No pending production stackalloc write with the expected 112 descriptors was observed; stack=$($stack.Count), allPending=$($pending.Count).")
        }
        if (@($stack | Where-Object { $_ -notmatch 'chunks=(\d+)' -or [int]$Matches[1] -ge 128 }).Count -gt 0) {
            [void]$caseFailures.Add('A direct production stack sample did not stay below the 128-descriptor stackalloc threshold.')
        }
    } elseif ($FiberStaleDescriptorProbe) {
        if ($stack.Count -eq 0) { [void]$caseFailures.Add('No pending stack-descriptor samples were observed by the Fiber probe workload.') }
        if ($stackSmall.Count -eq 0) { [void]$caseFailures.Add('No pending stack-branch sample below the 128-descriptor threshold was observed by the Fiber probe workload.') }
    } elseif (-not $UseStockAssembly) {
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
        fiberStaleDescriptorProbeEnabled = [bool]$FiberStaleDescriptorProbe
        directStackTtdProbeEnabled = [bool]$DirectStackTtdProbe
        directHeapTtdProbeEnabled = [bool]$DirectHeapTtdProbe
        directHeapPostFixedPoisonApplied = $directHeapPoisonAppliedCount
        directHeapPostFixedPoisonSkipped = $directHeapPoisonSkippedCount
        directStackPostReturnPoisonApplied = $directStackPoisonAppliedCount
        directStackPostReturnPoisonEnabled = [bool]$DirectStackTtdProbe
        fiberStaleDescriptorProbeResult = $(if ($poisonCaseResults.Count -gt 0 -and $poisonCaseResults[$poisonCaseResults.Count - 1] -match 'FULL_LENGTH_ALL_Z|TRUNCATED_ALL_Z|MIXED_OR_OTHER') { $poisonCaseResults[$poisonCaseResults.Count - 1] } elseif ($FiberStaleDescriptorProbe) { 'NO_STALE_DESCRIPTOR_EFFECT_OBSERVED' } else { 'NOT_RUN' })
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
    [ordered]@{ stage=$stage; message=$caught.Exception.Message; exceptionType=$caught.Exception.GetType().FullName; hresult=('0x{0:X8}' -f $hresultUnsigned); scriptStackTrace=$caught.ScriptStackTrace; position=$caught.InvocationInfo.PositionMessage; exception=$caught.Exception.ToString() } | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'harness-exception-details.json')
    Say "FAIL_STAGE=$stage TYPE=$($caught.Exception.GetType().FullName) HRESULT=0x$('{0:X8}' -f $hresultUnsigned) MESSAGE=$($caught.Exception.Message)"
    if (Test-Path -LiteralPath $logs) { Get-ChildItem -LiteralPath $logs -Filter 'stdout*.log' -File -ErrorAction SilentlyContinue | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $evidenceRoot ('failure-' + $_.Name)) -Force } }
    throw
}
finally {
    if (Test-Path $fiberProbeMarkerPath) { Remove-Item $fiberProbeMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $poisonMarkerPath) { Remove-Item $poisonMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $delayedPoisonMarkerPath) { Remove-Item $delayedPoisonMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $readProbeMarkerPath) { Remove-Item $readProbeMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $forceGcMarkerPath) { Remove-Item $forceGcMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $heapPoisonMarkerPath) { Remove-Item $heapPoisonMarkerPath -Force -ErrorAction SilentlyContinue }
    $postReturnStackPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors'
    if (Test-Path $postReturnStackPoisonMarkerPath) { Remove-Item $postReturnStackPoisonMarkerPath -Force -ErrorAction SilentlyContinue }
    if ($siteCreated) { Stop-Website -Name $siteName -ErrorAction SilentlyContinue; Remove-Website -Name $siteName -ErrorAction SilentlyContinue }
    if ($poolCreated) { Stop-WebAppPool -Name $poolName -ErrorAction SilentlyContinue }

    # IIS can keep the managed assembly mapped after the site stops. Terminate only
    # the worker PID returned by this private loopback test app, then wait for file unlock.
    if ($workerPid) {
        $worker = Get-Process -Id $workerPid -ErrorAction SilentlyContinue
        if ($worker) {
            Stop-Process -Id $workerPid -Force -ErrorAction SilentlyContinue
            try { Wait-Process -Id $workerPid -Timeout 20 -ErrorAction SilentlyContinue } catch {}
        }
    }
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
        $restoredNativeHash = (Get-FileHash $nativeBridgeDestination -Algorithm SHA256).Hash
        $expectedNativeHash = (Get-FileHash $nativeBridgeBackup -Algorithm SHA256).Hash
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
        $restored = (Get-FileHash $runtimeAssemblyPath -Algorithm SHA256).Hash
        $expected = (Get-FileHash $runtimeAssemblyBackup -Algorithm SHA256).Hash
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
}) | ForEach-Object { $_.Value })
        $targetHeapLines = @($heapObserverLines | Where-Object { $_ -match 'branch=heap chunks=224(?:\s|$)' })
        $forcedHeapGcLines = @($targetHeapLines | Where-Object { $_ -match 'forcedGcExecuted=true' })
        $invalidatedHeapLines = @($forcedHeapGcLines | Where-Object {
            $_ -match 'weakAliveAfterGC=false' -or $_ -match 'descriptorMovedAfterGC=true'
        })
        Say "DIRECT_PRODUCTION_HEAP_POISON_APPLIED=$directHeapPoisonAppliedCount SKIPPED=$directHeapPoisonSkippedCount TARGETS=$($targetHeapLines.Count) FORCED_GC=$($forcedHeapGcLines.Count) INVALIDATED=$($invalidatedHeapLines.Count)"
        if ($directHeapPoisonAppliedCount -lt 1) {
            throw 'No confirmed overwrite of the exact production heap HTTP_DATA_CHUNK array occurred; stale-descriptor consumption result is inconclusive.'
        }
        if ($targetHeapLines.Count -lt 1 -or $forcedHeapGcLines.Count -lt 1) {
            throw 'No confirmed 224-chunk pending heap operation completed the forced-GC diagnostic window.'
        }
    } elseif ($FiberStaleDescriptorProbe) {
        $stage = 'fiber-stack-reclaim-descriptor-probe'
        Say "STAGE=$stage"
        Run-IntegrityCase 'fiber-stack-reclaim-descriptor-probe' '/stream-segments?segments=19&segmentSize=458752' 'structure-poison-segments' 1 65536 128 19 458752
    } elseif ($UseStockAssembly) {
        # The Pipe sequence exposes separate stack/heap descriptor counts; assert
        # threshold classes rather than brittle exact counts.
        if ($PoisonPendingDescriptors) {
            Run-IntegrityCase 'structure-poison-stack-descriptor-control' '/stream-segments?segments=19&segmentSize=1048576' 'structure-poison-segments' 1 65536 128 19 1048576
            Run-IntegrityCase 'structure-poison-heap-descriptor-control' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
        } else {
            Run-IntegrityCase 'stock-stack-integrity' '/stream-segments?segments=19&segmentSize=1048576' 'segments' 4 65536 128 19 1048576
            Run-IntegrityCase 'stock-heap-integrity' '/stream-segments?segments=243&segmentSize=65536' 'segments' 4 65536 128 243 65536
            if (-not $NativeBridgeDiagnosticPath) {
                # Buffered controls belong only to the uninstrumented baseline. Including
                # them in the native trace run could contaminate pending-write counts.
                Run-IntegrityCase 'stock-buffered-stack-control' '/stream-segments?buffered=1&segments=19&segmentSize=1048576' 'segments' 4 65536 128 19 1048576
                Run-IntegrityCase 'stock-buffered-heap-control' '/stream-segments?buffered=1&segments=243&segmentSize=65536' 'segments' 4 65536 128 243 65536
            }
        }
    } elseif ($DelayedPoisonPendingDescriptors) {
        # Instrumented managed observer supplies an exact InvokeOperation-return marker.
        # The native worker mutates only if the post-return descriptor bytes still match
        # the captured snapshot, avoiding writes into unrelated reused stack/heap objects.
        Run-IntegrityCase 'delayed-structure-poison-stack-descriptor' '/stream-segments?segments=19&segmentSize=1048576' 'structure-poison-segments' 1 65536 128 19 1048576
        Run-IntegrityCase 'delayed-structure-poison-heap-descriptor' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
    } elseif ($PostReturnStackDescriptorPoison) {
        # Runtime behavior proof independent of TTD: compare a clean response to one
        # whose stack descriptors are cleared after InvokeOperation returns.
        $stage = 'post-return-poison-baseline'
        Say "STAGE=$stage"
        Run-IntegrityCase 'post-return-stack-baseline' '/stream?size=65536&iterations=304' 'stream' 1 65536 304
        # Use dedicated descriptor pages so the exact pointer passed to IIS remains mapped
        # while PAGE_GUARD captures any native read after the managed InvokeOperation return.
        $stackGuardMarkerPath = Join-Path $nativeTraceDirectory 'enable-guard-page-descriptors'
        $heapGuardMarkerPath = Join-Path $nativeTraceDirectory 'enable-guard-page-heap-descriptors'
        $guardPoisonMarkerPath = Join-Path $publish 'enable-guard-page-descriptor-poison'
        New-Item -ItemType Directory -Force -Path $nativeTraceDirectory | Out-Null
        $guardMarkerReadGrant = 'IIS AppPool\' + $poolName + ':(OI)(CI)RX'
        & icacls.exe $nativeTraceDirectory /grant $guardMarkerReadGrant | Out-File (Join-Path $evidenceRoot 'guard-marker-acl.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Could not grant the IIS app pool read access to guard-page marker files.' }

        try {
            'Use a dedicated guarded descriptor backing for the stack branch.' | Set-Content -Encoding UTF8 $stackGuardMarkerPath
            if (-not (Test-Path -LiteralPath $stackGuardMarkerPath)) { throw "Stack guard marker was not created: $stackGuardMarkerPath" }
            $stage = 'post-return-stack-guard-control'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-stack-guard-control' '/stream?size=65536&iterations=304' 'stream' 1 65536 304

            'Replace returned descriptors with safe Z-backed descriptors after managed return.' | Set-Content -Encoding UTF8 $guardPoisonMarkerPath
            if (-not (Test-Path -LiteralPath $guardPoisonMarkerPath)) { throw "Descriptor poison marker was not created: $guardPoisonMarkerPath" }
            $stage = 'post-return-stack-guard-poison'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-stack-guard-poison' '/stream?size=65536&iterations=304' 'structure-poison-stream' 1 65536 304
        } finally {
            Remove-Item $stackGuardMarkerPath,$guardPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }

        $stage = 'post-return-heap-natural-control'
        Say "STAGE=$stage"
        Run-IntegrityCase 'post-return-heap-natural-control' '/stream-segments?segments=243&segmentSize=65536' 'segments' 1 65536 128 243 65536

        try {
            'Use a dedicated guarded descriptor backing for the heap branch.' | Set-Content -Encoding UTF8 $heapGuardMarkerPath
            if (-not (Test-Path -LiteralPath $heapGuardMarkerPath)) { throw "Heap guard marker was not created: $heapGuardMarkerPath" }
            $stage = 'post-return-heap-guard-control'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-heap-guard-control' '/stream-segments?segments=243&segmentSize=65536' 'segments' 1 65536 128 243 65536

            'Replace returned descriptors with safe Z-backed descriptors after managed return.' | Set-Content -Encoding UTF8 $guardPoisonMarkerPath
            $stage = 'post-return-heap-guard-poison'
            Say "STAGE=$stage"
            Run-IntegrityCase 'post-return-heap-guard-poison' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
        } finally {
            Remove-Item $heapGuardMarkerPath,$guardPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }

        # Exercise the separate WebSocketWriteOperation -> HttpWebsocketsWriteBytes native path.
        # It shares AsyncWriteOperationBase, so the same exact descriptor-page VEH guard applies.
        $stage = 'post-return-websocket-native-guard'
        Say "STAGE=$stage"
        $wsClient = Join-Path $LabRoot 'scripts\websocket-slow-client.py'
        $wsOut = Join-Path $evidenceRoot 'post-return-websocket-integrity.txt'
        $wsErr = Join-Path $evidenceRoot 'post-return-websocket-integrity.err.txt'
        $wsArgs = @()
        if ($python.Name -eq 'py.exe') { $wsArgs += '-3' }
        $wsArgs += @($wsClient,'--url',"$($baseUrl -replace '^http','ws')/websocket-stream?size=16777216&iterations=4",'--delay-ms','5','--receive-buffer','32768')
        $wsProcess = Start-Process -FilePath $python.Source -ArgumentList $wsArgs -PassThru -NoNewWindow -RedirectStandardOutput $wsOut -RedirectStandardError $wsErr
        if (-not $wsProcess.WaitForExit(240000)) {
            Stop-Process -Id $wsProcess.Id -Force -ErrorAction SilentlyContinue
            throw 'WebSocket slow-reader validation timed out.'
        }
        $wsOutput = if (Test-Path $wsOut) { Get-Content -Raw $wsOut } else { '' }
        $wsError = if (Test-Path $wsErr) { Get-Content -Raw $wsErr } else { '' }
        if ($wsProcess.ExitCode -ne 0 -or $wsOutput -notmatch '(?m)^WEBSOCKET_RESULT=PASS\b') {
            throw "WebSocket native-path validation failed: $wsOutput $wsError"
        }
        Write-Host "WEBSOCKET_NATIVE_PATH=$wsOutput"
    } elseif ($TtdTracePath) {
        # Establish a clean response baseline against the stock ANCM before poisoning.
        $stage = 'run-stack-baseline'
        Say "STAGE=$stage"
        Run-IntegrityCase 'ttd-stack-baseline-batched-112-chunks' '/stream-segments?segments=21&segmentSize=458752&batchSegments=7' 'segments' 1 65536 128 21 458752
        # Clear only expired stack descriptor bytes after InvokeOperation has returned.
        $postReturnStackPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors'
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $postReturnStackPoisonMarkerPath) | Out-Null
    foreach ($guardMarker in @((Join-Path $nativeTraceDirectory 'enable-guard-page-descriptors'),(Join-Path $nativeTraceDirectory 'enable-guard-page-heap-descriptors'))) {
        if (Test-Path $guardMarker) { Remove-Item $guardMarker -Force -ErrorAction SilentlyContinue }
    }
        'Replace expired stack descriptor pBuffer fields with the pinned Z payload after managed return.' | Set-Content -Encoding UTF8 $postReturnStackPoisonMarkerPath
        try {
            $stage = 'run-post-return-stack-poison-112-chunks'
            Say "STAGE=$stage"
            Run-IntegrityCase 'ttd-stack-post-return-descriptor-poison-batched-112-chunks' '/stream-segments?segments=21&segmentSize=458752&batchSegments=7' 'structure-poison-segments' 1 65536 128 21 458752
        } finally {
            Remove-Item $postReturnStackPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }
        # Compare the heap descriptor path without intentional mutation.
        $stage = 'run-heap-natural-control'
        Say "STAGE=$stage"
        Run-IntegrityCase 'ttd-heap-natural-request' '/stream-segments?segments=243&segmentSize=65536' 'segments' 1 65536 128 243 65536

        # Poison the ORIGINAL managed descriptor array immediately after fixed() exits.
        $heapPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-heap-descriptors'
        'Overwrite original heap descriptors after fixed() scope exit.' | Set-Content -Encoding UTF8 $heapPoisonMarkerPath
        try {
            $stage = 'run-heap-post-fixed-poison'
            Say "STAGE=$stage"
            Run-IntegrityCase 'ttd-heap-post-fixed-poison' '/stream-segments?segments=243&segmentSize=65536' 'structure-poison-segments' 1 65536 128 243 65536
        } finally {
            Remove-Item $heapPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }

        # Exercise WebSocketWriteOperation -> HttpWebsocketsWriteBytes while TTD records
        # the original stack/array descriptor addresses (no guard-page substitution).
        $stage = 'ttd-websocket-native-write'
        Say "STAGE=$stage"
        $wsClient = Join-Path $LabRoot 'scripts\websocket-slow-client.py'
        $wsOut = Join-Path $evidenceRoot 'ttd-websocket-integrity.txt'
        $wsErr = Join-Path $evidenceRoot 'ttd-websocket-integrity.err.txt'
        $wsArgs = @()
        if ($python.Name -eq 'py.exe') { $wsArgs += '-3' }
        $wsArgs += @($wsClient,'--url',"$($baseUrl -replace '^http','ws')/websocket-stream?size=16777216&iterations=4",'--delay-ms','5','--receive-buffer','32768')
        $wsHeapPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-heap-descriptors'
        'Overwrite original WebSocket descriptor arrays after fixed() exits.' | Set-Content -Encoding UTF8 $wsHeapPoisonMarkerPath
        try {
            $wsProcess = Start-Process -FilePath $python.Source -ArgumentList $wsArgs -PassThru -NoNewWindow -RedirectStandardOutput $wsOut -RedirectStandardError $wsErr
            if (-not $wsProcess.WaitForExit(240000)) {
                Stop-Process -Id $wsProcess.Id -Force -ErrorAction SilentlyContinue
                throw 'TTD WebSocket native-write validation timed out.'
            }
            $wsOutput = if (Test-Path $wsOut) { Get-Content -Raw $wsOut } else { '' }
            $wsError = if (Test-Path $wsErr) { Get-Content -Raw $wsErr } else { '' }
            if ($wsOutput -notmatch '(?m)^WEBSOCKET_RESULT=PASS\b') {
                throw "TTD WebSocket native-write validation failed: exitCode=$($wsProcess.ExitCode) $wsOutput $wsError"
            }
            Write-Host "TTD_WEBSOCKET_NATIVE_PATH=$wsOutput exitCode=$($wsProcess.ExitCode)"
        } finally {
            Remove-Item $wsHeapPoisonMarkerPath -Force -ErrorAction SilentlyContinue
        }    } else {
        try { Run-PressureCase 'stackalloc' '/stream-segments?segments=19&segmentSize=1048576' 8 }
        catch { [void]$caseFailures.Add("instrumented-stack-pressure: $($_.Exception.Message)"); Write-Warning $caseFailures[$caseFailures.Count - 1] }
        try { Run-PressureCase 'heap-array' '/stream-segments?segments=243&segmentSize=65536' 2 }
        catch { [void]$caseFailures.Add("instrumented-heap-pressure: $($_.Exception.Message)"); Write-Warning $caseFailures[$caseFailures.Count - 1] }
        Run-IntegrityCase 'instrumented-stack-integrity' '/stream-segments?segments=19&segmentSize=1048576' 'segments' 4 65536 128 19 1048576
        Run-IntegrityCase 'instrumented-heap-integrity' '/stream-segments?segments=243&segmentSize=65536' 'segments' 4 65536 128 243 65536
    }
    Say 'Buffered-control path is intentionally excluded from this diagnostic build to avoid perturbing a path outside the documented no-buffering lifetime contract.'
    # The instrumented stale-pointer diagnostic is only applied to explicitly unbuffered paths.
    # Run the buffered control separately with the unmodified IIS shared-framework assembly.

    Start-Sleep -Seconds 4
    Get-ChildItem $logs -Filter 'stdout*.log' -ErrorAction SilentlyContinue |
        ForEach-Object { Copy-Item $_.FullName (Join-Path $evidenceRoot $_.Name) -Force }
    $diagnosticLog = Join-Path $logs 'iis-lifetime-diagnostics.log'
    if (Test-Path -LiteralPath $diagnosticLog) {
        Copy-Item -LiteralPath $diagnosticLog -Destination (Join-Path $evidenceRoot 'iis-lifetime-diagnostics.log') -Force
    }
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
    if ($DirectStackTtdProbe) {
        # One response may be split into multiple pending native writes; the GC
        # pressure side-request is disabled for this exact TTD run. Select by the
        # expected 112-descriptor production stackalloc shape, not a brittle global
        # "one pending operation" count.
        $directStackTarget = @($stack | Where-Object {
            $_ -match 'chunks=(\d+)' -and [int]$Matches[1] -eq 112
        })
        if ($directStackTarget.Count -eq 0) {
            [void]$caseFailures.Add("No pending production stackalloc write with the expected 112 descriptors was observed; stack=$($stack.Count), allPending=$($pending.Count).")
        }
        if (@($stack | Where-Object { $_ -notmatch 'chunks=(\d+)' -or [int]$Matches[1] -ge 128 }).Count -gt 0) {
            [void]$caseFailures.Add('A direct production stack sample did not stay below the 128-descriptor stackalloc threshold.')
        }
    } elseif ($FiberStaleDescriptorProbe) {
        if ($stack.Count -eq 0) { [void]$caseFailures.Add('No pending stack-descriptor samples were observed by the Fiber probe workload.') }
        if ($stackSmall.Count -eq 0) { [void]$caseFailures.Add('No pending stack-branch sample below the 128-descriptor threshold was observed by the Fiber probe workload.') }
    } elseif (-not $UseStockAssembly) {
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
        fiberStaleDescriptorProbeEnabled = [bool]$FiberStaleDescriptorProbe
        directStackTtdProbeEnabled = [bool]$DirectStackTtdProbe
        directStackPostReturnPoisonApplied = $directStackPoisonAppliedCount
        directStackPostReturnPoisonEnabled = [bool]$DirectStackTtdProbe
        fiberStaleDescriptorProbeResult = $(if ($poisonCaseResults.Count -gt 0 -and $poisonCaseResults[$poisonCaseResults.Count - 1] -match 'FULL_LENGTH_ALL_Z|TRUNCATED_ALL_Z|MIXED_OR_OTHER') { $poisonCaseResults[$poisonCaseResults.Count - 1] } elseif ($FiberStaleDescriptorProbe) { 'NO_STALE_DESCRIPTOR_EFFECT_OBSERVED' } else { 'NOT_RUN' })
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
    [ordered]@{ stage=$stage; message=$caught.Exception.Message; exceptionType=$caught.Exception.GetType().FullName; hresult=('0x{0:X8}' -f $hresultUnsigned); scriptStackTrace=$caught.ScriptStackTrace; position=$caught.InvocationInfo.PositionMessage; exception=$caught.Exception.ToString() } | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 (Join-Path $evidenceRoot 'harness-exception-details.json')
    Say "FAIL_STAGE=$stage TYPE=$($caught.Exception.GetType().FullName) HRESULT=0x$('{0:X8}' -f $hresultUnsigned) MESSAGE=$($caught.Exception.Message)"
    if (Test-Path -LiteralPath $logs) { Get-ChildItem -LiteralPath $logs -Filter 'stdout*.log' -File -ErrorAction SilentlyContinue | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $evidenceRoot ('failure-' + $_.Name)) -Force } }
    throw
}
finally {
    if (Test-Path $fiberProbeMarkerPath) { Remove-Item $fiberProbeMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $poisonMarkerPath) { Remove-Item $poisonMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $delayedPoisonMarkerPath) { Remove-Item $delayedPoisonMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $readProbeMarkerPath) { Remove-Item $readProbeMarkerPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $forceGcMarkerPath) { Remove-Item $forceGcMarkerPath -Force -ErrorAction SilentlyContinue }
    $postReturnStackPoisonMarkerPath = Join-Path $env:ProgramData 'IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors'
    if (Test-Path $postReturnStackPoisonMarkerPath) { Remove-Item $postReturnStackPoisonMarkerPath -Force -ErrorAction SilentlyContinue }
    if ($siteCreated) { Stop-Website -Name $siteName -ErrorAction SilentlyContinue; Remove-Website -Name $siteName -ErrorAction SilentlyContinue }
    if ($poolCreated) { Stop-WebAppPool -Name $poolName -ErrorAction SilentlyContinue }

    # IIS can keep the managed assembly mapped after the site stops. Terminate only
    # the worker PID returned by this private loopback test app, then wait for file unlock.
    if ($workerPid) {
        $worker = Get-Process -Id $workerPid -ErrorAction SilentlyContinue
        if ($worker) {
            Stop-Process -Id $workerPid -Force -ErrorAction SilentlyContinue
            try { Wait-Process -Id $workerPid -Timeout 20 -ErrorAction SilentlyContinue } catch {}
        }
    }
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
        $restoredNativeHash = (Get-FileHash $nativeBridgeDestination -Algorithm SHA256).Hash
        $expectedNativeHash = (Get-FileHash $nativeBridgeBackup -Algorithm SHA256).Hash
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
        $restored = (Get-FileHash $runtimeAssemblyPath -Algorithm SHA256).Hash
        $expected = (Get-FileHash $runtimeAssemblyBackup -Algorithm SHA256).Hash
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