[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$LabRoot,
    [Parameter(Mandatory=$true)][string]$RawTraceRoot,
    [Parameter(Mandatory=$true)][string]$SummaryArtifactRoot,
    [Parameter(Mandatory=$true)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$trace = Get-ChildItem -LiteralPath $RawTraceRoot -Filter 'iis-worker.ttd.run' -File -Recurse | Select-Object -First 1
$nativeLog = Get-ChildItem -LiteralPath $SummaryArtifactRoot -Filter 'managed-pending.log' -File -Recurse | Select-Object -First 1
if (-not $trace) { throw 'Could not find run 323 raw IIS TTD trace.' }
if (-not $nativeLog) { throw 'Could not find run 323 managed-pending.log.' }

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
& (Join-Path $LabRoot 'scripts\run-ttd-replay-analysis.ps1') -LabRoot $LabRoot -TracePath $trace.FullName -NativeLogPath $nativeLog.FullName -OutputDirectory $OutputDirectory

$csvPath = Join-Path $OutputDirectory 'descriptor-accesses.csv'
if (-not (Test-Path -LiteralPath $csvPath)) { throw 'Run 323 register replay CSV missing.' }
$rows = @(Import-Csv -LiteralPath $csvPath)

$candidateReads = @($rows | Where-Object {
    $_.access -eq 'READ' -and
    $_.phase -eq 'AFTER_POST_GC_BEFORE_CALLBACK' -and
    $_.module -match '(?i)\\iiscore\.dll$' -and
    $_.pc -match '^0x[0-9a-fA-F]+$'
})

$directLoads = @()
foreach ($row in $candidateReads) {
    # 44 8B 02 = MOV R8D,DWORD PTR [RDX]. Its effective address is RDX.
    if ($row.instruction_bytes -notmatch '(?i)^44 8b 02(?:\s|$)') { continue }
    try {
        $readAddress = [Convert]::ToUInt64(($row.address -replace '^0x',''),16)
        $baseRegister = [Convert]::ToUInt64(($row.rdx -replace '^0x',''),16)
        $descriptorOffset = [Convert]::ToUInt64(($row.descriptor_offset -replace '^0x',''),16)
        $chunkIndex = [int]$row.chunk_index
        $fieldOffset = [int]$row.field_offset
        $descriptorBytes = ($row.descriptor_bytes_at_access -split '\s+')
    } catch {
        continue
    }

    if ($readAddress -eq $baseRegister -and
        $fieldOffset -eq 0 -and
        $descriptorOffset -eq ($chunkIndex * 32) -and
        $descriptorBytes.Count -ge 4 -and
        ($descriptorBytes[0..3] -join ' ') -eq '02 00 00 00') {
        $directLoads += [ordered]@{
            sequence = [int]$row.sequence
            accessAddress = $row.address
            descriptorOffset = $row.descriptor_offset
            chunkIndex = $chunkIndex
            fieldOffset = $fieldOffset
            accessSize = [int]$row.size
            instructionPointer = $row.pc
            instructionBytes = $row.instruction_bytes
            baseRegisterRdx = $row.rdx
            stackPointerRsp = $row.rsp
            descriptorBytesAtRead = $row.descriptor_bytes_at_access
            phase = $row.phase
            module = $row.module
            threadId = $row.thread_id
            returnPosition = "$($row.return_sequence):$($row.return_step)"
            postGcPosition = "$($row.post_gc_sequence):$($row.post_gc_step)"
            completionEntryPosition = "$($row.completion_entry_sequence):$($row.completion_entry_step)"
        }
    }
}

$result = [ordered]@{
    sourceRun = 50817376469
    runtime = '10.0.16'
    descriptorSize = 32
    candidateIiscoreReadsAfterGcBeforeCallback = $candidateReads.Count
    exactRdxBasedTypeLoads = $directLoads.Count
    candidates = @($candidateReads | Select-Object -First 100 | ForEach-Object {
        [ordered]@{
            sequence=$_.sequence; address=$_.address; pc=$_.pc
            instructionBytes=$_.instruction_bytes; rdx=$_.rdx; rsp=$_.rsp
            descriptorOffset=$_.descriptor_offset; chunkIndex=$_.chunk_index
            fieldOffset=$_.field_offset; descriptorBytes=$_.descriptor_bytes_at_access
        }
    })
    exactMatches = @($directLoads)
    verdict = $(if ($directLoads.Count -gt 0) { 'NATIVE_STALE_DESCRIPTOR_READ_CONFIRMED' } else { 'CANDIDATE_NOT_CONFIRMED_BY_REGISTER_REPLAY' })
}
$resultPath = Join-Path $OutputDirectory 'run323-register-verdict.json'
$result | ConvertTo-Json -Depth 10 | Set-Content -Encoding UTF8 $resultPath
Get-Content -Raw $resultPath
Write-Host "RUN323_EXACT_STALE_DESCRIPTOR_READS=$($directLoads.Count)"
