[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$AspNetCoreRoot)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$crlf = [string][char]13 + [string][char]10
$lf = [string][char]10
# IIS-MANAGED-ONLY-TTD newline normalization: normalize both source and here-strings on Windows.
$normalize = { param([string]$value) $value.Replace($crlf,$lf).Replace([string][char]13,'') }

$basePath = Join-Path $AspNetCoreRoot 'src\Servers\IIS\IIS\src\Core\IO\AsyncWriteOperationBase.cs'
$operationPath = Join-Path $AspNetCoreRoot 'src\Servers\IIS\IIS\src\Core\IO\AsyncIOOperation.cs'
$enginePath = Join-Path $AspNetCoreRoot 'src\Servers\IIS\IIS\src\Core\IO\AsyncIOEngine.cs'
$webSocketWritePath = Join-Path $AspNetCoreRoot 'src\Servers\IIS\IIS\src\Core\IO\WebSocketsAsyncIOEngine.Write.cs'
$writePath = Join-Path $AspNetCoreRoot 'src\Servers\IIS\IIS\src\Core\IO\AsyncIOEngine.Write.cs'
$markerPath = Join-Path $AspNetCoreRoot 'src\Servers\IIS\IIS\src\Core\IO\IisManagedTtdMarkers.cs'
$ioPath = Join-Path $AspNetCoreRoot 'src\Servers\IIS\IIS\src\Core\IISHttpContext.IO.cs'
$serverPath = Join-Path $AspNetCoreRoot 'src\Servers\IIS\IIS\src\Core\IISHttpServer.cs'
$webHostBuilderPath = Join-Path $AspNetCoreRoot 'src\Servers\IIS\IIS\src\WebHostBuilderIISExtensions.cs'
$memoryPoolBlockPath = Join-Path $AspNetCoreRoot 'src\Shared\Buffers.MemoryPool\MemoryPoolBlock.cs'
$memoryPoolPath = Join-Path $AspNetCoreRoot 'src\Shared\Buffers.MemoryPool\PinnedBlockMemoryPool.cs'

$base = [IO.File]::ReadAllText($basePath).Replace($crlf,$lf)
if (([regex]::Matches($base,[regex]::Escape('using System.Diagnostics;'))).Count -ne 1) { throw 'Expected one AsyncWriteOperationBase diagnostics using.' }
$base = $base.Replace('using System.Diagnostics;','using System.Diagnostics;' + $lf + 'using System.Runtime.InteropServices;')
if ($base.Contains('IIS-MANAGED-ONLY-TTD')) { throw 'Managed-only TTD source already instrumented.' }

$fieldAnchor = '    private MemoryHandle[]? _handles;'
if (([regex]::Matches($base,[regex]::Escape($fieldAnchor))).Count -ne 1) { throw 'Expected one MemoryHandle field.' }
$fieldBlock = @'
    private MemoryHandle[]? _handles;

    // IIS-MANAGED-ONLY-TTD: retain only scalar address/length metadata and a weak reference.
    // The descriptor array itself is deliberately NOT rooted by the operation.
    internal nint DiagnosticDescriptorAddress { get; private set; }
    internal int DiagnosticChunkCount { get; private set; }
    internal int DiagnosticDescriptorSize { get; private set; }
    internal int DiagnosticBufferLength { get; set; }
    internal bool DiagnosticHeapArray { get; private set; }
    internal bool DiagnosticPoisonApplied { get; set; }
    internal bool DiagnosticPoisonMarkerExists { get; set; }
    internal byte[]? DiagnosticDescriptorSnapshot { get; private set; }
    internal WeakReference? DiagnosticDescriptorArray { get; private set; }
    internal int DiagnosticSequence { get; set; }
    internal nint[]? DiagnosticPayloadAddresses { get; set; }
    internal WeakReference[]? DiagnosticPayloadOwners { get; set; }
    internal bool DiagnosticPending { get; set; }
'@
$fieldBlock = & $normalize $fieldBlock
$base = $base.Replace($fieldAnchor,$fieldBlock.TrimEnd())

$initAnchor = '        _requestHandler = requestHandler;' + $lf + '        _buffer = buffer;'
if (([regex]::Matches($base,[regex]::Escape($initAnchor))).Count -ne 1) { throw 'Expected one Initialize body.' }
$base = $base.Replace($initAnchor, $initAnchor + $lf +
'        DiagnosticDescriptorAddress = 0;' + $lf +
'        DiagnosticChunkCount = 0;' + $lf +
'        DiagnosticDescriptorSize = 0;' + $lf +
'        DiagnosticBufferLength = 0;' + $lf +
'        DiagnosticHeapArray = false;' + $lf +
'        DiagnosticPoisonApplied = false;' + $lf +
'        DiagnosticPoisonMarkerExists = false;' + $lf +
'        DiagnosticDescriptorSnapshot = null;' + $lf +
'        DiagnosticDescriptorArray = null;' + $lf +
'        DiagnosticSequence = 0;' + $lf +
'        DiagnosticPayloadAddresses = null;' + $lf +
'        DiagnosticPayloadOwners = null;' + $lf +
'        DiagnosticPending = false;')

$stackAnchor = @'
            var chunks = stackalloc HTTP_DATA_CHUNK[chunkCount];
            hr = WriteSequence(_requestHandler, chunkCount, _buffer, chunks, out completionExpected);
'@
$stackAnchor = & $normalize $stackAnchor
if (([regex]::Matches($base,[regex]::Escape($stackAnchor.TrimEnd()))).Count -ne 1) { throw 'Expected one stack descriptor allocation.' }
$stackReplacement = @'
            var guardPageMode = System.IO.File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-guard-page-descriptors");
            Console.Error.WriteLine($"IIS-GUARD-MARKER-CHECK kind=stack path={AppContext.BaseDirectory} exists={guardPageMode}");
            if (guardPageMode)
            {
                var descriptorByteCount = checked(chunkCount * sizeof(HTTP_DATA_CHUNK));
                DiagnosticSequence = IisManagedTtdMarkers.AllocateSequence();
                var guardedChunks = (HTTP_DATA_CHUNK*)IisManagedTtdMarkers.AllocateGuardPage(DiagnosticSequence, descriptorByteCount);
                try
                {
                    hr = WriteSequence(_requestHandler, chunkCount, _buffer, guardedChunks, out completionExpected);
                    if (completionExpected)
                    {
                        IisManagedTtdMarkers.CaptureDescriptorBaseline(DiagnosticSequence, descriptorByteCount);
                        DiagnosticDescriptorAddress = (nint)guardedChunks;
                        DiagnosticChunkCount = chunkCount;
                        DiagnosticDescriptorSize = sizeof(HTTP_DATA_CHUNK);
                        DiagnosticHeapArray = false;
                        DiagnosticPoisonMarkerExists = false;
                        Console.Error.WriteLine(
                            $"IIS-GUARD-DESCRIPTOR-PAGE-PENDING sequence={DiagnosticSequence} descriptors=0x{unchecked((ulong)DiagnosticDescriptorAddress):X} bytes={descriptorByteCount} chunks={chunkCount}");
                    }
                    else
                    {
                        IisManagedTtdMarkers.ReleaseGuardPage(DiagnosticSequence, "synchronous-completion");
                    }
                }
                catch
                {
                    IisManagedTtdMarkers.ReleaseGuardPage(DiagnosticSequence, "invoke-threw");
                    throw;
                }
            }
            else
            {
                // Allocate the sequence before WriteChunks so immediate post-return
                // poisoning can be correlated with the completion-entry marker.
                DiagnosticSequence = IisManagedTtdMarkers.AllocateSequence();
                var chunks = stackalloc HTTP_DATA_CHUNK[chunkCount];
                hr = WriteSequence(_requestHandler, chunkCount, _buffer, chunks, out completionExpected);
                if (completionExpected)
                {
                    DiagnosticDescriptorAddress = (nint)chunks;
                    DiagnosticChunkCount = chunkCount;
                    DiagnosticDescriptorSize = sizeof(HTTP_DATA_CHUNK);
                    DiagnosticHeapArray = false;
                    if (System.IO.File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors"))
                    {
                        var descriptorByteCount = checked(chunkCount * sizeof(HTTP_DATA_CHUNK));
                        DiagnosticDescriptorSnapshot = new ReadOnlySpan<byte>((void*)chunks, descriptorByteCount).ToArray();
                    }
                }
            }
'@
$stackReplacement = & $normalize $stackReplacement
$base = $base.Replace($stackAnchor.TrimEnd(),$stackReplacement.TrimEnd())

$heapAnchor = @'
            var chunks = new HTTP_DATA_CHUNK[chunkCount];
            fixed (HTTP_DATA_CHUNK* pDataChunks = chunks)
            {
                hr = WriteSequence(_requestHandler, chunkCount, _buffer, pDataChunks, out completionExpected);
            }
'@
$heapAnchor = & $normalize $heapAnchor
if (([regex]::Matches($base,[regex]::Escape($heapAnchor.TrimEnd()))).Count -ne 1) { throw 'Expected one heap descriptor allocation.' }
$heapReplacement = @'
            var guardPageHeapMode = System.IO.File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-guard-page-heap-descriptors");
            Console.Error.WriteLine($"IIS-GUARD-MARKER-CHECK kind=heap path={AppContext.BaseDirectory} exists={guardPageHeapMode}");
            if (guardPageHeapMode)
            {
                var descriptorByteCount = checked(chunkCount * sizeof(HTTP_DATA_CHUNK));
                DiagnosticSequence = IisManagedTtdMarkers.AllocateSequence();
                var guardedChunks = (HTTP_DATA_CHUNK*)IisManagedTtdMarkers.AllocateGuardPage(DiagnosticSequence, descriptorByteCount);
                try
                {
                    hr = WriteSequence(_requestHandler, chunkCount, _buffer, guardedChunks, out completionExpected);
                    if (completionExpected)
                    {
                        // Snapshot descriptors while the original fixed-equivalent scope is
                        // still active; the next marker is the exact heap lifetime boundary.
                        IisManagedTtdMarkers.CaptureDescriptorBaseline(DiagnosticSequence, descriptorByteCount);
                        // This guarded heap path substitutes for the production fixed(array)
                        // block. Mark the lifetime boundary immediately after WriteSequence
                        // returns, which is where the original fixed scope would have ended.
                        IisManagedTtdMarkers.MarkHeapDescriptorScopeExit(DiagnosticSequence);
                        DiagnosticDescriptorAddress = (nint)guardedChunks;
                        DiagnosticChunkCount = chunkCount;
                        DiagnosticDescriptorSize = sizeof(HTTP_DATA_CHUNK);
                        DiagnosticHeapArray = true;
                        Console.Error.WriteLine(
                            $"IIS-GUARD-HEAP-DESCRIPTOR-PAGE-PENDING sequence={DiagnosticSequence} descriptors=0x{unchecked((ulong)DiagnosticDescriptorAddress):X} bytes={descriptorByteCount} chunks={chunkCount}");
                    }
                    else
                    {
                        IisManagedTtdMarkers.ReleaseGuardPage(DiagnosticSequence, "synchronous-heap-completion");
                    }
                }
                catch
                {
                    IisManagedTtdMarkers.ReleaseGuardPage(DiagnosticSequence, "heap-invoke-threw");
                    throw;
                }
            }
            else
            {
                var poisonHeapDescriptors = System.IO.File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-poison-heap-descriptors");
                // Allocate a TTD sequence for every heap write so the exact fixed()
                // scope exit can be marked even when controlled poisoning is disabled.
                DiagnosticSequence = IisManagedTtdMarkers.AllocateSequence();
                var chunks = new HTTP_DATA_CHUNK[chunkCount];
                DiagnosticDescriptorArray = new WeakReference(chunks);
                fixed (HTTP_DATA_CHUNK* pDataChunks = chunks)
                {
                    hr = WriteSequence(_requestHandler, chunkCount, _buffer, pDataChunks, out completionExpected);
                    if (completionExpected)
                    {
                        DiagnosticDescriptorAddress = (nint)pDataChunks;
                        DiagnosticChunkCount = chunkCount;
                        DiagnosticDescriptorSize = sizeof(HTTP_DATA_CHUNK);
                        DiagnosticHeapArray = true;
                    }
                }
                // Poison as the very first action after fixed() exits. Do not call a helper
                // or allocate before this write: the original array is now unpinned and a
                // GC could otherwise move it before we touch its exact former address.
                if (completionExpected && poisonHeapDescriptors)
                {
                    var sequence = DiagnosticSequence;
                    var completionAlreadyEntered = sequence > 0 &&
                        System.Threading.Volatile.Read(ref IisManagedTtdMarkers.CompletionEntryMarkers[sequence]) == sequence;
                    if (!completionAlreadyEntered)
                    {
                        var chunksAfterFixed = (HTTP_DATA_CHUNK*)DiagnosticDescriptorAddress;
                        var replacementBuffer = (void*)IisManagedTtdMarkers.ReplacementPayloadAddress;
                        for (var index = 0; index < chunkCount; index++)
                        {
                            // Preserve type and length; replace only pBuffer with a valid,
                            // pinned 16 MiB Z buffer. If the async consumer later reads the
                            // expired descriptor, the response body becomes observable Z data.
                            chunksAfterFixed[index].Anonymous.FromMemory.pBuffer = replacementBuffer;
                        }
                        DiagnosticPoisonApplied = true;
                        Console.Error.WriteLine(
                            "IIS-POST-RETURN-HEAP-DESCRIPTOR-REPLACED sequence=" + sequence +
                            " descriptors=0x" + unchecked((ulong)DiagnosticDescriptorAddress).ToString("X", System.Globalization.CultureInfo.InvariantCulture) +
                            " chunks=" + chunkCount + " replacement=Z stage=immediately-after-fixed-scope-exit");
                    }
                    else
                    {
                        Console.Error.WriteLine(
                            "IIS-POST-RETURN-HEAP-DESCRIPTOR-REPLACE-SKIPPED sequence=" + sequence +
                            " reason=completion-already-entered");
                    }
                }
                // Mark the exact production fixed-scope boundary after the immediate poison.
                if (completionExpected)
                {
                    IisManagedTtdMarkers.MarkHeapDescriptorScopeExit(DiagnosticSequence);
                }
                GC.KeepAlive(chunks);
            }
'@
$heapReplacement = & $normalize $heapReplacement
$base = $base.Replace($heapAnchor.TrimEnd(),$heapReplacement.TrimEnd())

$populateAnchor = @'
        foreach (var readOnlyMemory in buffer)
        {
            ref var handle = ref _handles[currentChunk];
            ref var chunk = ref pDataChunks[currentChunk];
            handle = readOnlyMemory.Pin();

            chunk.DataChunkType = HTTP_DATA_CHUNK_TYPE.HttpDataChunkFromMemory;
            chunk.Anonymous.FromMemory.BufferLength = (uint)readOnlyMemory.Length;
            chunk.Anonymous.FromMemory.pBuffer = handle.Pointer;

            currentChunk++;
        }
'@
$populateReplacement = @'
        DiagnosticPayloadAddresses = new nint[nChunks];
        DiagnosticPayloadOwners = new WeakReference[nChunks];
        foreach (var readOnlyMemory in buffer)
        {
            ref var handle = ref _handles[currentChunk];
            ref var chunk = ref pDataChunks[currentChunk];
            handle = readOnlyMemory.Pin();

            chunk.DataChunkType = HTTP_DATA_CHUNK_TYPE.HttpDataChunkFromMemory;
            chunk.Anonymous.FromMemory.BufferLength = (uint)readOnlyMemory.Length;
            chunk.Anonymous.FromMemory.pBuffer = handle.Pointer;
            DiagnosticPayloadAddresses[currentChunk] = (nint)handle.Pointer;
            object? payloadOwner = null;
            if (MemoryMarshal.TryGetArray(readOnlyMemory, out ArraySegment<byte> arraySegment) && arraySegment.Array is not null)
            {
                payloadOwner = arraySegment.Array;
            }
            else if (MemoryMarshal.TryGetMemoryManager<byte, MemoryManager<byte>>(readOnlyMemory, out var memoryManager, out _, out _))
            {
                payloadOwner = memoryManager;
            }
            if (payloadOwner is not null)
            {
                DiagnosticPayloadOwners[currentChunk] = new WeakReference(payloadOwner, trackResurrection: false);
            }

            currentChunk++;
        }
'@
$populateAnchor = & $normalize $populateAnchor
$populateReplacement = & $normalize $populateReplacement
if (([regex]::Matches($base,[regex]::Escape($populateAnchor.TrimEnd()))).Count -ne 1) { throw 'Expected one WriteSequence memory population loop.' }
$base = $base.Replace($populateAnchor.TrimEnd(),$populateReplacement.TrimEnd())

$writeChunksAnchor = '        return WriteChunks(requestHandler, nChunks, pDataChunks, out fCompletionExpected);'
if (([regex]::Matches($base,[regex]::Escape($writeChunksAnchor))).Count -ne 1) { throw 'Expected one WriteChunks return in WriteSequence.' }
$writeChunksReplacement = @'
        // Record every native write call, including calls that complete synchronously.
        // This lets TTD distinguish a deferred read of an expired stack range from a
        // later request legally reusing the same stack address inside its own API call.
        if (DiagnosticSequence > 0)
        {
            for (var index = 0; index < nChunks; index++)
            {
                Console.Error.WriteLine(
                    "IIS-NATIVE-PBUFFER-RANGE sequence=" + DiagnosticSequence.ToString(System.Globalization.CultureInfo.InvariantCulture) +
                    " index=" + index.ToString(System.Globalization.CultureInfo.InvariantCulture) +
                    " address=" + IisManagedTtdMarkers.Hex((nint)pDataChunks[index].Anonymous.FromMemory.pBuffer) +
                    " length=" + pDataChunks[index].Anonymous.FromMemory.BufferLength.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
        }

        var callSequence = DiagnosticSequence;
        if (callSequence > 0)
        {
            IisManagedTtdMarkers.MarkNativeCallEntry(callSequence);
        }

        var hr = WriteChunks(requestHandler, nChunks, pDataChunks, out fCompletionExpected);

        if (callSequence > 0)
        {
            IisManagedTtdMarkers.MarkNativeCallExit(callSequence);
            Console.Error.WriteLine(
                "IIS-NATIVE-API-CALL event=CALL sequence=" + callSequence +
                " descriptors=" + IisManagedTtdMarkers.Hex((nint)pDataChunks) +
                " chunks=" + nChunks +
                " descriptorSize=" + sizeof(HTTP_DATA_CHUNK) +
                " entryMarker=" + IisManagedTtdMarkers.Hex(IisManagedTtdMarkers.NativeCallEntryMarkerAddress(callSequence)) +
                " exitMarker=" + IisManagedTtdMarkers.Hex(IisManagedTtdMarkers.NativeCallExitMarkerAddress(callSequence)) +
                " threadId=" + Environment.CurrentManagedThreadId);
        }

        if (fCompletionExpected && callSequence > 0)
        {
            // Arm both stack and heap guard backing immediately after the native API
            // returns; managed-return markers separately classify this pre-return window.
            IisManagedTtdMarkers.ArmGuardPageAfterNativeReturn(callSequence);
        }
        return hr;
'@
$writeChunksReplacement = & $normalize $writeChunksReplacement
$base = $base.Replace($writeChunksAnchor,$writeChunksReplacement.TrimEnd())

$resetAnchor = '        _handles.AsSpan().Clear();'
if (([regex]::Matches($base,[regex]::Escape($resetAnchor))).Count -ne 1) { throw 'Expected one ResetOperation handle clear.' }
$base = $base.Replace($resetAnchor,$resetAnchor + $lf +
'        if (DiagnosticPending && DiagnosticSequence > 0)' + $lf +
'        {' + $lf +
'            IisManagedTtdMarkers.MarkPayloadGcComplete(DiagnosticSequence, DiagnosticPayloadAddresses, DiagnosticPayloadOwners);' + $lf +
'        }' + $lf +
'        DiagnosticDescriptorAddress = 0;' + $lf +
'        DiagnosticChunkCount = 0;' + $lf +
'        DiagnosticDescriptorSize = 0;' + $lf +
'        DiagnosticBufferLength = 0;' + $lf +
'        DiagnosticHeapArray = false;' + $lf +
'        DiagnosticPoisonApplied = false;' + $lf +
'        DiagnosticPoisonMarkerExists = false;' + $lf +
'        DiagnosticDescriptorSnapshot = null;' + $lf +
'        DiagnosticDescriptorArray = null;' + $lf +
'        DiagnosticSequence = 0;' + $lf +
'        DiagnosticPayloadAddresses = null;' + $lf +
'        DiagnosticPayloadOwners = null;' + $lf +
'        DiagnosticPending = false;')
$returnAnchor = '        bytes = bufferLength;' + $lf + '        return !completionExpected;'
if (([regex]::Matches($base,[regex]::Escape($returnAnchor))).Count -ne 1) { throw 'Expected one AsyncWriteOperationBase return boundary.' }
$returnReplacement = @'
        bytes = bufferLength;
        DiagnosticBufferLength = bufferLength;
        // Arm a test-only stale-stack overwrite. The write itself is scheduled only
        // after AsyncWriteOperationBase.InvokeOperation has returned to its caller.
        DiagnosticPoisonMarkerExists = completionExpected && !DiagnosticHeapArray &&
            System.IO.File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors");
        return !completionExpected;
'@
$returnReplacement = & $normalize $returnReplacement
$base = $base.Replace($returnAnchor,$returnReplacement.TrimEnd())

$freeAnchor = @'
    public override void FreeOperationResources(int hr, int bytes)
    {
        if (_handles != null)
        {
            // Free the handles
            foreach (var handle in _handles)
            {
                handle.Dispose();
            }
        }
    }
'@
$freeReplacement = @'
    public override unsafe void FreeOperationResources(int hr, int bytes)
    {
        if (_handles != null)
        {
            // Free the handles.
            foreach (var handle in _handles)
            {
                handle.Dispose();
            }
        }

        if (DiagnosticPending && DiagnosticSequence > 0)
        {
            // Exact boundary: all original MemoryHandle pins have been disposed.
            IisManagedTtdMarkers.MarkPayloadRelease(DiagnosticSequence);

            if (DiagnosticChunkCount == 112)
            {
                // Diagnostic-only relocation pressure for the production 112-chunk case.
                // _buffer still roots the memories, so Pin() below reports their current addresses.
                System.Runtime.GCSettings.LargeObjectHeapCompactionMode =
                    System.Runtime.GCLargeObjectHeapCompactionMode.CompactOnce;
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);

                var index = 0;
                foreach (var memory in _buffer)
                {
                    var probeHandle = memory.Pin();
                    try
                    {
                        var oldAddress = DiagnosticPayloadAddresses != null && index < DiagnosticPayloadAddresses.Length
                            ? DiagnosticPayloadAddresses[index]
                            : 0;
                        var newAddress = (nint)probeHandle.Pointer;
                        Console.Error.WriteLine(
                            "IIS-PBUFFER-GC-RELOCATION sequence=" + DiagnosticSequence.ToString(System.Globalization.CultureInfo.InvariantCulture) +
                            " index=" + index.ToString(System.Globalization.CultureInfo.InvariantCulture) +
                            " old=" + IisManagedTtdMarkers.Hex(oldAddress) +
                            " current=" + IisManagedTtdMarkers.Hex(newAddress) +
                            " moved=" + (oldAddress != newAddress).ToString().ToLowerInvariant());
                    }
                    finally
                    {
                        probeHandle.Dispose();
                    }
                    index++;
                }
            }

        }
    }
'@
$freeAnchor = & $normalize $freeAnchor
$freeReplacement = & $normalize $freeReplacement
if (([regex]::Matches($base,[regex]::Escape($freeAnchor.TrimEnd()))).Count -ne 1) { throw 'Expected one FreeOperationResources body.' }
$base = $base.Replace($freeAnchor.TrimEnd(),$freeReplacement.TrimEnd())

[IO.File]::WriteAllText($basePath,$base,[Text.UTF8Encoding]::new($false))

$operation = [IO.File]::ReadAllText($operationPath).Replace($crlf,$lf)
$usingAnchor = 'using Microsoft.AspNetCore.Connections;'
if (([regex]::Matches($operation,[regex]::Escape($usingAnchor))).Count -ne 1) { throw 'Expected AsyncIOOperation using anchor.' }
$operation = $operation.Replace($usingAnchor,$usingAnchor + $lf + 'using Windows.Win32.Networking.HttpServer;')
$probeFieldAnchor = '    private Exception? _exception;'
if (([regex]::Matches($operation,[regex]::Escape($probeFieldAnchor))).Count -ne 1) { throw 'Expected one AsyncIOOperation exception field.' }
$operation = $operation.Replace($probeFieldAnchor,$probeFieldAnchor + $lf + '    private int _fiberProbeMemoryPending;')
$probeMethodAnchor = '    public virtual void FreeOperationResources(int hr, int bytes) { }'
if (([regex]::Matches($operation,[regex]::Escape($probeMethodAnchor))).Count -ne 1) { throw 'Expected one AsyncIOOperation resource method.' }
$probeMethodReplacement = $probeMethodAnchor + $lf + '    internal void MarkFiberProbeMemoryPending() => Volatile.Write(ref _fiberProbeMemoryPending, 1);'
$operation = $operation.Replace($probeMethodAnchor,$probeMethodReplacement)
$completeEntryAnchor = '    public AsyncContinuation Complete(int hr, int bytes)' + $lf + '    {'
if (([regex]::Matches($operation,[regex]::Escape($completeEntryAnchor))).Count -ne 1) { throw 'Expected one AsyncIOOperation.Complete entry.' }
$completeEntryReplacement = $completeEntryAnchor + $lf +
'        if (Volatile.Read(ref _fiberProbeMemoryPending) != 0)' + $lf +
'        {' + $lf +
'            IisFiberProbeNative.MarkCompletionEntered();' + $lf +
'        }'
$operation = $operation.Replace($completeEntryAnchor,$completeEntryReplacement)

$probeReleaseAnchor = '        FreeOperationResources(hr, bytes);'
if (([regex]::Matches($operation,[regex]::Escape($probeReleaseAnchor))).Count -ne 1) { throw 'Expected one AsyncIOOperation completion resource release.' }
$probeReleaseReplacement = @'
        FreeOperationResources(hr, bytes);

        if (Interlocked.Exchange(ref _fiberProbeMemoryPending, 0) != 0)
        {
            var released = IisFiberProbeNative.ReleaseAll();
            Console.Error.WriteLine("IIS-FIBER-PROBE-RELEASE completion=true releasedAllocations=" +
                released.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
'@
$probeReleaseReplacement = & $normalize $probeReleaseReplacement
$operation = $operation.Replace($probeReleaseAnchor,$probeReleaseReplacement.TrimEnd())
$invokeSignature = 'public AsyncContinuation? Invoke()'
if (([regex]::Matches($operation,[regex]::Escape($invokeSignature))).Count -ne 1) { throw 'Expected one AsyncIOOperation.Invoke signature.' }
$operation = $operation.Replace($invokeSignature,'public unsafe AsyncContinuation? Invoke()')
if ($operation.Contains('IIS-MANAGED-ONLY-TTD')) { throw 'AsyncIOOperation already instrumented.' }
$invokeAnchor = @'
        if (InvokeOperation(out var hr, out var bytes))
        {
            return Complete(hr, bytes);
        }
        return null;
'@
$invokeAnchor = & $normalize $invokeAnchor
if (([regex]::Matches($operation,[regex]::Escape($invokeAnchor.TrimEnd()))).Count -ne 1) { throw 'Expected one AsyncIOOperation.Invoke body.' }
$invokeReplacement = @'
        var completed = InvokeOperation(out var hr, out var bytes);
        if (!completed && this is AsyncWriteOperationBase returnedWriteOperation)
        {
            // First diagnostic operation after the stackalloc-owning method returns.
            // TTD uses this as the exact start of the post-return observation window.
            IisManagedTtdMarkers.MarkInvokeOperationReturn(returnedWriteOperation);
        }
        if (completed)
        {
            return Complete(hr, bytes);
        }

        // Immediately after InvokeOperation returns, validate only the fields
        // IIS consumes from each original HTTP_DATA_CHUNK. Padding or unrelated
        // stack slots may have changed during the callee epilogue; requiring every
        // byte to match was too strict and hid any still-live descriptor fields.
        if (this is AsyncWriteOperationBase writeOperation &&
            writeOperation.DiagnosticPoisonMarkerExists &&
            writeOperation.DiagnosticDescriptorSnapshot is byte[] snapshot &&
            writeOperation.DiagnosticDescriptorAddress != 0 &&
            writeOperation.DiagnosticChunkCount > 0 &&
            writeOperation.DiagnosticDescriptorSize == sizeof(HTTP_DATA_CHUNK) &&
            snapshot.Length == checked(writeOperation.DiagnosticChunkCount * writeOperation.DiagnosticDescriptorSize))
        {
            var sequence = writeOperation.DiagnosticSequence;
            var completionAlreadyEntered = sequence > 0 &&
                System.Threading.Volatile.Read(ref IisManagedTtdMarkers.CompletionEntryMarkers[sequence]) == sequence;
            if (!completionAlreadyEntered)
            {
                var verifiedDescriptors = 0;
                var typeMismatch = 0;
                var lengthMismatch = 0;
                var pointerMismatch = 0;
                var currentDescriptors = (HTTP_DATA_CHUNK*)writeOperation.DiagnosticDescriptorAddress;
                fixed (byte* snapshotBase = snapshot)
                {
                    var expectedDescriptors = (HTTP_DATA_CHUNK*)snapshotBase;
                    var replacementBuffer = (void*)IisManagedTtdMarkers.ReplacementPayloadAddress;
                    for (var index = 0; index < writeOperation.DiagnosticChunkCount; index++)
                    {
                        if (currentDescriptors[index].DataChunkType != expectedDescriptors[index].DataChunkType ||
                            currentDescriptors[index].DataChunkType != HTTP_DATA_CHUNK_TYPE.HttpDataChunkFromMemory)
                        {
                            typeMismatch++;
                            continue;
                        }

                        if (currentDescriptors[index].Anonymous.FromMemory.BufferLength !=
                            expectedDescriptors[index].Anonymous.FromMemory.BufferLength)
                        {
                            lengthMismatch++;
                            continue;
                        }

                        if (currentDescriptors[index].Anonymous.FromMemory.pBuffer !=
                            expectedDescriptors[index].Anonymous.FromMemory.pBuffer)
                        {
                            pointerMismatch++;
                            continue;
                        }

                        verifiedDescriptors++;
                        currentDescriptors[index].Anonymous.FromMemory.pBuffer = replacementBuffer;
                    }
                }

                if (verifiedDescriptors > 0)
                {
                    writeOperation.DiagnosticPoisonApplied = true;
                    Console.Error.WriteLine("IIS-POST-RETURN-STACK-DESCRIPTOR-REPLACED-INLINE sequence=" +
                        sequence + " descriptors=0x" +
                        unchecked((ulong)writeOperation.DiagnosticDescriptorAddress).ToString("X", System.Globalization.CultureInfo.InvariantCulture) +
                        " chunks=" + writeOperation.DiagnosticChunkCount +
                        " verifiedDescriptors=" + verifiedDescriptors +
                        " typeMismatch=" + typeMismatch +
                        " lengthMismatch=" + lengthMismatch +
                        " pointerMismatch=" + pointerMismatch +
                        " replacement=Z stage=immediately-after-InvokeOperation-return");
                }
                else
                {
                    Console.Error.WriteLine("IIS-POST-RETURN-STACK-DESCRIPTOR-REPLACE-SKIPPED-INLINE sequence=" +
                        sequence + " reason=no-matching-native-fields" +
                        " typeMismatch=" + typeMismatch +
                        " lengthMismatch=" + lengthMismatch +
                        " pointerMismatch=" + pointerMismatch);
                }
            }
            else
            {
                Console.Error.WriteLine("IIS-POST-RETURN-STACK-DESCRIPTOR-REPLACE-SKIPPED-INLINE sequence=" +
                    sequence + " reason=completion-already-entered");
            }
        }
        return null;
'@
$invokeReplacement = & $normalize $invokeReplacement
$operation = $operation.Replace($invokeAnchor.TrimEnd(),$invokeReplacement.TrimEnd())
[IO.File]::WriteAllText($operationPath,$operation,[Text.UTF8Encoding]::new($false))

$write = [IO.File]::ReadAllText($writePath).Replace($crlf,$lf)
if ($write.Contains('IIS-FIBER-STALE-DESCRIPTOR-PROBE')) { throw 'AsyncIOEngine.Write.cs already Fiber-probe instrumented.' }
$writeUsingAnchor = 'using Windows.Win32.Networking.HttpServer;'
if (([regex]::Matches($write,[regex]::Escape($writeUsingAnchor))).Count -ne 1) { throw 'Expected AsyncIOEngine.Write.cs using anchor.' }
$write = $write.Replace($writeUsingAnchor,$writeUsingAnchor + $lf + 'using System.Runtime.InteropServices;')

$writeFieldAnchor = '        private readonly AsyncIOEngine _engine;'
if (([regex]::Matches($write,[regex]::Escape($writeFieldAnchor))).Count -ne 1) { throw 'Expected one AsyncWriteOperation engine field.' }
$write = $write.Replace($writeFieldAnchor,$writeFieldAnchor + $lf + '        private static int _fiberProbeUsed; // IIS-FIBER-STALE-DESCRIPTOR-PROBE')

$writeCallAnchor = '            return NativeMethods.HttpWriteResponseBytes(requestHandler, dataChunks, chunkCount, out completionExpected);'
if (([regex]::Matches($write,[regex]::Escape($writeCallAnchor))).Count -ne 1) { throw 'Expected one HttpWriteResponseBytes call in AsyncIOEngine.Write.cs.' }
$writeCallReplacement = @'
            if (chunkCount > 0 && chunkCount < 128 &&
                System.IO.File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-fiber-stale-descriptor-probe") &&
                Interlocked.CompareExchange(ref _fiberProbeUsed, 1, 0) == 0)
            {
                var probeHr = IisFiberProbeNative.Write(requestHandler, dataChunks, (uint)chunkCount,
                    out completionExpected, out var descriptorAddress, out var replacementBase,
                    out var fiberReturnMarkerAddress, out var flags);
                Console.Error.WriteLine("IIS-FIBER-PROBE hr=0x" +
                    unchecked((uint)probeHr).ToString("X8", System.Globalization.CultureInfo.InvariantCulture) +
                    " pending=" + completionExpected +
                    " sequence=" + DiagnosticSequence.ToString(System.Globalization.CultureInfo.InvariantCulture) +
                    " descriptor=0x" + descriptorAddress.ToString("X", System.Globalization.CultureInfo.InvariantCulture) +
                    " replacementBase=0x" + replacementBase.ToString("X", System.Globalization.CultureInfo.InvariantCulture) +
                    " fiberReturnMarker=0x" + fiberReturnMarkerAddress.ToString("X", System.Globalization.CultureInfo.InvariantCulture) +
                    " flags=0x" + flags.ToString("X", System.Globalization.CultureInfo.InvariantCulture) +
                    " chunks=" + chunkCount);
                if (completionExpected && (flags & 0x3E) == 0x3E)
                {
                    MarkFiberProbeMemoryPending();
                }
                else if (!completionExpected)
                {
                    // Synchronous writes do not consume the async descriptor lifetime.
                    // Allow the next write to be probed until we catch a pending stack write.
                    Interlocked.Exchange(ref _fiberProbeUsed, 0);
                }
                return probeHr;
            }

            return NativeMethods.HttpWriteResponseBytes(requestHandler, dataChunks, chunkCount, out completionExpected);
'@
$writeCallReplacement = & $normalize $writeCallReplacement
$write = $write.Replace($writeCallAnchor,$writeCallReplacement.TrimEnd())

$probeClass = @'
 
// IIS-FIBER-STALE-DESCRIPTOR-PROBE
// This test-only path submits descriptors from a disposable native Fiber stack,
// then reuses the exact stack address while the IIS asynchronous write is pending.
internal static unsafe class IisFiberProbeNative
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int FiberWriteDelegate(
        nint handler,
        HTTP_DATA_CHUNK* source,
        uint count,
        out int completionExpected,
        out nuint descriptorAddress,
        out nuint replacementBase,
        out nuint fiberReturnMarkerAddress,
        out uint flags);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int FiberReleaseDelegate();

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int FiberSelfTestDelegate();

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void FiberMarkCompletionDelegate();

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int FiberGetGuardEventDelegate(
        out nuint faultAddress,
        out nuint instructionPointer,
        out uint accessKind,
        out uint threadId,
        out uint completionEntered,
        out uint descriptorAccess,
        [Out, MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder modulePath,
        uint modulePathCapacity);

    private static readonly object LoadGate = new();
    private static nint _module;
    private static FiberWriteDelegate? _write;
    private static FiberReleaseDelegate? _release;
    private static FiberSelfTestDelegate? _selfTest;
    private static FiberMarkCompletionDelegate? _markCompletionEntered;
    private static FiberGetGuardEventDelegate? _getGuardEvent;
    private static FiberGetGuardEventDelegate? _getPreCallGuardEvent;

    private static void EnsureLoaded()
    {
        if (_module != 0)
        {
            return;
        }
        lock (LoadGate)
        {
            if (_module != 0)
            {
                return;
            }
            var fullPath = System.IO.Path.Combine(AppContext.BaseDirectory, "IisFiberProbe.dll");
            if (!System.IO.File.Exists(fullPath))
            {
                throw new DllNotFoundException("IIS Fiber probe DLL missing: " + fullPath);
            }

            var module = NativeLibrary.Load(fullPath);
            try
            {
                _write = Marshal.GetDelegateForFunctionPointer<FiberWriteDelegate>(
                    NativeLibrary.GetExport(module, "IisFiberProbeWriteWithStackReclaim"));
                _release = Marshal.GetDelegateForFunctionPointer<FiberReleaseDelegate>(
                    NativeLibrary.GetExport(module, "IisFiberProbeReleaseAll"));
                _selfTest = Marshal.GetDelegateForFunctionPointer<FiberSelfTestDelegate>(
                    NativeLibrary.GetExport(module, "IisFiberProbeSelfTest"));
                _markCompletionEntered = Marshal.GetDelegateForFunctionPointer<FiberMarkCompletionDelegate>(
                    NativeLibrary.GetExport(module, "IisFiberProbeMarkCompletionEntered"));
                _getGuardEvent = Marshal.GetDelegateForFunctionPointer<FiberGetGuardEventDelegate>(
                    NativeLibrary.GetExport(module, "IisFiberProbeGetGuardEvent"));
                _getPreCallGuardEvent = Marshal.GetDelegateForFunctionPointer<FiberGetGuardEventDelegate>(
                    NativeLibrary.GetExport(module, "IisFiberProbeGetPreCallGuardEvent"));
                if (_selfTest!() != 1)
                {
                    throw new InvalidOperationException("Native PAGE_GUARD self-test failed.");
                }
                Console.Error.WriteLine("IIS-FIBER-PROBE-GUARD-SELFTEST=PASS");
                _module = module;
            }
            catch
            {
                NativeLibrary.Free(module);
                throw;
            }
        }
    }

    internal static int Write(
        NativeSafeHandle requestHandler,
        HTTP_DATA_CHUNK* source,
        uint count,
        out bool completionExpected,
        out nuint descriptorAddress,
        out nuint replacementBase,
        out nuint fiberReturnMarkerAddress,
        out uint flags)
    {
        EnsureLoaded();
        var addedRef = false;
        int pending;
        try
        {
            requestHandler.DangerousAddRef(ref addedRef);
            var hr = _write!(requestHandler.DangerousGetHandle(), source, count,
                out pending, out descriptorAddress, out replacementBase, out fiberReturnMarkerAddress, out flags);
            completionExpected = pending != 0;
            return hr;
        }
        finally
        {
            if (addedRef)
            {
                requestHandler.DangerousRelease();
            }
        }
    }

    internal static void MarkCompletionEntered()
    {
        if (_module != 0)
        {
            _markCompletionEntered!();
        }
    }

    private static void LogGuardEvent(string phase, FiberGetGuardEventDelegate getter)
    {
        var modulePath = new System.Text.StringBuilder(512);
        var found = getter(
            out var faultAddress,
            out var instructionPointer,
            out var accessKind,
            out var threadId,
            out var completionEntered,
            out var descriptorAccess,
            modulePath,
            (uint)modulePath.Capacity);

        if (found > 0)
        {
            var accessName = accessKind == 0 ? "READ" :
                accessKind == 1 ? "WRITE" :
                accessKind == 8 ? "EXECUTE" : "OTHER";
            Console.Error.WriteLine(
                "IIS-FIBER-PROBE-ACCESS phase=" + phase +
                " address=0x" + faultAddress.ToString("X", System.Globalization.CultureInfo.InvariantCulture) +
                " ip=0x" + instructionPointer.ToString("X", System.Globalization.CultureInfo.InvariantCulture) +
                " access=" + accessName +
                " thread=" + threadId.ToString(System.Globalization.CultureInfo.InvariantCulture) +
                " completionEntered=" + (completionEntered != 0) +
                " targetDescriptor=" + (descriptorAccess != 0) +
                " module=" + modulePath);
        }
        else
        {
            Console.Error.WriteLine("IIS-FIBER-PROBE-ACCESS phase=" + phase + " count=0 status=" + found);
        }
    }

    internal static int ReleaseAll()
    {
        if (_module == 0)
        {
            return 0;
        }

        LogGuardEvent("DURING_NATIVE_CALL", _getPreCallGuardEvent!);
        LogGuardEvent("AFTER_NATIVE_RETURN_PENDING", _getGuardEvent!);
        return _release!();
    }
}
'@
$probeClass = & $normalize $probeClass
$write += $probeClass
[IO.File]::WriteAllText($writePath,$write,[Text.UTF8Encoding]::new($false))


$engine = [IO.File]::ReadAllText($enginePath).Replace($crlf,$lf)
if ($engine.Contains('IIS-MANAGED-ONLY-TTD')) { throw 'AsyncIOEngine already instrumented.' }
$runPendingAnchor = @'
                var completed = ioOperation.Invoke() != null;

                // operation went async
                if (!completed)
                {
                    _runningOperation = ioOperation;
                }
'@
$runPendingReplacement = @'
                var completed = ioOperation.Invoke() != null;

                // Mark the exact return boundary after the operation has gone pending.
                if (!completed)
                {
                    if (ioOperation is AsyncWriteOperationBase writeOperation)
                    {
                        IisManagedTtdMarkers.MarkPendingReturn(writeOperation);
                    }

                    _runningOperation = ioOperation;
                }
'@
$runPendingAnchor = & $normalize $runPendingAnchor
$runPendingReplacement = & $normalize $runPendingReplacement
if (([regex]::Matches($engine,[regex]::Escape($runPendingAnchor.TrimEnd()))).Count -ne 1) {
    throw 'Expected one AsyncIOEngine.Run initial invocation branch.'
}
$engine = $engine.Replace($runPendingAnchor.TrimEnd(),$runPendingReplacement.TrimEnd())

$nextPendingAnchor = @'
                    nextContinuation = next.Invoke();

                    // operation went async
                    if (nextContinuation == null)
                    {
                        _runningOperation = next;
                    }
'@
$nextPendingReplacement = @'
                    nextContinuation = next.Invoke();

                    // Mark queued writes whose native call also returns pending.
                    if (nextContinuation == null)
                    {
                        if (next is AsyncWriteOperationBase queuedWriteOperation)
                        {
                            IisManagedTtdMarkers.MarkPendingReturn(queuedWriteOperation);
                        }

                        _runningOperation = next;
                    }
'@
$nextPendingAnchor = & $normalize $nextPendingAnchor
$nextPendingReplacement = & $normalize $nextPendingReplacement
if (([regex]::Matches($engine,[regex]::Escape($nextPendingAnchor.TrimEnd()))).Count -ne 1) {
    throw 'Expected one AsyncIOEngine.Run queued invocation branch.'
}
$engine = $engine.Replace($nextPendingAnchor.TrimEnd(),$nextPendingReplacement.TrimEnd())

$notifyAnchor = '    public void NotifyCompletion(int hr, int bytes)' + $lf + '    {'
if (([regex]::Matches($engine,[regex]::Escape($notifyAnchor))).Count -ne 1) { throw 'Expected one NotifyCompletion declaration.' }
$engine = $engine.Replace($notifyAnchor,$notifyAnchor + $lf +
'        var diagnosticSequence = 0;')
$assertAnchor = '            Debug.Assert(_runningOperation != null);'
if (([regex]::Matches($engine,[regex]::Escape($assertAnchor))).Count -ne 1) { throw 'Expected one NotifyCompletion running-operation assertion.' }
$engine = $engine.Replace($assertAnchor,$assertAnchor + $lf +
'            if (_runningOperation is AsyncWriteOperationBase writeOperation)' + $lf +
'            {' + $lf +
'                diagnosticSequence = writeOperation.DiagnosticSequence;' + $lf +
'                IisManagedTtdMarkers.MarkCompletionEntry(diagnosticSequence);' + $lf +
'            }')
$completeAnchor = '            continuation = _runningOperation.Complete(hr, bytes);'
if (([regex]::Matches($engine,[regex]::Escape($completeAnchor))).Count -ne 1) { throw 'Expected one NotifyCompletion operation Complete call.' }
$engine = $engine.Replace($completeAnchor,$completeAnchor + $lf +
'            IisManagedTtdMarkers.MarkCompletionExit(diagnosticSequence);')
[IO.File]::WriteAllText($enginePath,$engine,[Text.UTF8Encoding]::new($false))

# WebSocket writes bypass AsyncIOEngine.NotifyCompletion and complete through the
# unmanaged WriteCallback. Mark the same callback interval there as well.
$webSocketWrite = [IO.File]::ReadAllText($webSocketWritePath).Replace($crlf,$lf)
if ($webSocketWrite.Contains('IIS-MANAGED-ONLY-TTD')) { throw 'WebSocket write callback already instrumented.' }
$webSocketCallbackAnchor = @'
            NativeMethods.HttpGetCompletionInfo(completionInfo, out var cbBytes, out var hr);

            var continuation = context.Complete(hr, cbBytes);
            continuation.Invoke();
'@
$webSocketCallbackAnchor = & $normalize $webSocketCallbackAnchor
if (([regex]::Matches($webSocketWrite,[regex]::Escape($webSocketCallbackAnchor.TrimEnd()))).Count -ne 1) {
    throw 'Expected one WebSocketWriteOperation.WriteCallback completion body.'
}
$webSocketCallbackReplacement = @'
            // IIS-MANAGED-ONLY-TTD: mark completion as the first managed callback action.
            var diagnosticSequence = context.DiagnosticSequence;
            IisManagedTtdMarkers.MarkCompletionEntry(diagnosticSequence);
            NativeMethods.HttpGetCompletionInfo(completionInfo, out var cbBytes, out var hr);

            var continuation = context.Complete(hr, cbBytes);
            continuation.Invoke();
            IisManagedTtdMarkers.MarkCompletionExit(diagnosticSequence);
'@
$webSocketCallbackReplacement = & $normalize $webSocketCallbackReplacement
$webSocketWrite = $webSocketWrite.Replace($webSocketCallbackAnchor.TrimEnd(),$webSocketCallbackReplacement.TrimEnd())
[IO.File]::WriteAllText($webSocketWritePath,$webSocketWrite,[Text.UTF8Encoding]::new($false))

$markerSource = @'
// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.

using System.Runtime.InteropServices;
using System.Runtime.CompilerServices;
using Windows.Win32.Networking.HttpServer;

namespace Microsoft.AspNetCore.Server.IIS.Core.IO;

// IIS-MANAGED-ONLY-TTD
// Marker arrays stay pinned for exact managed lifetime markers. A separate native
// VEH DLL records PAGE_GUARD accesses; ANCM itself remains unmodified.
internal static class IisManagedTtdMarkers
{
#pragma warning disable SYSLIB1054, IDE0011 // Test-only Win32 guard-page helpers and compact checks.
    private static readonly object DiagnosticLogGate = new();
    private const uint PageReadWrite = 0x04;
    private const uint PageGuard = 0x100;
    private const uint FileMapAllAccess = 0xF001F;
    private static readonly nint InvalidHandleValue = new(-1);
    private const uint GetModuleHandleExFlagUnchangedRefCount = 0x2;
    private const uint GetModuleHandleExFlagFromAddress = 0x4;

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeGuardEvent
    {
        public int Count;
        public int AccessKind;
        public uint ThreadId;
        public uint Reserved;
        public nuint FaultAddress;
        public nuint InstructionPointer;
        public int CompletionEntered;
        public int LifetimeEnded;
        public int PoisonApplied;
        public int Reserved2;
    }

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GuardProbeInstallDelegate();

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GuardProbeRegisterDelegate(int sequence, nint address, nuint size);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GuardProbeSetPhaseDelegate(int sequence, int value);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GuardProbeGetCountDelegate(int sequence);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GuardProbeTriggerReadDelegate(int sequence);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private delegate bool GuardProbeGetEventDelegate(int sequence, int phase, out NativeGuardEvent destination);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GuardProbeUnregisterDelegate(int sequence);

    private static readonly object GuardProbeLoadGate = new();
    private static nint _guardProbeModule;
    private static GuardProbeInstallDelegate? _guardProbeInstall;
    private static GuardProbeRegisterDelegate? _guardProbeRegister;
    private static GuardProbeSetPhaseDelegate? _guardProbeSetLifetimeEnded;
    private static GuardProbeSetPhaseDelegate? _guardProbeSetPoisonApplied;
    private static GuardProbeSetPhaseDelegate? _guardProbeSetCompletionEntered;
    private static GuardProbeSetPhaseDelegate? _guardProbeSetSelfTestActive;
    private static GuardProbeGetCountDelegate? _guardProbeGetSelfTestCount;
    private static GuardProbeTriggerReadDelegate? _guardProbeTriggerRead;
    private static GuardProbeGetCountDelegate? _guardProbeGetPreReturnCount;
    private static GuardProbeGetEventDelegate? _guardProbeGetEvent;
    private static GuardProbeUnregisterDelegate? _guardProbeUnregister;

    private static void EnsureNativeGuardProbeLoaded()
    {
        if (_guardProbeModule != 0) return;
        lock (GuardProbeLoadGate)
        {
            if (_guardProbeModule != 0) return;
            var fullPath = System.IO.Path.Combine(AppContext.BaseDirectory, "IisGuardProbe.dll");
            if (!System.IO.File.Exists(fullPath))
            {
                throw new DllNotFoundException($"Native guard-probe DLL does not exist in the IIS app base directory: {fullPath}");
            }

            var module = NativeLibrary.Load(fullPath);
            try
            {
                _guardProbeInstall = Marshal.GetDelegateForFunctionPointer<GuardProbeInstallDelegate>(NativeLibrary.GetExport(module, "GuardProbeInstall"));
                _guardProbeRegister = Marshal.GetDelegateForFunctionPointer<GuardProbeRegisterDelegate>(NativeLibrary.GetExport(module, "GuardProbeRegister"));
                _guardProbeSetLifetimeEnded = Marshal.GetDelegateForFunctionPointer<GuardProbeSetPhaseDelegate>(NativeLibrary.GetExport(module, "GuardProbeSetLifetimeEnded"));
                _guardProbeSetPoisonApplied = Marshal.GetDelegateForFunctionPointer<GuardProbeSetPhaseDelegate>(NativeLibrary.GetExport(module, "GuardProbeSetPoisonApplied"));
                _guardProbeSetCompletionEntered = Marshal.GetDelegateForFunctionPointer<GuardProbeSetPhaseDelegate>(NativeLibrary.GetExport(module, "GuardProbeSetCompletionEntered"));
                _guardProbeSetSelfTestActive = Marshal.GetDelegateForFunctionPointer<GuardProbeSetPhaseDelegate>(NativeLibrary.GetExport(module, "GuardProbeSetSelfTestActive"));
                _guardProbeGetSelfTestCount = Marshal.GetDelegateForFunctionPointer<GuardProbeGetCountDelegate>(NativeLibrary.GetExport(module, "GuardProbeGetSelfTestCount"));
                _guardProbeTriggerRead = Marshal.GetDelegateForFunctionPointer<GuardProbeTriggerReadDelegate>(NativeLibrary.GetExport(module, "GuardProbeTriggerRead"));
                _guardProbeGetPreReturnCount = Marshal.GetDelegateForFunctionPointer<GuardProbeGetCountDelegate>(NativeLibrary.GetExport(module, "GuardProbeGetPreReturnCount"));
                _guardProbeGetEvent = Marshal.GetDelegateForFunctionPointer<GuardProbeGetEventDelegate>(NativeLibrary.GetExport(module, "GuardProbeGetEvent"));
                _guardProbeUnregister = Marshal.GetDelegateForFunctionPointer<GuardProbeUnregisterDelegate>(NativeLibrary.GetExport(module, "GuardProbeUnregister"));
                _guardProbeModule = module;
                Log($"IIS-GUARD-NATIVE-LOADED path={fullPath} result=PASS");
            }
            catch
            {
                NativeLibrary.Free(module);
                throw;
            }
        }
    }

    private static int GuardProbeInstall()
    {
        EnsureNativeGuardProbeLoaded();
        return _guardProbeInstall!();
    }

    private static int GuardProbeRegister(int sequence, nint address, nuint size)
    {
        EnsureNativeGuardProbeLoaded();
        return _guardProbeRegister!(sequence, address, size);
    }

    private static int GuardProbeSetLifetimeEnded(int sequence, int value)
    {
        EnsureNativeGuardProbeLoaded();
        return _guardProbeSetLifetimeEnded!(sequence, value);
    }

    private static int GuardProbeSetPoisonApplied(int sequence, int value)
    {
        EnsureNativeGuardProbeLoaded();
        return _guardProbeSetPoisonApplied!(sequence, value);
    }

    private static int GuardProbeSetCompletionEntered(int sequence, int value)
    {
        EnsureNativeGuardProbeLoaded();
        return _guardProbeSetCompletionEntered!(sequence, value);
    }

    private static int GuardProbeSetSelfTestActive(int sequence, int value)
    {
        EnsureNativeGuardProbeLoaded();
        return _guardProbeSetSelfTestActive!(sequence, value);
    }

    private static int GuardProbeTriggerRead(int sequence)
    {
        EnsureNativeGuardProbeLoaded();
        return _guardProbeTriggerRead!(sequence);
    }

    private static int GuardProbeGetSelfTestCount(int sequence)
    {
        EnsureNativeGuardProbeLoaded();
        return _guardProbeGetSelfTestCount!(sequence);
    }

    private static int GuardProbeGetPreReturnCount(int sequence)
    {
        EnsureNativeGuardProbeLoaded();
        return _guardProbeGetPreReturnCount!(sequence);
    }

    private static bool GuardProbeGetEvent(int sequence, int phase, out NativeGuardEvent destination)
    {
        EnsureNativeGuardProbeLoaded();
        return _guardProbeGetEvent!(sequence, phase, out destination);
    }

    private static int GuardProbeUnregister(int sequence)
    {
        EnsureNativeGuardProbeLoaded();
        return _guardProbeUnregister!(sequence);
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileMappingW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern nint CreateFileMappingW(nint fileHandle, nint securityAttributes, uint protect, uint maximumSizeHigh, uint maximumSizeLow, string? name);

    [DllImport("kernel32.dll", EntryPoint = "MapViewOfFile", ExactSpelling = true, SetLastError = true)]
    private static extern nint MapViewOfFile(nint mappingHandle, uint desiredAccess, uint fileOffsetHigh, uint fileOffsetLow, nuint bytesToMap);

    [DllImport("kernel32.dll", EntryPoint = "UnmapViewOfFile", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnmapViewOfFile(nint baseAddress);

    [DllImport("kernel32.dll", EntryPoint = "CloseHandle", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool VirtualProtect(nint address, nuint size, uint newProtect, out uint oldProtect);

    [DllImport("kernel32.dll", EntryPoint = "GetModuleHandleExW", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetModuleHandleExW(uint flags, nint address, out nint moduleHandle);

    [DllImport("kernel32.dll", EntryPoint = "GetModuleFileNameW", ExactSpelling = true, SetLastError = true)]
    private static extern unsafe uint GetModuleFileNameW(nint moduleHandle, char* fileName, uint size);

    private sealed class GuardPageState
    {
        // IIS receives Address, which has PAGE_GUARD. The harness mutates the same
        // physical descriptor pages through WritableAlias, whose PTE stays writable.
        internal readonly nint Address;
        internal readonly nint WritableAlias;
        internal readonly nint MappingHandle;
        internal readonly nuint Size;
        internal readonly object Gate = new();
        internal bool Protected;
        internal bool CompletionEntered;
        internal int DescriptorLifetimeEnded;
        internal GCHandle ReplacementPayloadPin;
        internal bool DescriptorPoisonApplied;
        internal int DescriptorPoisonChunks;
        internal int DescriptorPoisonBytes;
        internal byte[]? LifetimeBaseline;
        internal byte[]? PoisonSnapshot;
        internal int PrePoisonMutationBytes;

        internal GuardPageState(nint address, nint writableAlias, nint mappingHandle, nuint size)
        {
            Address = address;
            WritableAlias = writableAlias;
            MappingHandle = mappingHandle;
            Size = size;
        }
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<int, GuardPageState> GuardPages = new();

    private static void EnsureGuardPageExceptionHandler()
    {
        // The VEH itself is implemented in native C++; it never calls into the CLR
        // during Windows exception dispatch. This is intentionally not a managed delegate.
        if (GuardProbeInstall() == 0)
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Native GuardProbeInstall failed.");
        }
    }

    private static unsafe string ModuleNameForAddress(nint address)
    {
        if (address == 0 || !GetModuleHandleExW(GetModuleHandleExFlagUnchangedRefCount | GetModuleHandleExFlagFromAddress, address, out var moduleHandle))
        {
            return "<unmapped>";
        }

        char* path = stackalloc char[1024];
        var length = GetModuleFileNameW(moduleHandle, path, 1024);
        return length == 0 ? "<module-name-unavailable>" : System.IO.Path.GetFileName(new string(path, 0, (int)length));
    }

    private static void Log(string message)
    {
        // Emit to IIS stdout as a fallback; the app base-directory log may not be writable
        // under every in-process hosting identity even when stdout logging is enabled.
        try
        {
            Console.Error.WriteLine(message);
        }
        catch
        {
            // Diagnostics must never change the tested operation.
        }

        try
        {
            var logPath = System.IO.Path.Combine(AppContext.BaseDirectory, "logs", "iis-lifetime-diagnostics.log");
            lock (DiagnosticLogGate)
            {
                System.IO.File.AppendAllText(logPath, message + System.Environment.NewLine);
            }
        }
        catch
        {
            // Diagnostic logging must never change the tested operation.
        }
    }

    private const int MaxOperations = 4096;

    // A permanently pinned, valid replacement payload lets the test detect deferred
    // descriptor reads without passing invalid pointers to IIS/HTTP.sys.
    private static byte[] CreateReplacementPayload()
    {
        var payload = new byte[16 * 1024 * 1024];
        Array.Fill(payload, (byte)'Z');
        return payload;
    }
    private static readonly byte[] ReplacementPayload = CreateReplacementPayload();
    private static readonly GCHandle ReplacementPayloadPin = GCHandle.Alloc(ReplacementPayload, GCHandleType.Pinned);
    internal static readonly nint ReplacementPayloadAddress = ReplacementPayloadPin.AddrOfPinnedObject();

    private static readonly int[] ReturnMarkers = new int[MaxOperations + 1];
    private static readonly int[] PostGcMarkers = new int[MaxOperations + 1];
    internal static readonly int[] CompletionEntryMarkers = new int[MaxOperations + 1];
    private static readonly int[] CompletionExitMarkers = new int[MaxOperations + 1];
    private static readonly int[] PayloadReleaseMarkers = new int[MaxOperations + 1];
    private static readonly int[] PayloadGcCompleteMarkers = new int[MaxOperations + 1];
    private static readonly int[] PayloadPoolReturnMarkers = new int[MaxOperations + 1];
    private static int _lastPendingSequence;
    private static readonly int[] NativeCallEntryMarkers = new int[MaxOperations + 1];
    private static readonly int[] NativeCallExitMarkers = new int[MaxOperations + 1];

    private static readonly GCHandle ReturnPin = GCHandle.Alloc(ReturnMarkers, GCHandleType.Pinned);
    private static readonly GCHandle PostGcPin = GCHandle.Alloc(PostGcMarkers, GCHandleType.Pinned);
    private static readonly GCHandle CompletionEntryPin = GCHandle.Alloc(CompletionEntryMarkers, GCHandleType.Pinned);
    private static readonly GCHandle CompletionExitPin = GCHandle.Alloc(CompletionExitMarkers, GCHandleType.Pinned);
    private static readonly GCHandle PayloadReleasePin = GCHandle.Alloc(PayloadReleaseMarkers, GCHandleType.Pinned);
    private static readonly GCHandle PayloadGcCompletePin = GCHandle.Alloc(PayloadGcCompleteMarkers, GCHandleType.Pinned);
    private static readonly GCHandle PayloadPoolReturnPin = GCHandle.Alloc(PayloadPoolReturnMarkers, GCHandleType.Pinned);
    private static readonly GCHandle NativeCallEntryPin = GCHandle.Alloc(NativeCallEntryMarkers, GCHandleType.Pinned);
    private static readonly GCHandle NativeCallExitPin = GCHandle.Alloc(NativeCallExitMarkers, GCHandleType.Pinned);

    private static int _sequence;
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<int, StackPoisonRequest> PendingPoisonRequests = new();

#pragma warning disable CA2255 // Test-only module initializer for diagnostic marker initialization.
    [ModuleInitializer]
    internal static void InitializeForTtd()
    {
        // Pin marker storage before the first request so static initialization
        // cannot delay the post-InvokeOperation return marker.
        Console.Error.WriteLine($"IIS-MANAGED-TTD markerArrays return=0x{unchecked((ulong)ReturnPin.AddrOfPinnedObject().ToInt64()):X} postGc=0x{unchecked((ulong)PostGcPin.AddrOfPinnedObject().ToInt64()):X} completionEntry=0x{unchecked((ulong)CompletionEntryPin.AddrOfPinnedObject().ToInt64()):X} completionExit=0x{unchecked((ulong)CompletionExitPin.AddrOfPinnedObject().ToInt64()):X} payloadRelease=0x{unchecked((ulong)PayloadReleasePin.AddrOfPinnedObject().ToInt64()):X} payloadGcComplete=0x{unchecked((ulong)PayloadGcCompletePin.AddrOfPinnedObject().ToInt64()):X} payloadPoolReturn=0x{unchecked((ulong)PayloadPoolReturnPin.AddrOfPinnedObject().ToInt64()):X}");
    }
#pragma warning restore CA2255

    private sealed class StackPoisonRequest
    {
        internal readonly nint Address;
        internal readonly int ByteCount;
        internal readonly int Sequence;
        internal readonly AsyncWriteOperationBase Operation;
        internal readonly byte[] Snapshot;
        internal readonly object Gate = new();
        internal readonly System.Threading.ManualResetEventSlim ReturnBoundary = new(false);
        internal readonly System.Threading.ManualResetEventSlim Finished = new(false);

        internal StackPoisonRequest(nint address, int byteCount, int sequence, AsyncWriteOperationBase operation, byte[] snapshot)
        {
            Address = address;
            ByteCount = byteCount;
            Sequence = sequence;
            Operation = operation;
            Snapshot = snapshot;
        }
    }

    private static unsafe void VerifyGuardPageExceptionHandler(int sequence, GuardPageState state, int pageSize)
    {
        if (!VirtualProtect(state.Address, state.Size, PageReadWrite | PageGuard, out _))
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "VirtualProtect before PAGE_GUARD self-test failed.");
        }
        state.Protected = true;

        if (System.Runtime.InteropServices.Marshal.SizeOf<NativeGuardEvent>() != 48)
        {
            throw new InvalidOperationException("NativeGuardEvent ABI mismatch: expected 48 bytes on the x64 IIS worker.");
        }
        if (GuardProbeSetSelfTestActive(sequence, 1) == 0)
        {
            throw new InvalidOperationException($"Could not enable native guard self-test for sequence {sequence}.");
        }

        var expectedPages = checked((int)(state.Size / (nuint)pageSize));
        try
        {
            for (var pageIndex = 0; pageIndex < expectedPages; pageIndex++)
            {
                var address = (byte*)state.Address + (pageIndex * pageSize);
                var observedByte = System.Threading.Volatile.Read(ref address[0]);
                GC.KeepAlive(observedByte);
            }
        }
        finally
        {
            GuardProbeSetSelfTestActive(sequence, 0);
        }

        var observedFaults = GuardProbeGetSelfTestCount(sequence);
        if (observedFaults < expectedPages)
        {
            throw new InvalidOperationException($"Native PAGE_GUARD self-test failed for sequence {sequence}: expected {expectedPages} guard faults, observed {observedFaults}.");
        }

        if (!VirtualProtect(state.Address, state.Size, PageReadWrite | PageGuard, out _))
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "VirtualProtect after PAGE_GUARD self-test failed.");
        }
        state.Protected = true;
        Log($"IIS-GUARD-DESCRIPTOR-PAGE-SELFTEST sequence={sequence} expectedPages={expectedPages} observedFaults={observedFaults} handler=native result=PASS");
    }

    internal static nint AllocateGuardPage(int sequence, int descriptorBytes)
    {
        var pageSize = System.Environment.SystemPageSize;
        if (sequence <= 0 || descriptorBytes <= 0 || descriptorBytes > 1024 * 1024)
        {
            throw new System.ArgumentOutOfRangeException(nameof(descriptorBytes),
                $"Guard-page test requires 1..1048576 bytes; got {descriptorBytes}.");
        }

        // Two views map the same physical pages. IIS receives the guarded Address;
        // the harness writes descriptor fields through WritableAlias without clearing
        // PAGE_GUARD on the address IIS holds.
        var allocationBytes = checked(((descriptorBytes + pageSize - 1) / pageSize) * pageSize);
        EnsureGuardPageExceptionHandler();

        var mapping = CreateFileMappingW(InvalidHandleValue, 0, PageReadWrite, 0, checked((uint)allocationBytes), null);
        if (mapping == 0)
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "CreateFileMappingW for descriptor guard backing failed.");
        }

        var address = MapViewOfFile(mapping, FileMapAllAccess, 0, 0, (nuint)allocationBytes);
        if (address == 0)
        {
            var error = Marshal.GetLastWin32Error();
            CloseHandle(mapping);
            throw new System.ComponentModel.Win32Exception(error, "MapViewOfFile for IIS descriptor address failed.");
        }

        var writableAlias = MapViewOfFile(mapping, FileMapAllAccess, 0, 0, (nuint)allocationBytes);
        if (writableAlias == 0)
        {
            var error = Marshal.GetLastWin32Error();
            UnmapViewOfFile(address);
            CloseHandle(mapping);
            throw new System.ComponentModel.Win32Exception(error, "MapViewOfFile for writable descriptor alias failed.");
        }

        var state = new GuardPageState(address, writableAlias, mapping, (nuint)allocationBytes);
        if (!GuardPages.TryAdd(sequence, state))
        {
            UnmapViewOfFile(writableAlias);
            UnmapViewOfFile(address);
            CloseHandle(mapping);
            throw new System.InvalidOperationException($"Guard-page sequence {sequence} already exists.");
        }

        if (GuardProbeRegister(sequence, address, (nuint)descriptorBytes) == 0)
        {
            GuardPages.TryRemove(sequence, out _);
            UnmapViewOfFile(writableAlias);
            UnmapViewOfFile(address);
            CloseHandle(mapping);
            throw new InvalidOperationException($"Native GuardProbeRegister failed for sequence {sequence}.");
        }

        try
        {
            VerifyGuardPageExceptionHandler(sequence, state, pageSize);
        }
        catch
        {
            GuardProbeUnregister(sequence);
            GuardPages.TryRemove(sequence, out _);
            UnmapViewOfFile(writableAlias);
            UnmapViewOfFile(address);
            CloseHandle(mapping);
            throw;
        }

        Log($"IIS-GUARD-DESCRIPTOR-PAGE-ALLOCATED sequence={sequence} address={Hex(address)} writableAlias={Hex(writableAlias)} allocationBytes={allocationBytes} pageBytes={pageSize} descriptorBytes={descriptorBytes} mapping=dual-view");
        return address;
    }

    internal static void ArmGuardPageAfterNativeReturn(int sequence)
    {
        if (!GuardPages.TryGetValue(sequence, out var state)) return;
        lock (state.Gate)
        {
            if (!GuardPages.TryGetValue(sequence, out var activeState) ||
                !System.Object.ReferenceEquals(activeState, state))
            {
                return;
            }

            if (!VirtualProtect(state.Address, state.Size, PageReadWrite | PageGuard, out _))
            {
                var error = Marshal.GetLastWin32Error();
                Log($"IIS-GUARD-DESCRIPTOR-PAGE-EARLY-ARM-FAILED sequence={sequence} address={Hex(state.Address)} win32={error}");
                throw new System.ComponentModel.Win32Exception(error, "VirtualProtect(PAGE_GUARD) immediately after native API return failed.");
            }

            state.Protected = true;
            Log($"IIS-GUARD-DESCRIPTOR-PAGE-EARLY-ARMED sequence={sequence} address={Hex(state.Address)} stage=after-WriteEntityChunks-return-before-InvokeOperation-return");
        }
    }

    internal static unsafe void CaptureDescriptorBaseline(int sequence, int descriptorBytes)
    {
        if (!GuardPages.TryGetValue(sequence, out var state)) return;
        if (descriptorBytes <= 0 || (nuint)descriptorBytes > state.Size)
        {
            throw new ArgumentOutOfRangeException(nameof(descriptorBytes), $"Descriptor baseline length {descriptorBytes} exceeds guarded mapping {state.Size}.");
        }

        lock (state.Gate)
        {
            var active = GuardPages.TryGetValue(sequence, out var current) &&
                System.Object.ReferenceEquals(current, state);
            if (!active) return;

            state.LifetimeBaseline = new ReadOnlySpan<byte>((void*)state.WritableAlias, descriptorBytes).ToArray();
            Log($"IIS-GUARD-DESCRIPTOR-BASELINE sequence={sequence} bytes={descriptorBytes} phase=BEFORE_LIFETIME_END");
        }
    }

    internal static void MarkHeapDescriptorScopeExit(int sequence)
    {
        // This is the first marker immediately after the real fixed(array) scope ends.
        // TTD uses it as the heap descriptor lifetime boundary even when guard pages
        // are disabled and the original managed array is passed directly to IIS.
        Store(ReturnPin, sequence);
        if (!GuardPages.TryGetValue(sequence, out var state)) return;
        lock (state.Gate)
        {
            if (!GuardPages.TryGetValue(sequence, out var activeState) ||
                !System.Object.ReferenceEquals(activeState, state))
            {
                return;
            }

            // In the production heap branch, the fixed block ends immediately after
            // WriteSequence returns. Record that earlier lifetime boundary rather than
            // waiting for the containing InvokeOperation method to return.
            Volatile.Write(ref state.DescriptorLifetimeEnded, 1);
            if (GuardProbeSetLifetimeEnded(sequence, 1) == 0) throw new InvalidOperationException($"Native lifetime marker failed for sequence {sequence}.");
            if (!VirtualProtect(state.Address, state.Size, PageReadWrite | PageGuard, out _))
            {
                var error = Marshal.GetLastWin32Error();
                Log($"IIS-GUARD-DESCRIPTOR-PAGE-HEAP-SCOPE-PROTECT-FAILED sequence={sequence} address={Hex(state.Address)} win32={error}");
                throw new System.ComponentModel.Win32Exception(error, "VirtualProtect(PAGE_GUARD) after heap fixed-scope exit failed.");
            }

            state.Protected = true;
            Log($"IIS-GUARD-DESCRIPTOR-PAGE-HEAP-SCOPE-EXIT sequence={sequence} address={Hex(state.Address)} stage=after-fixed-scope-exit");
        }
    }

    internal static void ProtectGuardPageAfterReturn(int sequence)
    {
        if (!GuardPages.TryGetValue(sequence, out var state)) return;
        lock (state.Gate)
        {
            // Completion may enter on another thread before InvokeOperation returns.
            // That is not completion: protect after return until the callback exits.
            // Recheck dictionary membership under the state lock because the callback
            // may have completed and released the page between TryGetValue and lock.
            if (!GuardPages.TryGetValue(sequence, out var activeState) ||
                !System.Object.ReferenceEquals(activeState, state))
            {
                return;
            }

            // Publish the exact managed return boundary before re-arming. If an
            // earlier guard access happened between the native API return and this
            // point, that one is counted separately and this re-arm catches the first
            // access after the stackalloc/fixed scope has actually ended.
            Volatile.Write(ref state.DescriptorLifetimeEnded, 1);
            if (GuardProbeSetLifetimeEnded(sequence, 1) == 0) throw new InvalidOperationException($"Native lifetime marker failed for sequence {sequence}.");
            if (!VirtualProtect(state.Address, state.Size, PageReadWrite | PageGuard, out _))
            {
                var error = Marshal.GetLastWin32Error();
                Log($"IIS-GUARD-DESCRIPTOR-PAGE-PROTECT-FAILED sequence={sequence} address={Hex(state.Address)} win32={error}");
                throw new System.ComponentModel.Win32Exception(error, "VirtualProtect(PAGE_GUARD) after managed return failed.");
            }

            state.Protected = true;

            // Positive control in the exact post-lifetime / pre-completion window.
            // A native read must fault through the same VEH and exact descriptor page;
            // it is counted as a self-test, never as an IIS stale-access event.
            if (!state.CompletionEntered)
            {
                var selfTestBefore = GuardProbeGetSelfTestCount(sequence);
                if (GuardProbeSetSelfTestActive(sequence, 1) == 0)
                {
                    throw new InvalidOperationException($"Could not enable post-return guard self-test for sequence {sequence}.");
                }

                int nativeReadResult;
                try
                {
                    nativeReadResult = GuardProbeTriggerRead(sequence);
                }
                finally
                {
                    GuardProbeSetSelfTestActive(sequence, 0);
                }

                var selfTestAfter = GuardProbeGetSelfTestCount(sequence);
                if (nativeReadResult < 0 || selfTestAfter != selfTestBefore + 1)
                {
                    throw new InvalidOperationException($"Post-return native PAGE_GUARD self-test failed for sequence {sequence}: before={selfTestBefore}, after={selfTestAfter}, readResult={nativeReadResult}.");
                }

                if (!VirtualProtect(state.Address, state.Size, PageReadWrite | PageGuard, out _))
                {
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "VirtualProtect after post-return native PAGE_GUARD self-test failed.");
                }
                state.Protected = true;
                Log($"IIS-GUARD-DESCRIPTOR-PAGE-POSTRETURN-SELFTEST sequence={sequence} address={Hex(state.Address)} lifetimeEnded=true completionEntered=false expectedFaults=1 observedFaults={selfTestAfter - selfTestBefore} handler=native module=IisGuardProbe.dll result=PASS");
            }

            Log($"IIS-GUARD-DESCRIPTOR-PAGE-PROTECTED sequence={sequence} address={Hex(state.Address)} stage=after-InvokeOperation-return completionEnteredBeforeReturn={state.CompletionEntered.ToString().ToLowerInvariant()} mode=PAGE_GUARD");
        }
    }

    internal static unsafe void PoisonGuardPageDescriptors(int sequence, AsyncWriteOperationBase operation)
    {
        if (!File.Exists(System.IO.Path.Combine(AppContext.BaseDirectory, "enable-guard-page-descriptor-poison"))) return;
        if (!GuardPages.TryGetValue(sequence, out var state)) return;

        lock (state.Gate)
        {
            if (!GuardPages.TryGetValue(sequence, out var activeState) ||
                !System.Object.ReferenceEquals(activeState, state) || state.DescriptorPoisonApplied)
            {
                return;
            }

            Log($"IIS-GUARD-DESCRIPTOR-POISON-ATTEMPT sequence={sequence} chunks={operation.DiagnosticChunkCount} bytes={operation.DiagnosticBufferLength} stage=before-descriptor-validation");

            try
            {
                // Before the intentional Z poison, compare the descriptor bytes with
                // the pre-lifetime baseline. This isolates any native WRITE that occurred
                // after the managed lifetime ended but before the test mutation.
                if (state.LifetimeBaseline is not null)
                {
                    var currentBeforePoison = new ReadOnlySpan<byte>((void*)state.WritableAlias, state.LifetimeBaseline.Length);
                    var prePoisonChangedBytes = 0;
                    for (var index = 0; index < state.LifetimeBaseline.Length; index++)
                    {
                        if (currentBeforePoison[index] != state.LifetimeBaseline[index]) prePoisonChangedBytes++;
                    }
                    state.PrePoisonMutationBytes = prePoisonChangedBytes;
                    Log($"IIS-GUARD-DESCRIPTOR-MUTATION sequence={sequence} phase=PRE_POISON comparedBytes={state.LifetimeBaseline.Length} changedBytes={prePoisonChangedBytes} source=shared-mapping");
                }

                // Update the same physical pages through the writable alias. The PAGE_GUARD
                // bit on the IIS-visible view remains armed throughout this mutation.
                var chunks = (HTTP_DATA_CHUNK*)state.WritableAlias;
                var lengths = new int[operation.DiagnosticChunkCount];
                long totalBytes = 0;
                for (var i = 0; i < lengths.Length; i++)
                {
                    if (chunks[i].DataChunkType != HTTP_DATA_CHUNK_TYPE.HttpDataChunkFromMemory)
                    {
                        throw new InvalidOperationException($"Unexpected descriptor type at index {i}.");
                    }
                    var length = checked((int)chunks[i].Anonymous.FromMemory.BufferLength);
                    lengths[i] = length;
                    totalBytes += length;
                }

                if (totalBytes != operation.DiagnosticBufferLength || totalBytes <= 0)
                {
                    throw new InvalidOperationException($"Descriptor payload length mismatch: descriptors={totalBytes}, expected={operation.DiagnosticBufferLength}.");
                }

                var replacement = new byte[checked((int)totalBytes)];
                Array.Fill(replacement, (byte)'Z');
                state.ReplacementPayloadPin = GCHandle.Alloc(replacement, GCHandleType.Pinned);
                var replacementBase = (byte*)state.ReplacementPayloadPin.AddrOfPinnedObject().ToPointer();
                var offset = 0;
                for (var i = 0; i < lengths.Length; i++)
                {
                    chunks[i].DataChunkType = HTTP_DATA_CHUNK_TYPE.HttpDataChunkFromMemory;
                    chunks[i].Anonymous.FromMemory.BufferLength = (uint)lengths[i];
                    chunks[i].Anonymous.FromMemory.pBuffer = replacementBase + offset;
                    offset += lengths[i];
                }

                state.DescriptorPoisonApplied = true;
                state.DescriptorPoisonChunks = lengths.Length;
                state.DescriptorPoisonBytes = checked((int)totalBytes);
                var descriptorBytes = checked(operation.DiagnosticChunkCount * operation.DiagnosticDescriptorSize);
                state.PoisonSnapshot = new ReadOnlySpan<byte>(chunks, descriptorBytes).ToArray();
                if (GuardProbeSetPoisonApplied(sequence, 1) == 0)
                {
                    throw new InvalidOperationException($"Native poison marker failed for sequence {sequence}.");
                }
            }
            catch
            {
                if (state.ReplacementPayloadPin.IsAllocated) state.ReplacementPayloadPin.Free();
                throw;
            }
            finally
            {
                // Re-arm the IIS-visible view. If native code read during the alias update,
                // the VEH already recorded that first lifetime-ended access; subsequent
                // post-poison reads are separately captured after this point.
                if (!VirtualProtect(state.Address, state.Size, PageReadWrite | PageGuard, out _))
                {
                    state.Protected = false;
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "VirtualProtect after descriptor alias poison failed.");
                }
                state.Protected = true;
            }

            Log($"IIS-GUARD-DESCRIPTOR-POISON sequence={sequence} chunks={state.DescriptorPoisonChunks} bytes={state.DescriptorPoisonBytes} pattern=0x5A stage=after-InvokeOperation-return descriptorPoisonApplied=true mutation=dual-view");
        }
    }

    internal static void MarkGuardPageCompletionEntry(int sequence)
    {
        if (!GuardPages.TryGetValue(sequence, out var state)) return;
        lock (state.Gate)
        {
            state.CompletionEntered = true;
            if (GuardProbeSetCompletionEntered(sequence, 1) == 0) throw new InvalidOperationException($"Native completion marker failed for sequence {sequence}.");
            Log($"IIS-GUARD-DESCRIPTOR-PAGE-COMPLETION-ENTERED sequence={sequence} protected={state.Protected.ToString().ToLowerInvariant()}");
        }
    }

    internal static unsafe void ReleaseGuardPage(int sequence, string reason)
    {
        if (!GuardPages.TryRemove(sequence, out var state)) return;
        lock (state.Gate)
        {
            if (state.Protected)
            {
                if (!VirtualProtect(state.Address, state.Size, PageReadWrite, out _))
                {
                    var error = Marshal.GetLastWin32Error();
                    Log($"IIS-GUARD-DESCRIPTOR-PAGE-RESTORE-FAILED sequence={sequence} win32={error}");
                }
                else
                {
                    Log($"IIS-GUARD-DESCRIPTOR-PAGE-UNPROTECTED sequence={sequence} stage=completion-exit");
                }

                state.Protected = false;
            }

            var selfTestCount = GuardProbeGetSelfTestCount(sequence);
            var preReturnCount = GuardProbeGetPreReturnCount(sequence);
            var preReadEvent = default(NativeGuardEvent);
            var postReadEvent = default(NativeGuardEvent);
            var preWriteEvent = default(NativeGuardEvent);
            var postWriteEvent = default(NativeGuardEvent);
            if (!GuardProbeGetEvent(sequence, 0, out preReadEvent) ||
                !GuardProbeGetEvent(sequence, 1, out postReadEvent) ||
                !GuardProbeGetEvent(sequence, 2, out preWriteEvent) ||
                !GuardProbeGetEvent(sequence, 3, out postWriteEvent))
            {
                Log($"IIS-GUARD-DESCRIPTOR-PAGE-NATIVE-EVENT-ERROR sequence={sequence} phases=0,1,2,3");
            }

            if (preReadEvent.Count > 0)
            {
                var pc = unchecked((nint)preReadEvent.InstructionPointer);
                var address = unchecked((nint)preReadEvent.FaultAddress);
                var module = ModuleNameForAddress(pc).Replace(' ', '_');
                Log($"IIS-GUARD-DESCRIPTOR-PAGE-ACCESS sequence={sequence} kind=READ address={Hex(address)} pc={Hex(pc)} module={module} threadId={preReadEvent.ThreadId} completionEntered={preReadEvent.CompletionEntered == 1} descriptorLifetimeEnded={preReadEvent.LifetimeEnded == 1} descriptorPoisonApplied=false phase=PRE_POISON handler=native");
            }
            if (preWriteEvent.Count > 0)
            {
                var pc = unchecked((nint)preWriteEvent.InstructionPointer);
                var address = unchecked((nint)preWriteEvent.FaultAddress);
                var module = ModuleNameForAddress(pc).Replace(' ', '_');
                Log($"IIS-GUARD-DESCRIPTOR-PAGE-ACCESS sequence={sequence} kind=WRITE address={Hex(address)} pc={Hex(pc)} module={module} threadId={preWriteEvent.ThreadId} completionEntered={preWriteEvent.CompletionEntered == 1} descriptorLifetimeEnded={preWriteEvent.LifetimeEnded == 1} descriptorPoisonApplied=false phase=PRE_POISON handler=native");
            }
            if (postReadEvent.Count > 0)
            {
                var pc = unchecked((nint)postReadEvent.InstructionPointer);
                var address = unchecked((nint)postReadEvent.FaultAddress);
                var module = ModuleNameForAddress(pc).Replace(' ', '_');
                Log($"IIS-GUARD-DESCRIPTOR-PAGE-ACCESS sequence={sequence} kind=READ address={Hex(address)} pc={Hex(pc)} module={module} threadId={postReadEvent.ThreadId} completionEntered={postReadEvent.CompletionEntered == 1} descriptorLifetimeEnded={postReadEvent.LifetimeEnded == 1} descriptorPoisonApplied={postReadEvent.PoisonApplied == 1} phase=POST_POISON handler=native");
            }
            if (postWriteEvent.Count > 0)
            {
                var pc = unchecked((nint)postWriteEvent.InstructionPointer);
                var address = unchecked((nint)postWriteEvent.FaultAddress);
                var module = ModuleNameForAddress(pc).Replace(' ', '_');
                Log($"IIS-GUARD-DESCRIPTOR-PAGE-ACCESS sequence={sequence} kind=WRITE address={Hex(address)} pc={Hex(pc)} module={module} threadId={postWriteEvent.ThreadId} completionEntered={postWriteEvent.CompletionEntered == 1} descriptorLifetimeEnded={postWriteEvent.LifetimeEnded == 1} descriptorPoisonApplied={postWriteEvent.PoisonApplied == 1} phase=POST_POISON handler=native");
            }

            var nativeAccessCount = preReadEvent.Count + postReadEvent.Count + preWriteEvent.Count + postWriteEvent.Count;
            Log($"IIS-GUARD-DESCRIPTOR-PAGE-ACCESS-SUMMARY sequence={sequence} count={nativeAccessCount} selfTestCount={selfTestCount} preReturnCount={preReturnCount} descriptorPoisonApplied={state.DescriptorPoisonApplied} poisonedChunks={state.DescriptorPoisonChunks} poisonedBytes={state.DescriptorPoisonBytes} prePoisonMutationBytes={state.PrePoisonMutationBytes} handler=native");

            var comparison = state.PoisonSnapshot ?? state.LifetimeBaseline;
            if (comparison is not null)
            {
                var currentDescriptors = new ReadOnlySpan<byte>((void*)state.WritableAlias, comparison.Length);
                var changedBytes = 0;
                for (var index = 0; index < comparison.Length; index++)
                {
                    if (currentDescriptors[index] != comparison[index]) changedBytes++;
                }
                var baselinePhase = state.PoisonSnapshot is not null ? "AFTER_POISON" : "BEFORE_LIFETIME_END";
                Log($"IIS-GUARD-DESCRIPTOR-MUTATION sequence={sequence} phase={baselinePhase} comparedBytes={comparison.Length} changedBytes={changedBytes} source=native-shared-mapping");
            }

            if (state.ReplacementPayloadPin.IsAllocated)
            {
                state.ReplacementPayloadPin.Free();
            }

            if (GuardProbeUnregister(sequence) == 0)
            {
                Log($"IIS-GUARD-DESCRIPTOR-PAGE-NATIVE-UNREGISTER-FAILED sequence={sequence}");
            }

            var aliasUnmapped = UnmapViewOfFile(state.WritableAlias);
            var nativeViewUnmapped = UnmapViewOfFile(state.Address);
            var mappingClosed = CloseHandle(state.MappingHandle);
            Log($"IIS-GUARD-DESCRIPTOR-PAGE-RELEASED sequence={sequence} reason={reason} aliasUnmapped={aliasUnmapped.ToString().ToLowerInvariant()} nativeViewUnmapped={nativeViewUnmapped.ToString().ToLowerInvariant()} mappingClosed={mappingClosed.ToString().ToLowerInvariant()}");
        }
    }

    internal static void SchedulePostReturnStackPoison(AsyncWriteOperationBase operation)
    {
        if (operation.DiagnosticHeapArray || !operation.DiagnosticPoisonMarkerExists ||
            operation.DiagnosticDescriptorAddress == 0 || operation.DiagnosticChunkCount <= 0 ||
            operation.DiagnosticDescriptorSize <= 0 || operation.DiagnosticDescriptorSnapshot is null)
        {
            return;
        }

        if (operation.DiagnosticSequence <= 0)
        {
            var sequence = Interlocked.Increment(ref _sequence);
            if (sequence > MaxOperations)
            {
                throw new InvalidOperationException("Diagnostic marker capacity exhausted.");
            }
            operation.DiagnosticSequence = sequence;
        }

        var byteCount = checked(operation.DiagnosticChunkCount * operation.DiagnosticDescriptorSize);
        var request = new StackPoisonRequest(
            operation.DiagnosticDescriptorAddress,
            byteCount,
            operation.DiagnosticSequence,
            operation,
            operation.DiagnosticDescriptorSnapshot!);
        if (!PendingPoisonRequests.TryAdd(request.Sequence, request))
        {
            throw new InvalidOperationException("Post-return poison sequence was already queued.");
        }
        if (!System.Threading.ThreadPool.UnsafeQueueUserWorkItem(PoisonExpiredStackWorker, request, preferLocal: false))
        {
            PendingPoisonRequests.TryRemove(request.Sequence, out _);
            throw new InvalidOperationException("Could not queue the post-return stack poison worker.");
        }
        Console.Error.WriteLine(
            $"IIS-POST-RETURN-STACK-DESCRIPTOR-POISON-SCHEDULED sequence={request.Sequence} descriptors={Hex(request.Address)} bytes={request.ByteCount}");
    }

    private static void PoisonExpiredStackWorker(StackPoisonRequest request)
    {
        // The worker is queued before InvokeOperation returns, but it cannot touch
        // the descriptor range until the caller publishes the return-boundary marker.
        request.ReturnBoundary.Wait();
        try
        {
            lock (request.Gate)
            {
                unsafe
                {
                    var completionSlots = (int*)CompletionEntryPin.AddrOfPinnedObject().ToPointer();
                    if (System.Threading.Volatile.Read(ref completionSlots[request.Sequence]) == request.Sequence)
                    {
                        Console.Error.WriteLine(
                            $"IIS-POST-RETURN-STACK-DESCRIPTOR-POISON-SKIPPED sequence={request.Sequence} reason=completion-already-entered");
                        return;
                    }

                    var expiredRange = new Span<byte>((void*)request.Address, request.ByteCount);
                    if (!expiredRange.SequenceEqual(request.Snapshot))
                    {
                        Console.Error.WriteLine(
                            $"IIS-POST-RETURN-STACK-DESCRIPTOR-POISON-SKIPPED sequence={request.Sequence} reason=stack-range-reused");
                        return;
                    }
                    expiredRange.Fill(0xA5);
                }
                request.Operation.DiagnosticPoisonApplied = true;
                request.Finished.Set();
                Console.Error.WriteLine(
                    $"IIS-POST-RETURN-STACK-DESCRIPTOR-OVERWRITE sequence={request.Sequence} descriptors={Hex(request.Address)} bytes={request.ByteCount} pattern=0xA5 workerThread={Environment.CurrentManagedThreadId}");
                Console.Error.WriteLine(
                    $"IIS-PENDING-STACK-DESCRIPTOR-POISON sequence={request.Sequence} descriptors={Hex(request.Address)} bytes={request.ByteCount} stage=after-invokeoperation-return-before-completion-callback");
            }
        }
        finally
        {
            request.Finished.Set();
        }
    }

    private static nint SlotAddress(GCHandle pin, int sequence)
        => (nint)(pin.AddrOfPinnedObject().ToInt64() + (long)sequence * sizeof(int));

    internal static nint NativeCallEntryMarkerAddress(int sequence)
        => SlotAddress(NativeCallEntryPin, sequence);

    internal static nint NativeCallExitMarkerAddress(int sequence)
        => SlotAddress(NativeCallExitPin, sequence);

    internal static void MarkNativeCallEntry(int sequence)
    {
        if (sequence > 0 && sequence <= MaxOperations)
        {
            Store(NativeCallEntryPin, sequence);
        }
    }

    internal static void MarkNativeCallExit(int sequence)
    {
        if (sequence > 0 && sequence <= MaxOperations)
        {
            Store(NativeCallExitPin, sequence);
        }
    }

    private static unsafe void Store(GCHandle pin, int sequence)
    {
        var slots = (int*)pin.AddrOfPinnedObject().ToPointer();
        Volatile.Write(ref slots[sequence], sequence);
    }

    internal static string Hex(nint value) => $"0x{unchecked((ulong)value):X}";

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void PublishReturnBoundary(int sequence)
    {
        // Keep this the smallest possible post-return path: the stackalloc region
        // must be checked before the caller executes diagnostic work or GC.
        Store(ReturnPin, sequence);
        if (PendingPoisonRequests.TryGetValue(sequence, out var preparedPoisonRequest))
        {
            preparedPoisonRequest.ReturnBoundary.Set();
            preparedPoisonRequest.Finished.Wait(System.TimeSpan.FromSeconds(1));
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static int AllocateSequence() => Interlocked.Increment(ref _sequence);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void MarkInvokeOperationReturn(AsyncWriteOperationBase operation)
    {
        var sequence = operation.DiagnosticSequence;
        if (sequence > 0 && sequence <= MaxOperations)
        {
            Store(ReturnPin, sequence);
        }
    }

    internal static void MarkPendingReturn(AsyncWriteOperationBase operation)
    {
        var sequence = operation.DiagnosticSequence;
        if (sequence <= 0)
        {
            sequence = Interlocked.Increment(ref _sequence);
            operation.DiagnosticSequence = sequence;
        }
        if (sequence > MaxOperations)
        {
            Console.Error.WriteLine("[IIS-MANAGED-TTD] marker capacity exhausted.");
            return;
        }

        // Protect independent descriptor pages and, when explicitly requested,
        // schedule a one-shot overwrite of the original expired stack descriptors.
        operation.DiagnosticPending = true;
        Volatile.Write(ref _lastPendingSequence, sequence);
        ProtectGuardPageAfterReturn(sequence);
        PoisonGuardPageDescriptors(sequence, operation);
        PublishReturnBoundary(sequence);
        MarkPendingReturnDiagnostics(operation, sequence);
    }

    private static unsafe void MarkPendingReturnDiagnostics(AsyncWriteOperationBase operation, int sequence)
    {
        var address = operation.DiagnosticDescriptorAddress;
        var chunks = operation.DiagnosticChunkCount;
        var elementSize = operation.DiagnosticDescriptorSize;
        if (address == 0 || chunks <= 0 || elementSize <= 0)
        {
            Console.Error.WriteLine("[IIS-MANAGED-TTD] pending operation lacked descriptor metadata.");
            return;
        }

        var returnMarker = SlotAddress(ReturnPin, sequence);
        var postGcMarker = SlotAddress(PostGcPin, sequence);
        var completionEntryMarker = SlotAddress(CompletionEntryPin, sequence);
        var completionExitMarker = SlotAddress(CompletionExitPin, sequence);
        var payloadReleaseMarker = SlotAddress(PayloadReleasePin, sequence);
        var payloadGcCompleteMarker = SlotAddress(PayloadGcCompletePin, sequence);
        var payloadPoolReturnMarker = SlotAddress(PayloadPoolReturnPin, sequence);

        if (!operation.DiagnosticHeapArray)
        {
            Console.Error.WriteLine(
                $"IIS-PENDING-STACK-PROBE sequence={sequence} chunks={chunks} bufferBytes={operation.DiagnosticBufferLength} markerExists={operation.DiagnosticPoisonMarkerExists.ToString().ToLowerInvariant()} poisonApplied={operation.DiagnosticPoisonApplied.ToString().ToLowerInvariant()} descriptors={Hex(address)}");
        }
        Console.Error.WriteLine(
            $"IIS-NATIVE-PENDING-TRACE event=PENDING sequence={sequence} operationType={operation.GetType().FullName} handler=0x0 descriptors={Hex(address)} chunks={chunks} descriptorSize={elementSize} returnMarker={Hex(returnMarker)} postGcMarker={Hex(postGcMarker)} completionEntryMarker={Hex(completionEntryMarker)} completionExitMarker={Hex(completionExitMarker)} payloadReleaseMarker={Hex(payloadReleaseMarker)} payloadGcCompleteMarker={Hex(payloadGcCompleteMarker)} payloadPoolReturnMarker={Hex(payloadPoolReturnMarker)} tick={Environment.TickCount64} hr=0x00000000");

        var forceGcRequested = File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-force-descriptor-gc");
        var forcedGcExecuted = false;
        if (forceGcRequested)
        {
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
            GC.WaitForPendingFinalizers();
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
            forcedGcExecuted = true;
        }

        // Resolve the weak target only after the forced compacting collections.
        // Temporarily pin it to obtain its post-GC address, then immediately unpin.
        // This tells us whether the original fixed() address was relocated or reclaimed.
        var weakTarget = operation.DiagnosticDescriptorArray?.Target as Windows.Win32.Networking.HttpServer.HTTP_DATA_CHUNK[];
        var weakAlive = weakTarget is not null;
        nint currentAddress = 0;
        if (weakTarget is not null)
        {
            var currentPin = GCHandle.Alloc(weakTarget, GCHandleType.Pinned);
            try
            {
                currentAddress = (nint)currentPin.AddrOfPinnedObject();
            }
            finally
            {
                currentPin.Free();
            }
        }
        var descriptorMoved = currentAddress != 0 && currentAddress != address;
        Store(PostGcPin, sequence);

        Console.Error.WriteLine(
            $"[IIS-CHUNK-LIFETIME-OBSERVER] sequence={sequence} pending=true operationType={operation.GetType().FullName} branch={(operation.DiagnosticHeapArray ? "heap" : "stack")} chunks={chunks} bufferBytes={operation.DiagnosticBufferLength} descriptorSize={elementSize} descriptorAddress={Hex(address)} methodReturned=True forcedGcExecuted={forcedGcExecuted.ToString().ToLowerInvariant()} weakAliveAfterGC={weakAlive.ToString().ToLowerInvariant()} currentDescriptorAddressAfterGC={Hex(currentAddress)} descriptorMovedAfterGC={descriptorMoved.ToString().ToLowerInvariant()} pointerReadAfterReturn=False");
    }

    internal static void MarkCompletionEntry(int sequence)
    {
        if (sequence > 0 && sequence <= MaxOperations)
        {
            MarkGuardPageCompletionEntry(sequence);
            if (PendingPoisonRequests.TryGetValue(sequence, out var request))
            {
                lock (request.Gate)
                {
                    Store(CompletionEntryPin, sequence);
                }
            }
            else
            {
                Store(CompletionEntryPin, sequence);
            }
        }
    }

    internal static void MarkCompletionExit(int sequence)
    {
        if (sequence > 0 && sequence <= MaxOperations)
        {
            Store(CompletionExitPin, sequence);
            PendingPoisonRequests.TryRemove(sequence, out _);
            ReleaseGuardPage(sequence, "completion-exit");
        }
    }

    internal static void MarkPayloadRelease(int sequence)
    {
        if (sequence > 0 && sequence <= MaxOperations) Store(PayloadReleasePin, sequence);
    }

    internal static void MarkPayloadPoolReturnForLastPending()
    {
        var sequence = Volatile.Read(ref _lastPendingSequence);
        if (sequence > 0 && sequence <= MaxOperations)
        {
            Store(PayloadPoolReturnPin, sequence);
            Console.Error.WriteLine("IIS-PBUFFER-POOL-RETURN sequence=" +
                sequence.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    internal static void MarkPayloadGcComplete(int sequence, nint[]? addresses, WeakReference[]? owners)
    {
        if (sequence <= 0 || sequence > MaxOperations) return;

        // _buffer has been cleared and all handles have been disposed before this
        // method: verify whether any original payload-memory owner remains alive.
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);

        var ownerCount = owners?.Length ?? 0;
        var aliveCount = 0;
        for (var index = 0; index < ownerCount; index++)
        {
            var ownerAlive = owners![index]?.IsAlive ?? false;
            if (ownerAlive) aliveCount++;
            var address = addresses != null && index < addresses.Length ? Hex(addresses[index]) : "0x0";
            Console.Error.WriteLine(
                "IIS-PBUFFER-OWNER-GC sequence=" + sequence.ToString(System.Globalization.CultureInfo.InvariantCulture) +
                " index=" + index.ToString(System.Globalization.CultureInfo.InvariantCulture) +
                " address=" + address +
                " ownerWeakAlive=" + ownerAlive.ToString().ToLowerInvariant());
        }

        Console.Error.WriteLine(
            "IIS-PBUFFER-OWNER-GC-SUMMARY sequence=" + sequence.ToString(System.Globalization.CultureInfo.InvariantCulture) +
            " owners=" + ownerCount.ToString(System.Globalization.CultureInfo.InvariantCulture) +
            " alive=" + aliveCount.ToString(System.Globalization.CultureInfo.InvariantCulture) +
            " dead=" + (ownerCount - aliveCount).ToString(System.Globalization.CultureInfo.InvariantCulture));

        Store(PayloadGcCompletePin, sequence);
    }
}
'@

# Persist every marker in the app-pool-writable logs directory as well as console.
# Keep diagnostic records on stderr; IIS stdout logging captures them under the app-pool-writable logs directory.

# Mark the exact PipeReader.AdvanceTo boundary: after the read buffer has been
# consumed and its MemoryPoolBlock owners have been returned to the IIS pool.
$io = [IO.File]::ReadAllText($ioPath).Replace($crlf,$lf)
$advanceAnchor = '                    _bodyOutput.Reader.AdvanceTo(buffer.End);'
if (([regex]::Matches($io,[regex]::Escape($advanceAnchor))).Count -ne 1) { throw 'Expected one output reader AdvanceTo boundary.' }
$io = $io.Replace($advanceAnchor,$advanceAnchor + $lf +
'                    Microsoft.AspNetCore.Server.IIS.Core.IO.IisManagedTtdMarkers.MarkPayloadPoolReturnForLastPending();')
[IO.File]::WriteAllText($ioPath,$io,[Text.UTF8Encoding]::new($false))

[IO.File]::WriteAllText($ioPath,$io,[Text.UTF8Encoding]::new($false))

# Record the exact pool selected by IIS DI. This determines whether the Pipe
# backing memory uses PinnedBlockMemoryPool or the shared ArrayPool path.
$server = [IO.File]::ReadAllText($serverPath).Replace($crlf,$lf)
$poolFactoryAnchor = '        _memoryPool = memoryPoolFactory.Create(new MemoryPoolOptions { Owner = "iis" });'
if (([regex]::Matches($server,[regex]::Escape($poolFactoryAnchor))).Count -ne 1) { throw 'Expected one IIS memory-pool factory creation.' }
$poolFactoryReplacement = $poolFactoryAnchor + $lf +
'        System.Console.Error.WriteLine("IIS-MEMORY-POOL-FACTORY factory=" + memoryPoolFactory.GetType().AssemblyQualifiedName + " pool=" + _memoryPool.GetType().AssemblyQualifiedName + " maxBufferSize=" + _memoryPool.MaxBufferSize.ToString(System.Globalization.CultureInfo.InvariantCulture));'
$server = $server.Replace($poolFactoryAnchor,$poolFactoryReplacement)
[IO.File]::WriteAllText($serverPath,$server,[Text.UTF8Encoding]::new($false))

[IO.File]::WriteAllText($serverPath,$server,[Text.UTF8Encoding]::new($false))

# WebApplication.CreateBuilder registers Kestrel's IMemoryPoolFactory first.
# IIS uses TryAddSingleton by default, so it can retain the prebuilt Kestrel
# factory whose shared pool sources are not instrumented by this IIS-only build.
# In this diagnostic run only, make the IIS registration last so IISHttpServer
# receives the equivalent PinnedBlockMemoryPool implementation compiled from
# the instrumented shared sources in Microsoft.AspNetCore.Server.IIS.dll.
$webHostBuilder = [IO.File]::ReadAllText($webHostBuilderPath).Replace($crlf,$lf)
$poolRegistration = '                    services.TryAddSingleton<IMemoryPoolFactory<byte>, DefaultMemoryPoolFactory>();'
if (([regex]::Matches($webHostBuilder,[regex]::Escape($poolRegistration))).Count -ne 1) { throw 'Expected one IIS DefaultMemoryPoolFactory registration.' }
$webHostBuilder = $webHostBuilder.Replace($poolRegistration,'                    services.AddSingleton<IMemoryPoolFactory<byte>, DefaultMemoryPoolFactory>();')
[IO.File]::WriteAllText($webHostBuilderPath,$webHostBuilder,[Text.UTF8Encoding]::new($false))

# Log actual 4KB block leases returned by IIS PinnedBlockMemoryPool, including
# the pinned memory base address used by the pBuffer descriptors.
$poolBlock = [IO.File]::ReadAllText($memoryPoolBlockPath).Replace($crlf,$lf)
$disposeAnchor = @'
    public void Dispose()
    {
        Pool.Return(this);
    }
'@
$disposeAnchor = & $normalize $disposeAnchor
$disposeReplacement = @'
    public unsafe void Dispose()
    {
        var memory = Memory;
        using var handle = memory.Pin();
        var address = (nint)handle.Pointer;
        var length = memory.Length;
        Pool.Return(this);
        Console.Error.WriteLine(
            "IIS-PBUFFER-MEMORY-POOL-RETURN address=0x" +
            unchecked((ulong)address).ToString("X", System.Globalization.CultureInfo.InvariantCulture) +
            " length=" + length.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }
'@
$disposeReplacement = & $normalize $disposeReplacement
if (([regex]::Matches($poolBlock,[regex]::Escape($disposeAnchor.TrimEnd()))).Count -ne 1) { throw 'Expected one PinnedBlockMemoryPool owner Dispose method.' }
$poolBlock = $poolBlock.Replace($disposeAnchor.TrimEnd(),$disposeReplacement.TrimEnd())
[IO.File]::WriteAllText($memoryPoolBlockPath,$poolBlock,[Text.UTF8Encoding]::new($false))

# Record the exact next owner taking each returned 4KB block. Together with
# the Dispose log this distinguishes stale reads before reuse from legitimate
# accesses made after a later operation re-rents the same physical address.
$pool = [IO.File]::ReadAllText($memoryPoolPath).Replace($crlf,$lf)
$rentSignature = '    public override IMemoryOwner<byte> Rent(int size = AnySize)'
if (([regex]::Matches($pool,[regex]::Escape($rentSignature))).Count -ne 1) { throw 'Expected one pinned-pool Rent method.' }
$pool = $pool.Replace($rentSignature,'    public override unsafe IMemoryOwner<byte> Rent(int size = AnySize)')
$dequeueAnchor = @'
            // block successfully taken from the stack - return it
            return block;
'@
$dequeueAnchor = & $normalize $dequeueAnchor
$dequeueReplacement = @'
            // block successfully taken from the stack - return it
            using (var reusedBlockPin = block.Memory.Pin())
            {
                Console.Error.WriteLine(
                    "IIS-PBUFFER-MEMORY-POOL-RENT address=0x" +
                    unchecked((ulong)(nuint)reusedBlockPin.Pointer).ToString("X", System.Globalization.CultureInfo.InvariantCulture) +
                    " length=" + block.Memory.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
            return block;
'@
$dequeueReplacement = & $normalize $dequeueReplacement
if (([regex]::Matches($pool,[regex]::Escape($dequeueAnchor.TrimEnd()))).Count -ne 1) { throw 'Expected one pinned-pool dequeue return.' }
$pool = $pool.Replace($dequeueAnchor.TrimEnd(),$dequeueReplacement.TrimEnd())

$allocateAnchor = '        return new MemoryPoolBlock(this, BlockSize);'
$allocateReplacement = @'
        var allocatedBlock = new MemoryPoolBlock(this, BlockSize);
        using (var newBlockPin = allocatedBlock.Memory.Pin())
        {
            Console.Error.WriteLine(
                "IIS-PBUFFER-MEMORY-POOL-RENT address=0x" +
                unchecked((ulong)(nuint)newBlockPin.Pointer).ToString("X", System.Globalization.CultureInfo.InvariantCulture) +
                " length=" + allocatedBlock.Memory.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        return allocatedBlock;
'@
$allocateReplacement = & $normalize $allocateReplacement
if (([regex]::Matches($pool,[regex]::Escape($allocateAnchor))).Count -ne 1) { throw 'Expected one pinned-pool new block allocation.' }
$pool = $pool.Replace($allocateAnchor,$allocateReplacement.TrimEnd())
[IO.File]::WriteAllText($memoryPoolPath,$pool,[Text.UTF8Encoding]::new($false))

if (Test-Path $markerPath) { throw "Refusing to overwrite existing managed marker source: $markerPath" }
[IO.File]::WriteAllText($markerPath,$markerSource,[Text.UTF8Encoding]::new($false))
Write-Host 'MANAGED_ONLY_TTD_INSTRUMENTATION=PASS'
