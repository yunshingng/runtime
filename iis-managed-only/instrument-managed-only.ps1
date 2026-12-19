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
$markerPath = Join-Path $AspNetCoreRoot 'src\Servers\IIS\IIS\src\Core\IO\IisManagedTtdMarkers.cs'

$base = [IO.File]::ReadAllText($basePath).Replace($crlf,$lf)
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
    internal bool DiagnosticHeapArray { get; private set; }
    internal WeakReference? DiagnosticDescriptorArray { get; private set; }
    internal byte[]? DiagnosticDescriptorSnapshot { get; private set; }
    internal bool DiagnosticPreReturnPoisonRequested { get; private set; }
    internal bool DiagnosticControlledPointerProbeRequested { get; private set; }
    internal bool DiagnosticPreReturnPoisonApplied { get; set; }
    internal int DiagnosticSequence { get; set; }
'@
$fieldBlock = & $normalize $fieldBlock
$base = $base.Replace($fieldAnchor,$fieldBlock.TrimEnd())

$initAnchor = '        _requestHandler = requestHandler;' + $lf + '        _buffer = buffer;'
if (([regex]::Matches($base,[regex]::Escape($initAnchor))).Count -ne 1) { throw 'Expected one Initialize body.' }
$base = $base.Replace($initAnchor, $initAnchor + $lf +
'        DiagnosticDescriptorAddress = 0;' + $lf +
'        DiagnosticChunkCount = 0;' + $lf +
'        DiagnosticDescriptorSize = 0;' + $lf +
'        DiagnosticHeapArray = false;' + $lf +
'        DiagnosticDescriptorArray = null;' + $lf +
'        DiagnosticDescriptorSnapshot = null;' + $lf +
'        DiagnosticPreReturnPoisonRequested = false;' + $lf +
'        DiagnosticControlledPointerProbeRequested = false;' + $lf +
'        DiagnosticPreReturnPoisonApplied = false;' + $lf +
'        DiagnosticSequence = 0;')

$stackAnchor = @'
            var chunks = stackalloc HTTP_DATA_CHUNK[chunkCount];
            hr = WriteSequence(_requestHandler, chunkCount, _buffer, chunks, out completionExpected);
'@
$stackAnchor = & $normalize $stackAnchor
if (([regex]::Matches($base,[regex]::Escape($stackAnchor.TrimEnd()))).Count -ne 1) { throw 'Expected one stack descriptor allocation.' }
$stackReplacement = @'
            var chunks = stackalloc HTTP_DATA_CHUNK[chunkCount];
            hr = WriteSequence(_requestHandler, chunkCount, _buffer, chunks, out completionExpected);
            if (completionExpected)
            {
                DiagnosticDescriptorAddress = (nint)chunks;
                DiagnosticChunkCount = chunkCount;
                DiagnosticDescriptorSize = sizeof(HTTP_DATA_CHUNK);
                DiagnosticHeapArray = false;
                // Capture live bytes before this stackalloc scope exits.
                var diagnosticByteCount = checked(chunkCount * sizeof(HTTP_DATA_CHUNK));
                DiagnosticDescriptorSnapshot = new ReadOnlySpan<byte>((void*)chunks, diagnosticByteCount).ToArray();
                DiagnosticSequence = System.Threading.Interlocked.Increment(ref IisManagedTtdMarkers.Sequence);

                // Arm a caller-side probe. The caller performs the snapshot-guarded
                // compare and clear immediately after InvokeOperation returns, before
                // any helper call can reuse this stack area.
                DiagnosticPreReturnPoisonRequested = System.IO.File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors");
                DiagnosticControlledPointerProbeRequested = System.IO.File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-controlled-descriptor-pointer-probe");
                DiagnosticPreReturnPoisonApplied = false;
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
                    DiagnosticDescriptorSnapshot = new ReadOnlySpan<byte>((void*)pDataChunks, checked(chunkCount * sizeof(HTTP_DATA_CHUNK))).ToArray();
                    DiagnosticControlledPointerProbeRequested = System.IO.File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-controlled-descriptor-pointer-probe");
                    DiagnosticSequence = System.Threading.Interlocked.Increment(ref IisManagedTtdMarkers.Sequence);
                }
            }
'@
$heapReplacement = & $normalize $heapReplacement
$base = $base.Replace($heapAnchor.TrimEnd(),$heapReplacement.TrimEnd())

$resetAnchor = '        _handles.AsSpan().Clear();'
if (([regex]::Matches($base,[regex]::Escape($resetAnchor))).Count -ne 1) { throw 'Expected one ResetOperation handle clear.' }
$base = $base.Replace($resetAnchor,$resetAnchor + $lf +
'        DiagnosticDescriptorAddress = 0;' + $lf +
'        DiagnosticChunkCount = 0;' + $lf +
'        DiagnosticDescriptorSize = 0;' + $lf +
'        DiagnosticHeapArray = false;' + $lf +
'        DiagnosticDescriptorArray = null;' + $lf +
'        DiagnosticDescriptorSnapshot = null;' + $lf +
'        DiagnosticPreReturnPoisonRequested = false;' + $lf +
'        DiagnosticControlledPointerProbeRequested = false;' + $lf +
'        DiagnosticPreReturnPoisonApplied = false;' + $lf +
'        DiagnosticSequence = 0;')
[IO.File]::WriteAllText($basePath,$base,[Text.UTF8Encoding]::new($false))

$operation = [IO.File]::ReadAllText($operationPath).Replace($crlf,$lf)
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
        if (InvokeOperation(out var hr, out var bytes))
        {
            return Complete(hr, bytes);
        }
        // IIS-MANAGED-ONLY-TTD: InvokeOperation has returned; its stackalloc/fixed
        // descriptor scope has ended. The production ANCM DLL remains unmodified.
        if (this is AsyncWriteOperationBase writeOperation)
        {
            // Publish the managed-return marker as the first caller-side store after
            // InvokeOperation returned. The sequence was reserved while its callee
            // frame was still live, so no helper can reuse the expired descriptor area.
            var diagnosticSequence = writeOperation.DiagnosticSequence;
            if (diagnosticSequence > 0 && diagnosticSequence <= IisManagedTtdMarkers.MaxOperations)
            {
                IisManagedTtdMarkers.ReturnMarkers[diagnosticSequence] = diagnosticSequence;
            }

            // Do the optional stale-stack probe in this caller frame, before calling
            // MarkPendingReturn. A helper call could reuse the just-expired callee
            // stack area before a snapshot comparison is made.
            if (writeOperation.DiagnosticPreReturnPoisonRequested &&
                !writeOperation.DiagnosticHeapArray &&
                !writeOperation.DiagnosticPreReturnPoisonApplied)
            {
                unsafe
                {
                    var diagnosticByteCount = checked(writeOperation.DiagnosticChunkCount * writeOperation.DiagnosticDescriptorSize);
                    var snapshot = writeOperation.DiagnosticDescriptorSnapshot;
                    var snapshotMatched = snapshot is not null && snapshot.Length == diagnosticByteCount;
                    var descriptorBytes = (byte*)writeOperation.DiagnosticDescriptorAddress;
                    if (snapshotMatched)
                    {
                        for (var i = 0; i < diagnosticByteCount; i++)
                        {
                            if (descriptorBytes[i] != snapshot![i])
                            {
                                snapshotMatched = false;
                                break;
                            }
                        }
                    }

                    if (snapshotMatched)
                    {
                        for (var i = 0; i < diagnosticByteCount; i++)
                        {
                            descriptorBytes[i] = 0;
                        }
                        writeOperation.DiagnosticPreReturnPoisonApplied = true;
                    }

                    System.Console.Error.WriteLine(
                        $"IIS-POST-RETURN-DESCRIPTOR-POISON-INLINE sequence={writeOperation.DiagnosticSequence} descriptors=0x{unchecked((ulong)writeOperation.DiagnosticDescriptorAddress):X} bytes={diagnosticByteCount} snapshotMatch={snapshotMatched.ToString().ToLowerInvariant()} applied={writeOperation.DiagnosticPreReturnPoisonApplied.ToString().ToLowerInvariant()} stage=after-InvokeOperation-return-in-caller-before-completion");
                }
            }

            // Safe controlled-pointer probe: after InvokeOperation has returned,
            // repoint the expired descriptors at a pinned benign marker buffer.
            // If IIS consumes pDataChunks after return, the marker appears in the
            // loopback response. This is diagnostic only; it is not an RCE payload.
            if (writeOperation.DiagnosticControlledPointerProbeRequested)
            {
                unsafe
                {
                    if (!Environment.Is64BitProcess || writeOperation.DiagnosticDescriptorSize != 32)
                    {
                        throw new InvalidOperationException("Controlled pointer probe requires the x64 HTTP_DATA_CHUNK layout.");
                    }

                    var descriptorBytes = (byte*)writeOperation.DiagnosticDescriptorAddress;
                    var descriptorByteCount = checked(writeOperation.DiagnosticChunkCount * writeOperation.DiagnosticDescriptorSize);
                    var snapshot = writeOperation.DiagnosticDescriptorSnapshot;
                    var snapshotMatched = snapshot is not null && snapshot.Length == descriptorByteCount;
                    if (snapshotMatched)
                    {
                        for (var byteIndex = 0; byteIndex < descriptorByteCount; byteIndex++)
                        {
                            if (descriptorBytes[byteIndex] != snapshot![byteIndex])
                            {
                                snapshotMatched = false;
                                break;
                            }
                        }
                    }

                    var layoutValid = snapshotMatched;
                    if (layoutValid)
                    {
                        for (var index = 0; index < writeOperation.DiagnosticChunkCount; index++)
                        {
                            var chunk = descriptorBytes + index * writeOperation.DiagnosticDescriptorSize;
                            if (*(int*)chunk != 0 || *(uint*)(chunk + 16) == 0)
                            {
                                layoutValid = false;
                                break;
                            }
                        }
                    }

                    var markerAddress = IisManagedTtdMarkers.ControlledPayloadAddress;
                    var markerLength = IisManagedTtdMarkers.ControlledPayloadLength;
                    if (layoutValid)
                    {
                        for (var index = 0; index < writeOperation.DiagnosticChunkCount; index++)
                        {
                            var chunk = descriptorBytes + index * writeOperation.DiagnosticDescriptorSize;
                            *(nint*)(chunk + 8) = markerAddress;
                            *(uint*)(chunk + 16) = markerLength;
                        }
                    }

                    System.Console.Error.WriteLine(
                        $"IIS-CONTROLLED-POINTER-PROBE branch={(writeOperation.DiagnosticHeapArray ? "heap" : "stack")} sequence={writeOperation.DiagnosticSequence} descriptors=0x{unchecked((ulong)writeOperation.DiagnosticDescriptorAddress):X} chunks={writeOperation.DiagnosticChunkCount} descriptorSize={writeOperation.DiagnosticDescriptorSize} snapshotMatch={snapshotMatched.ToString().ToLowerInvariant()} layoutValid={layoutValid.ToString().ToLowerInvariant()} applied={layoutValid.ToString().ToLowerInvariant()} marker=0x{unchecked((ulong)markerAddress):X} markerBytes={markerLength} stage=after-InvokeOperation-return-in-caller-before-completion");
                }
            }

            IisManagedTtdMarkers.MarkPendingReturn(writeOperation);
        }
        return null;
'@
$invokeReplacement = & $normalize $invokeReplacement
$operation = $operation.Replace($invokeAnchor.TrimEnd(),$invokeReplacement.TrimEnd())
[IO.File]::WriteAllText($operationPath,$operation,[Text.UTF8Encoding]::new($false))

$engine = [IO.File]::ReadAllText($enginePath).Replace($crlf,$lf)
if ($engine.Contains('IIS-MANAGED-ONLY-TTD')) { throw 'AsyncIOEngine already instrumented.' }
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
$tailAnchor = '        continuation.Invoke();' + $lf + '        nextContinuation?.Invoke();'
if (([regex]::Matches($engine,[regex]::Escape($tailAnchor))).Count -ne 1) { throw 'Expected one NotifyCompletion tail.' }
$engine = $engine.Replace($tailAnchor,$tailAnchor + $lf +
'        IisManagedTtdMarkers.MarkCompletionExit(diagnosticSequence);')
[IO.File]::WriteAllText($enginePath,$engine,[Text.UTF8Encoding]::new($false))

$markerSource = @'
// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.

using System.Runtime.InteropServices;
using System.Runtime.CompilerServices;
using System.Text;
using Windows.Win32.Networking.HttpServer;

namespace Microsoft.AspNetCore.Server.IIS.Core.IO;

// IIS-MANAGED-ONLY-TTD
// All four marker arrays are pinned managed allocations. No diagnostic P/Invoke,
// replacement ANCM DLL, ReadProcessMemory, or WriteProcessMemory is used.
internal static class IisManagedTtdMarkers
{
    internal const int MaxOperations = 4096;
    internal static int Sequence;
    internal static readonly int[] ReturnMarkers = new int[MaxOperations + 1];
    private static readonly int[] PostGcMarkers = new int[MaxOperations + 1];
    private static readonly int[] CompletionEntryMarkers = new int[MaxOperations + 1];
    private static readonly int[] CompletionExitMarkers = new int[MaxOperations + 1];

    private static readonly GCHandle ReturnPin = GCHandle.Alloc(ReturnMarkers, GCHandleType.Pinned);
    private static readonly GCHandle PostGcPin = GCHandle.Alloc(PostGcMarkers, GCHandleType.Pinned);
    private static readonly GCHandle CompletionEntryPin = GCHandle.Alloc(CompletionEntryMarkers, GCHandleType.Pinned);
    private static readonly GCHandle CompletionExitPin = GCHandle.Alloc(CompletionExitMarkers, GCHandleType.Pinned);
    private static readonly byte[] ControlledPayload = Encoding.ASCII.GetBytes("IIS_HTTP_DATA_CHUNK_STALE_POINTER_PROBE_7F31D9");
    private static readonly GCHandle ControlledPayloadPin = GCHandle.Alloc(ControlledPayload, GCHandleType.Pinned);
    internal static nint ControlledPayloadAddress => (nint)ControlledPayloadPin.AddrOfPinnedObject();
    internal static uint ControlledPayloadLength => (uint)ControlledPayload.Length;

#pragma warning disable CA2255 // Test-only module initializer for diagnostic marker initialization.
    [ModuleInitializer]
    internal static void InitializeForTtd()
    {
        // Pin marker storage before the first request so static initialization
        // cannot delay the post-InvokeOperation return marker.
        Console.Error.WriteLine($"IIS-MANAGED-TTD markerArrays return=0x{unchecked((ulong)ReturnPin.AddrOfPinnedObject().ToInt64()):X} postGc=0x{unchecked((ulong)PostGcPin.AddrOfPinnedObject().ToInt64()):X} completionEntry=0x{unchecked((ulong)CompletionEntryPin.AddrOfPinnedObject().ToInt64()):X} completionExit=0x{unchecked((ulong)CompletionExitPin.AddrOfPinnedObject().ToInt64()):X}");
    }
#pragma warning restore CA2255

    private static nint SlotAddress(GCHandle pin, int sequence)
        => (nint)(pin.AddrOfPinnedObject().ToInt64() + (long)sequence * sizeof(int));

    private static unsafe void Store(GCHandle pin, int sequence)
    {
        var slots = (int*)pin.AddrOfPinnedObject().ToPointer();
        Volatile.Write(ref slots[sequence], sequence);
    }

    private static string Hex(nint value) => $"0x{unchecked((ulong)value):X}";

    internal static unsafe void MarkPendingReturn(AsyncWriteOperationBase operation)
    {
        var address = operation.DiagnosticDescriptorAddress;
        var chunks = operation.DiagnosticChunkCount;
        var elementSize = operation.DiagnosticDescriptorSize;
        if (address == 0 || chunks <= 0 || elementSize <= 0)
        {
            Console.Error.WriteLine("[IIS-MANAGED-TTD] pending operation lacked descriptor metadata.");
            return;
        }

        var sequence = operation.DiagnosticSequence;
        var returnMarkerAlreadyStored = sequence > 0 && sequence <= MaxOperations;
        if (sequence <= 0)
        {
            sequence = Interlocked.Increment(ref Sequence);
            operation.DiagnosticSequence = sequence;
        }
        if (sequence > MaxOperations)
        {
            Console.Error.WriteLine("[IIS-MANAGED-TTD] marker capacity exhausted.");
            return;
        }

        operation.DiagnosticSequence = sequence;
        var returnMarker = SlotAddress(ReturnPin, sequence);
        var postGcMarker = SlotAddress(PostGcPin, sequence);
        var completionEntryMarker = SlotAddress(CompletionEntryPin, sequence);
        var completionExitMarker = SlotAddress(CompletionExitPin, sequence);

        // The caller writes ReturnMarkers[sequence] inline immediately after
        // InvokeOperation returns. Retain a fallback for diagnostic paths that
        // did not reserve a sequence in the callee.
        if (!returnMarkerAlreadyStored)
        {
            Store(ReturnPin, sequence);
        }

        // Loopback-only negative-control experiment: deliberately clear stack descriptor
        // bytes at the first managed instruction boundary after InvokeOperation returned.
        // Do this BEFORE logging or other potentially blocking operations so the pending
        // window is not extended until after IIS has already completed the write.
        var poisonStackRequested = !operation.DiagnosticHeapArray &&
            (operation.DiagnosticPreReturnPoisonRequested ||
             File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors"));
        var poisonSnapshotMatched = operation.DiagnosticPreReturnPoisonApplied;
        var poisonApplied = operation.DiagnosticPreReturnPoisonApplied;
        if (poisonStackRequested && !poisonApplied)
        {
            // Fallback diagnostic only; the primary probe now clears within the
            // live stackalloc scope immediately after the async API returns.
            var descriptorByteCount = checked(chunks * elementSize);
            var snapshot = operation.DiagnosticDescriptorSnapshot;
            if (snapshot is not null && snapshot.Length == descriptorByteCount)
            {
                var descriptorBytes = new ReadOnlySpan<byte>((void*)address, descriptorByteCount);
                poisonSnapshotMatched = descriptorBytes.SequenceEqual(snapshot);
                if (poisonSnapshotMatched)
                {
                    new Span<byte>((void*)address, descriptorByteCount).Clear();
                    poisonApplied = true;
                }
            }
        }

        Console.Error.WriteLine(
            $"IIS-NATIVE-PENDING-TRACE event=PENDING sequence={sequence} handler=0x0 descriptors={Hex(address)} chunks={chunks} descriptorSize={elementSize} poisonRequested={poisonStackRequested.ToString().ToLowerInvariant()} poisonSnapshotMatched={poisonSnapshotMatched.ToString().ToLowerInvariant()} poisonApplied={poisonApplied.ToString().ToLowerInvariant()} returnMarker={Hex(returnMarker)} postGcMarker={Hex(postGcMarker)} completionEntryMarker={Hex(completionEntryMarker)} completionExitMarker={Hex(completionExitMarker)} tick={Environment.TickCount64} hr=0x00000000");

        if (poisonStackRequested)
        {
            Console.Error.WriteLine(
                $"IIS-POST-RETURN-DESCRIPTOR-POISON branch=stack sequence={sequence} descriptors={Hex(address)} bytes={chunks * elementSize} snapshotMatch={poisonSnapshotMatched.ToString().ToLowerInvariant()} applied={poisonApplied.ToString().ToLowerInvariant()} stage={(operation.DiagnosticPreReturnPoisonApplied ? "after-InvokeOperation-return-in-caller-before-completion" : "after-InvokeOperation-return-before-completion")}");
        }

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
        var weakTarget = operation.DiagnosticDescriptorArray?.Target as HTTP_DATA_CHUNK[];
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
            $"[IIS-CHUNK-LIFETIME-OBSERVER] sequence={sequence} pending=true branch={(operation.DiagnosticHeapArray ? "heap" : "stack")} chunks={chunks} descriptorSize={elementSize} descriptorAddress={Hex(address)} methodReturned=True forcedGcExecuted={forcedGcExecuted.ToString().ToLowerInvariant()} weakAliveAfterGC={weakAlive.ToString().ToLowerInvariant()} currentDescriptorAddressAfterGC={Hex(currentAddress)} descriptorMovedAfterGC={descriptorMoved.ToString().ToLowerInvariant()} pointerReadAfterReturn=False");
    }

    internal static void MarkCompletionEntry(int sequence)
    {
        if (sequence > 0 && sequence <= MaxOperations)
        {
            Store(CompletionEntryPin, sequence);
        }
    }

    internal static void MarkCompletionExit(int sequence)
    {
        if (sequence > 0 && sequence <= MaxOperations)
        {
            Store(CompletionExitPin, sequence);
        }
    }
}
'@

if (Test-Path $markerPath) { throw "Refusing to overwrite existing managed marker source: $markerPath" }
[IO.File]::WriteAllText($markerPath,$markerSource,[Text.UTF8Encoding]::new($false))
Write-Host 'MANAGED_ONLY_TTD_INSTRUMENTATION=PASS'
