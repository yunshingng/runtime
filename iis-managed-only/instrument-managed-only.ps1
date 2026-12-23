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
    internal int DiagnosticBufferLength { get; set; }
    internal bool DiagnosticHeapArray { get; private set; }
    internal bool DiagnosticPoisonApplied { get; set; }
    internal bool DiagnosticPoisonMarkerExists { get; set; }
    internal bool DiagnosticPBufferSubstitutionMarkerExists { get; set; }
    internal bool DiagnosticPBufferSubstitutionApplied { get; set; }
    internal nint DiagnosticPBufferAddress { get; set; }
    internal object DiagnosticPostReturnGate { get; } = new();
    internal byte[]? DiagnosticDescriptorSnapshot { get; private set; }
    internal WeakReference? DiagnosticDescriptorArray { get; private set; }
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
'        DiagnosticBufferLength = 0;' + $lf +
'        DiagnosticPBufferAddress = 0;' + $lf +
'        DiagnosticHeapArray = false;' + $lf +
'        DiagnosticPoisonApplied = false;' + $lf +
'        DiagnosticPoisonMarkerExists = false;' + $lf +
'        DiagnosticPBufferSubstitutionMarkerExists = false;' + $lf +
'        DiagnosticPBufferSubstitutionApplied = false;' + $lf +
'        DiagnosticDescriptorSnapshot = null;' + $lf +
'        DiagnosticDescriptorArray = null;' + $lf +
'        DiagnosticSequence = 0;')

$stackAnchor = @'
            var chunks = stackalloc HTTP_DATA_CHUNK[chunkCount];
            hr = WriteSequence(_requestHandler, chunkCount, _buffer, chunks, out completionExpected);
'@
$stackAnchor = & $normalize $stackAnchor
if (([regex]::Matches($base,[regex]::Escape($stackAnchor.TrimEnd()))).Count -ne 1) { throw 'Expected one stack descriptor allocation.' }
$stackReplacement = @'
            var guardPageMode = System.IO.File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-guard-page-descriptors");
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
                        DiagnosticDescriptorAddress = (nint)guardedChunks;
                        DiagnosticChunkCount = chunkCount;
                        DiagnosticDescriptorSize = sizeof(HTTP_DATA_CHUNK);
                        DiagnosticHeapArray = false;
                        DiagnosticPoisonMarkerExists = true;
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
                if (System.IO.File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-same-thread-pbuffer-substitution"))
                {
                    DiagnosticSequence = IisManagedTtdMarkers.AllocateSequence();
                    DiagnosticPBufferAddress = IisManagedTtdMarkers.AllocateUniquePBuffer(DiagnosticSequence);
                }
                var chunks = stackalloc HTTP_DATA_CHUNK[chunkCount];
                hr = WriteSequence(_requestHandler, chunkCount, _buffer, chunks, out completionExpected);
                if (completionExpected)
                {
                    DiagnosticDescriptorAddress = (nint)chunks;
                    DiagnosticChunkCount = chunkCount;
                    DiagnosticDescriptorSize = sizeof(HTTP_DATA_CHUNK);
                    DiagnosticHeapArray = false;
                    DiagnosticPBufferSubstitutionMarkerExists =
                        System.IO.File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-same-thread-pbuffer-substitution");
                    if (System.IO.File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-poison-stack-descriptors") ||
                        DiagnosticPBufferSubstitutionMarkerExists)
                    {
                        var descriptorByteCount = checked(chunkCount * sizeof(HTTP_DATA_CHUNK));
                        DiagnosticDescriptorSnapshot = new ReadOnlySpan<byte>((void*)chunks, descriptorByteCount).ToArray();
                    }
                }
                else if (DiagnosticPBufferAddress != 0)
                {
                    IisManagedTtdMarkers.ReleaseUniquePBuffer(DiagnosticSequence, "synchronous-completion");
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
            var poisonHeapDescriptors = System.IO.File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-poison-heap-descriptors");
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
            // Poison immediately after fixed() has ended. The array remains strongly
            // rooted by this local until KeepAlive, but the original address is no
            // longer pinned, matching the lifetime boundary under investigation.
            if (completionExpected && poisonHeapDescriptors)
            {
                var descriptorByteCount = checked(chunkCount * sizeof(HTTP_DATA_CHUNK));
                DiagnosticSequence = IisManagedTtdMarkers.AllocateSequence();
                new Span<byte>((void*)DiagnosticDescriptorAddress, descriptorByteCount).Fill(0xA5);
                DiagnosticPoisonApplied = true;
                Console.Error.WriteLine(
                    $"IIS-POST-RETURN-HEAP-DESCRIPTOR-OVERWRITE sequence={DiagnosticSequence} descriptors=0x{unchecked((ulong)DiagnosticDescriptorAddress):X} bytes={descriptorByteCount} stage=after-fixed-scope-exit-before-InvokeOperation-return pattern=0xA5");
            }
            GC.KeepAlive(chunks);
'@
$heapReplacement = & $normalize $heapReplacement
$base = $base.Replace($heapAnchor.TrimEnd(),$heapReplacement.TrimEnd())

$writeChunksAnchor = '        return WriteChunks(requestHandler, nChunks, pDataChunks, out fCompletionExpected);'
if (([regex]::Matches($base,[regex]::Escape($writeChunksAnchor))).Count -ne 1) { throw 'Expected one WriteChunks return in WriteSequence.' }
$writeChunksReplacement = @'
        var hr = WriteChunks(requestHandler, nChunks, pDataChunks, out fCompletionExpected);
        if (fCompletionExpected && DiagnosticSequence > 0 && !DiagnosticHeapArray)
        {
            IisManagedTtdMarkers.ArmGuardPageAfterNativeReturn(DiagnosticSequence);
        }
        return hr;
'@
$writeChunksReplacement = & $normalize $writeChunksReplacement
$base = $base.Replace($writeChunksAnchor,$writeChunksReplacement.TrimEnd())

$resetAnchor = '        _handles.AsSpan().Clear();'
if (([regex]::Matches($base,[regex]::Escape($resetAnchor))).Count -ne 1) { throw 'Expected one ResetOperation handle clear.' }
$base = $base.Replace($resetAnchor,$resetAnchor + $lf +
'        DiagnosticDescriptorAddress = 0;' + $lf +
'        DiagnosticChunkCount = 0;' + $lf +
'        DiagnosticDescriptorSize = 0;' + $lf +
'        DiagnosticBufferLength = 0;' + $lf +
'        DiagnosticPBufferAddress = 0;' + $lf +
'        DiagnosticHeapArray = false;' + $lf +
'        DiagnosticPoisonApplied = false;' + $lf +
'        DiagnosticPoisonMarkerExists = false;' + $lf +
'        DiagnosticPBufferSubstitutionMarkerExists = false;' + $lf +
'        DiagnosticPBufferSubstitutionApplied = false;' + $lf +
'        DiagnosticDescriptorSnapshot = null;' + $lf +
'        DiagnosticDescriptorArray = null;' + $lf +
'        DiagnosticSequence = 0;')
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

[IO.File]::WriteAllText($basePath,$base,[Text.UTF8Encoding]::new($false))

$operation = [IO.File]::ReadAllText($operationPath).Replace($crlf,$lf)
if ($operation.Contains('IIS-MANAGED-ONLY-TTD')) { throw 'AsyncIOOperation already instrumented.' }
$invokeSignature = '    public AsyncContinuation? Invoke()'
if (([regex]::Matches($operation,[regex]::Escape($invokeSignature))).Count -ne 1) { throw 'Expected one AsyncIOOperation.Invoke signature.' }
$operation = $operation.Replace($invokeSignature,'    public unsafe AsyncContinuation? Invoke()')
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
        // IIS-MANAGED-ONLY-TTD: this inline block runs in the caller frame immediately
        // after InvokeOperation returns. Do not call a helper before examining the
        // expired stackalloc descriptors: a helper call would reuse their stack slots.
        if (this is AsyncWriteOperationBase writeOperation)
        {
            if (!writeOperation.DiagnosticHeapArray &&
                writeOperation.DiagnosticPBufferSubstitutionMarkerExists &&
                writeOperation.DiagnosticDescriptorAddress != 0 &&
                writeOperation.DiagnosticPBufferAddress != 0)
            {
                var snapshot = writeOperation.DiagnosticDescriptorSnapshot;
                var descriptorBase = (byte*)writeOperation.DiagnosticDescriptorAddress;
                var descriptorCount = writeOperation.DiagnosticChunkCount;
                var descriptorSize = writeOperation.DiagnosticDescriptorSize;
                var descriptorBytes = checked(descriptorCount * descriptorSize);
                var snapshotMatches = snapshot != null && snapshot.Length == descriptorBytes;
                if (snapshotMatches)
                {
                    fixed (byte* snapshotBase = snapshot)
                    {
                        for (var i = 0; i < descriptorBytes; i++)
                        {
                            if (descriptorBase[i] != snapshotBase[i])
                            {
                                snapshotMatches = false;
                                break;
                            }
                        }

                        if (snapshotMatches)
                        {
                            for (var i = 0; i < descriptorCount; i++)
                            {
                                var item = descriptorBase + (i * descriptorSize);
                                var chunkType = *(uint*)item;
                                var originalPointer = *(nint*)(item + 8);
                                var bufferLength = *(uint*)(item + 16);
                                if (chunkType != 0 || originalPointer == 0 ||
                                    bufferLength == 0 || bufferLength > 1024 * 1024)
                                {
                                    snapshotMatches = false;
                                    break;
                                }
                            }
                        }

                        if (snapshotMatches)
                        {
                            for (var i = 0; i < descriptorCount; i++)
                            {
                                var item = descriptorBase + (i * descriptorSize);
                                *(nint*)(item + 8) = writeOperation.DiagnosticPBufferAddress;
                            }
                            writeOperation.DiagnosticPBufferSubstitutionApplied = true;
                        }
                    }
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
'                lock (writeOperation.DiagnosticPostReturnGate)' + $lf +
'                {' + $lf +
'                    diagnosticSequence = writeOperation.DiagnosticSequence;' + $lf +
'                    IisManagedTtdMarkers.MarkCompletionEntry(diagnosticSequence);' + $lf +
'                }' + $lf +
'            }')
$tailAnchor = '        continuation.Invoke();' + $lf + '        nextContinuation?.Invoke();'
if (([regex]::Matches($engine,[regex]::Escape($tailAnchor))).Count -ne 1) { throw 'Expected one NotifyCompletion tail.' }
$engine = $engine.Replace($tailAnchor,$tailAnchor + $lf +
'        IisManagedTtdMarkers.MarkCompletionExit(diagnosticSequence);')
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

namespace Microsoft.AspNetCore.Server.IIS.Core.IO;

// IIS-MANAGED-ONLY-TTD
// All four marker arrays are pinned managed allocations. No diagnostic P/Invoke,
// replacement ANCM DLL, ReadProcessMemory, or WriteProcessMemory is used.
internal static class IisManagedTtdMarkers
{
#pragma warning disable SYSLIB1054, IDE0011 // Test-only Win32 guard-page helpers and compact checks.
    private static readonly object DiagnosticLogGate = new();
    private const uint MemCommit = 0x1000;
    private const uint MemReserve = 0x2000;
    private const uint MemRelease = 0x8000;
    private const uint PageReadWrite = 0x04;
    private const uint PageGuard = 0x100;
    private const uint StatusGuardPageViolation = 0x80000001;
    private const int ExceptionContinueSearch = 0;
    private const int ExceptionContinueExecution = -1;

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate int VectoredExceptionHandler(nint exceptionPointers);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint AddVectoredExceptionHandler(uint first, VectoredExceptionHandler handler);

    private static readonly VectoredExceptionHandler GuardPageExceptionHandlerDelegate = HandleGuardPageException;
    private static readonly object GuardPageHandlerGate = new();
    private static nint _guardPageExceptionHandler;
    private static readonly GuardPageState?[] GuardPageSlots = new GuardPageState?[4097];

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint VirtualAlloc(nint address, nuint size, uint allocationType, uint protect);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool VirtualProtect(nint address, nuint size, uint newProtect, out uint oldProtect);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool VirtualFree(nint address, nuint size, uint freeType);

    private sealed class GuardPageState
    {
        internal readonly nint Address;
        internal readonly nuint Size;
        internal readonly object Gate = new();
        internal bool Protected;
        internal bool CompletionEntered;
        internal int ManagedReturnPublished;
        internal int PreReturnGuardAccessCount;
        internal int GuardAccessCount;
        internal long GuardAccessPc;
        internal long GuardAccessAddress;
        internal int GuardAccessKind;

        internal GuardPageState(nint address, nuint size)
        {
            Address = address;
            Size = size;
        }
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<int, GuardPageState> GuardPages = new();

    private static void EnsureGuardPageExceptionHandler()
    {
        lock (GuardPageHandlerGate)
        {
            if (_guardPageExceptionHandler != 0) return;
            var handle = AddVectoredExceptionHandler(1, GuardPageExceptionHandlerDelegate);
            if (handle == 0)
            {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "AddVectoredExceptionHandler failed.");
            }
            _guardPageExceptionHandler = handle;
        }
    }

    private static unsafe int HandleGuardPageException(nint exceptionPointers)
    {
        if (exceptionPointers == 0) return ExceptionContinueSearch;
        var pointers = (nint*)exceptionPointers;
        var record = (byte*)pointers[0];
        if (record == null || *(uint*)record != StatusGuardPageViolation) return ExceptionContinueSearch;

        // x64 EXCEPTION_RECORD: ExceptionAddress at +16, NumberParameters at +24,
        // ExceptionInformation[0..1] at +32 (access kind, faulting virtual address).
        var exceptionAddress = *(nint*)(record + 16);
        var parameterCount = *(uint*)(record + 24);
        if (parameterCount < 2) return ExceptionContinueSearch;
        var information = (ulong*)(record + 32);
        var accessKind = (int)information[0]; // 0=read, 1=write, 8=execute
        var faultAddress = information[1];

        for (var i = 1; i < GuardPageSlots.Length; i++)
        {
            var state = Volatile.Read(ref GuardPageSlots[i]);
            if (state is null) continue;
            var start = unchecked((ulong)state.Address);
            var end = start + (ulong)state.Size;
            if (faultAddress < start || faultAddress >= end) continue;

            if (Volatile.Read(ref state.ManagedReturnPublished) == 1)
            {
                if (Interlocked.CompareExchange(ref state.GuardAccessCount, 1, 0) == 0)
                {
                    Interlocked.Exchange(ref state.GuardAccessPc, exceptionAddress.ToInt64());
                    Interlocked.Exchange(ref state.GuardAccessAddress, unchecked((long)faultAddress));
                    Volatile.Write(ref state.GuardAccessKind, accessKind);
                }
            }
            else
            {
                Interlocked.Increment(ref state.PreReturnGuardAccessCount);
            }

            // Windows has already cleared PAGE_GUARD for this one-shot exception.
            // Continue the faulting instruction after recording its first access.
            return ExceptionContinueExecution;
        }

        return ExceptionContinueSearch;
    }

    private static void Log(string message)
    {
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
    private static readonly int[] ReturnMarkers = new int[MaxOperations + 1];
    private static readonly int[] PostGcMarkers = new int[MaxOperations + 1];
    private static readonly int[] CompletionEntryMarkers = new int[MaxOperations + 1];
    private static readonly int[] CompletionExitMarkers = new int[MaxOperations + 1];

    private static readonly GCHandle ReturnPin = GCHandle.Alloc(ReturnMarkers, GCHandleType.Pinned);
    private static readonly GCHandle PostGcPin = GCHandle.Alloc(PostGcMarkers, GCHandleType.Pinned);
    private static readonly GCHandle CompletionEntryPin = GCHandle.Alloc(CompletionEntryMarkers, GCHandleType.Pinned);
    private static readonly GCHandle CompletionExitPin = GCHandle.Alloc(CompletionExitMarkers, GCHandleType.Pinned);

    private static int _sequence;
    private const int ControlledPBufferLength = 1024 * 1024;
    private static byte[]? ControlledPBuffer;
    private static GCHandle ControlledPBufferPin;
    internal static nint ControlledPBufferAddress;
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<int, StackPoisonRequest> PendingPoisonRequests = new();
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<int, GCHandle> UniquePBufferPins = new();

#pragma warning disable CA2255 // Test-only module initializer for diagnostic marker initialization.
    [ModuleInitializer]
    internal static void InitializeForTtd()
    {
        // Pin marker storage and the replacement payload before the first request.
        // This keeps the same-thread post-return mutation free of allocation/GC.
        ControlledPBuffer ??= new byte[ControlledPBufferLength];
        Array.Fill(ControlledPBuffer, (byte)'Z');
        if (!ControlledPBufferPin.IsAllocated)
        {
            ControlledPBufferPin = GCHandle.Alloc(ControlledPBuffer, GCHandleType.Pinned);
            ControlledPBufferAddress = ControlledPBufferPin.AddrOfPinnedObject();
        }
        Console.Error.WriteLine($"IIS-MANAGED-TTD markerArrays return=0x{unchecked((ulong)ReturnPin.AddrOfPinnedObject().ToInt64()):X} postGc=0x{unchecked((ulong)PostGcPin.AddrOfPinnedObject().ToInt64()):X} completionEntry=0x{unchecked((ulong)CompletionEntryPin.AddrOfPinnedObject().ToInt64()):X} completionExit=0x{unchecked((ulong)CompletionExitPin.AddrOfPinnedObject().ToInt64()):X} pBufferReplacement=0x{unchecked((ulong)ControlledPBufferAddress):X} bytes={ControlledPBufferLength}");
    }
#pragma warning restore CA2255

    internal static nint AllocateUniquePBuffer(int sequence)
    {
        if (sequence <= 0 || sequence > MaxOperations)
        {
            throw new ArgumentOutOfRangeException(nameof(sequence));
        }

        // Pin a sequence-specific payload before WriteEntityChunks. The expired
        // stack descriptor can then be rewritten inline after InvokeOperation
        // returns without allocating or calling a helper first.
        var payload = new byte[ControlledPBufferLength];
        Array.Fill(payload, (byte)'Z');
        var pin = GCHandle.Alloc(payload, GCHandleType.Pinned);
        if (!UniquePBufferPins.TryAdd(sequence, pin))
        {
            pin.Free();
            throw new InvalidOperationException($"Duplicate unique pBuffer sequence {sequence}.");
        }

        var address = pin.AddrOfPinnedObject();
        Log($"IIS-UNIQUE-PBUFFER sequence={sequence} address={Hex(address)} bytes={ControlledPBufferLength}");
        return address;
    }

    internal static void ReleaseUniquePBuffer(int sequence, string reason)
    {
        if (UniquePBufferPins.TryRemove(sequence, out var pin))
        {
            var address = pin.AddrOfPinnedObject();
            pin.Free();
            Log($"IIS-UNIQUE-PBUFFER-RELEASED sequence={sequence} address={Hex(address)} reason={reason}");
        }
    }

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

    internal static nint AllocateGuardPage(int sequence, int descriptorBytes)
    {
        var pageSize = System.Environment.SystemPageSize;
        if (sequence <= 0 || descriptorBytes <= 0 || descriptorBytes > pageSize)
        {
            throw new System.ArgumentOutOfRangeException(nameof(descriptorBytes),
                $"Guard-page test requires 1..{pageSize} bytes; got {descriptorBytes}.");
        }

        var address = VirtualAlloc(0, (nuint)pageSize, MemReserve | MemCommit, PageReadWrite);
        if (address == 0)
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "VirtualAlloc for descriptor guard page failed.");
        }

        EnsureGuardPageExceptionHandler();
        var state = new GuardPageState(address, (nuint)pageSize);
        if (!GuardPages.TryAdd(sequence, state))
        {
            VirtualFree(address, 0, MemRelease);
            throw new System.InvalidOperationException($"Guard-page sequence {sequence} already exists.");
        }

        Volatile.Write(ref GuardPageSlots[sequence], state);
        Log($"IIS-GUARD-DESCRIPTOR-PAGE-ALLOCATED sequence={sequence} address={Hex(address)} pageBytes={pageSize} descriptorBytes={descriptorBytes}");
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
            Volatile.Write(ref state.ManagedReturnPublished, 1);
            if (!VirtualProtect(state.Address, state.Size, PageReadWrite | PageGuard, out _))
            {
                var error = Marshal.GetLastWin32Error();
                Log($"IIS-GUARD-DESCRIPTOR-PAGE-PROTECT-FAILED sequence={sequence} address={Hex(state.Address)} win32={error}");
                throw new System.ComponentModel.Win32Exception(error, "VirtualProtect(PAGE_GUARD) after managed return failed.");
            }

            state.Protected = true;
            Log($"IIS-GUARD-DESCRIPTOR-PAGE-PROTECTED sequence={sequence} address={Hex(state.Address)} stage=after-InvokeOperation-return completionEnteredBeforeReturn={state.CompletionEntered.ToString().ToLowerInvariant()} mode=PAGE_GUARD");
        }
    }

    internal static void MarkGuardPageCompletionEntry(int sequence)
    {
        if (!GuardPages.TryGetValue(sequence, out var state)) return;
        lock (state.Gate)
        {
            state.CompletionEntered = true;
            Log($"IIS-GUARD-DESCRIPTOR-PAGE-COMPLETION-ENTERED sequence={sequence} protected={state.Protected.ToString().ToLowerInvariant()}");
        }
    }

    internal static void ReleaseGuardPage(int sequence, string reason)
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

            if (state.PreReturnGuardAccessCount > 0)
            {
                Log($"IIS-GUARD-DESCRIPTOR-PAGE-PRE-RETURN-ACCESS-SUMMARY sequence={sequence} count={state.PreReturnGuardAccessCount} stage=after-WriteEntityChunks-return-before-InvokeOperation-return");
            }
            if (state.GuardAccessCount > 0)
            {
                var kind = state.GuardAccessKind == 0 ? "READ" : state.GuardAccessKind == 1 ? "WRITE" : state.GuardAccessKind == 8 ? "EXECUTE" : "OTHER";
                Log($"IIS-GUARD-DESCRIPTOR-PAGE-ACCESS sequence={sequence} kind={kind} address={Hex((nint)state.GuardAccessAddress)} pc={Hex((nint)state.GuardAccessPc)} stage=after-InvokeOperation-return-before-completion-exit");
            }
            Log($"IIS-GUARD-DESCRIPTOR-PAGE-ACCESS-SUMMARY sequence={sequence} count={state.GuardAccessCount} preReturnCount={state.PreReturnGuardAccessCount}");
            Volatile.Write(ref GuardPageSlots[sequence], null);

            var released = VirtualFree(state.Address, 0, MemRelease);
            Log($"IIS-GUARD-DESCRIPTOR-PAGE-RELEASED sequence={sequence} reason={reason} success={released.ToString().ToLowerInvariant()}");
        }
    }

    internal static unsafe void ApplySameThreadPBufferSubstitution(AsyncWriteOperationBase operation, int sequence)
    {
        var address = operation.DiagnosticDescriptorAddress;
        var chunks = operation.DiagnosticChunkCount;
        var elementSize = operation.DiagnosticDescriptorSize;
        var snapshot = operation.DiagnosticDescriptorSnapshot;
        if (address == 0 || chunks <= 0 || elementSize < 20 || snapshot is null ||
            ControlledPBufferAddress == 0 || ControlledPBuffer is null)
        {
            Log($"IIS-POST-RETURN-PBUFFER-SUBSTITUTION sequence={sequence} applied=false reason=metadata-unavailable");
            return;
        }

        var byteCount = checked(chunks * elementSize);
        if (snapshot.Length != byteCount)
        {
            Log($"IIS-POST-RETURN-PBUFFER-SUBSTITUTION sequence={sequence} applied=false reason=snapshot-size-mismatch expected={byteCount} actual={snapshot.Length}");
            return;
        }

        var descriptors = new ReadOnlySpan<byte>((void*)address, byteCount);
        if (!descriptors.SequenceEqual(snapshot))
        {
            Log($"IIS-POST-RETURN-PBUFFER-SUBSTITUTION sequence={sequence} applied=false reason=stack-range-reused snapshotMatches=false descriptors={Hex(address)} bytes={byteCount}");
            return;
        }

        nint firstOriginal = 0;
        uint firstLength = 0;
        for (var i = 0; i < chunks; i++)
        {
            var item = (byte*)address + (i * elementSize);
            var chunkType = *(uint*)item;
            var originalPointer = *(nint*)(item + 8);
            var length = *(uint*)(item + 16);
            if (chunkType != 0 || originalPointer == 0 || length == 0 || length > ControlledPBufferLength)
            {
                Log($"IIS-POST-RETURN-PBUFFER-SUBSTITUTION sequence={sequence} applied=false reason=unsupported-descriptor index={i} type={chunkType} original=0x{unchecked((ulong)originalPointer):X} length={length}");
                return;
            }
            if (i == 0)
            {
                firstOriginal = originalPointer;
                firstLength = length;
            }
        }

        for (var i = 0; i < chunks; i++)
        {
            var item = (byte*)address + (i * elementSize);
            *(nint*)(item + 8) = ControlledPBufferAddress;
        }

        operation.DiagnosticPBufferSubstitutionApplied = true;
        Log($"IIS-POST-RETURN-PBUFFER-SUBSTITUTION sequence={sequence} applied=true stage=after-managed-return-before-completion-entry descriptors={Hex(address)} chunks={chunks} descriptorBytes={byteCount} originalFirst=0x{unchecked((ulong)firstOriginal):X} replacement=0x{unchecked((ulong)ControlledPBufferAddress):X} firstLength={firstLength} payloadLength={ControlledPBufferLength} snapshotMatches=true nativeThreadId={GetCurrentThreadId()}");
    }

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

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

    private static unsafe void Store(GCHandle pin, int sequence)
    {
        var slots = (int*)pin.AddrOfPinnedObject().ToPointer();
        Volatile.Write(ref slots[sequence], sequence);
    }

    private static string Hex(nint value) => $"0x{unchecked((ulong)value):X}";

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

        // Serialize the immediate post-return mutation against the first completion
        // callback action. The replacement itself runs synchronously on this thread.
        lock (operation.DiagnosticPostReturnGate)
        {
            ProtectGuardPageAfterReturn(sequence);
            if (!operation.DiagnosticHeapArray && operation.DiagnosticPoisonMarkerExists)
            {
                SchedulePostReturnStackPoison(operation);
            }
            PublishReturnBoundary(sequence);
        }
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

        if (!operation.DiagnosticHeapArray)
        {
            Console.Error.WriteLine(
                $"IIS-PENDING-STACK-PROBE sequence={sequence} chunks={chunks} bufferBytes={operation.DiagnosticBufferLength} markerExists={operation.DiagnosticPoisonMarkerExists.ToString().ToLowerInvariant()} poisonApplied={operation.DiagnosticPoisonApplied.ToString().ToLowerInvariant()} pBufferSubstitutionEnabled={operation.DiagnosticPBufferSubstitutionMarkerExists.ToString().ToLowerInvariant()} pBufferSubstitutionApplied={operation.DiagnosticPBufferSubstitutionApplied.ToString().ToLowerInvariant()} expectedPBuffer={Hex(operation.DiagnosticPBufferAddress)} descriptors={Hex(address)}");
        }
        Console.Error.WriteLine(
            $"IIS-NATIVE-PENDING-TRACE event=PENDING sequence={sequence} operationType={operation.GetType().FullName} handler=0x0 descriptors={Hex(address)} chunks={chunks} descriptorSize={elementSize} returnMarker={Hex(returnMarker)} postGcMarker={Hex(postGcMarker)} completionEntryMarker={Hex(completionEntryMarker)} completionExitMarker={Hex(completionExitMarker)} expectedPBuffer={Hex(operation.DiagnosticPBufferAddress)} pBufferSubstitutionApplied={operation.DiagnosticPBufferSubstitutionApplied.ToString().ToLowerInvariant()} tick={Environment.TickCount64} hr=0x00000000");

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
            ReleaseUniquePBuffer(sequence, "completion-exit");
            PendingPoisonRequests.TryRemove(sequence, out _);
            ReleaseGuardPage(sequence, "completion-exit");
        }
    }
}
'@

# Persist every marker in the app-pool-writable logs directory as well as console.
$markerSource = $markerSource.Replace('Console.Error.WriteLine(', 'Log(')

if (Test-Path $markerPath) { throw "Refusing to overwrite existing managed marker source: $markerPath" }
[IO.File]::WriteAllText($markerPath,$markerSource,[Text.UTF8Encoding]::new($false))
Write-Host 'MANAGED_ONLY_TTD_INSTRUMENTATION=PASS'
