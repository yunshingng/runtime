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
'        DiagnosticHeapArray = false;' + $lf +
'        DiagnosticPoisonApplied = false;' + $lf +
'        DiagnosticPoisonMarkerExists = false;' + $lf +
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
                if (poisonHeapDescriptors)
                {
                    // Allocate the test sequence before fixed() exits so no managed call
                    // can trigger GC/move the array between unpinning and the poison write.
                    DiagnosticSequence = IisManagedTtdMarkers.AllocateSequence();
                }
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
                    new Span<byte>((void*)DiagnosticDescriptorAddress, descriptorByteCount).Fill(0xA5);
                    DiagnosticPoisonApplied = true;
                    Console.Error.WriteLine(
                        $"IIS-POST-RETURN-HEAP-DESCRIPTOR-OVERWRITE sequence={DiagnosticSequence} descriptors=0x{unchecked((ulong)DiagnosticDescriptorAddress):X} bytes={descriptorByteCount} stage=after-fixed-scope-exit-before-InvokeOperation-return pattern=0xA5");
                }
                GC.KeepAlive(chunks);
            }
'@
$heapReplacement = & $normalize $heapReplacement
$base = $base.Replace($heapAnchor.TrimEnd(),$heapReplacement.TrimEnd())

$writeChunksAnchor = '        return WriteChunks(requestHandler, nChunks, pDataChunks, out fCompletionExpected);'
if (([regex]::Matches($base,[regex]::Escape($writeChunksAnchor))).Count -ne 1) { throw 'Expected one WriteChunks return in WriteSequence.' }
$writeChunksReplacement = @'
        var hr = WriteChunks(requestHandler, nChunks, pDataChunks, out fCompletionExpected);
        if (fCompletionExpected && DiagnosticSequence > 0)
        {
            // Arm both stack and heap guard backing immediately after the native API
            // returns; managed-return markers separately classify this pre-return window.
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
'        DiagnosticHeapArray = false;' + $lf +
'        DiagnosticPoisonApplied = false;' + $lf +
'        DiagnosticPoisonMarkerExists = false;' + $lf +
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
    private const uint GetModuleHandleExFlagUnchangedRefCount = 0x2;
    private const uint GetModuleHandleExFlagFromAddress = 0x4;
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

    [DllImport("kernel32.dll", EntryPoint = "GetModuleHandleExW", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetModuleHandleExW(uint flags, nint address, out nint moduleHandle);

    [DllImport("kernel32.dll", EntryPoint = "GetModuleFileNameW", ExactSpelling = true, SetLastError = true)]
    private static extern unsafe uint GetModuleFileNameW(nint moduleHandle, char* fileName, uint size);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern uint GetCurrentThreadId();

    private sealed class GuardPageState
    {
        internal readonly nint Address;
        internal readonly nuint Size;
        internal readonly object Gate = new();
        internal bool Protected;
        internal bool CompletionEntered;
        internal int DescriptorLifetimeEnded;
        internal int PreReturnGuardAccessCount;
        internal int GuardAccessCount;
        internal long GuardAccessPc;
        internal long GuardAccessAddress;
        internal int GuardAccessKind;
        internal int GuardAccessThreadId;
        internal int GuardAccessAfterCompletionEntry;
        internal int GuardAccessAfterPoison;
        internal int GuardAccessAfterLifetimeEnded;
        internal int PrePoisonGuardAccessCount;
        internal long PrePoisonGuardAccessPc;
        internal long PrePoisonGuardAccessAddress;
        internal int PrePoisonGuardAccessKind;
        internal int PrePoisonGuardAccessThreadId;
        internal int PrePoisonGuardAccessAfterCompletionEntry;
        internal int PrePoisonGuardAccessAfterLifetimeEnded;
        internal GCHandle ReplacementPayloadPin;
        internal bool DescriptorPoisonApplied;
        internal int DescriptorPoisonChunks;
        internal int DescriptorPoisonBytes;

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

            if (Volatile.Read(ref state.DescriptorLifetimeEnded) == 1)
            {
                if (Interlocked.CompareExchange(ref state.GuardAccessCount, 1, 0) == 0)
                {
                    Interlocked.Exchange(ref state.GuardAccessPc, exceptionAddress.ToInt64());
                    Interlocked.Exchange(ref state.GuardAccessAddress, unchecked((long)faultAddress));
                    Volatile.Write(ref state.GuardAccessKind, accessKind);
                    Volatile.Write(ref state.GuardAccessThreadId, unchecked((int)GetCurrentThreadId()));
                    Volatile.Write(ref state.GuardAccessAfterCompletionEntry, state.CompletionEntered ? 1 : 0);
                    Volatile.Write(ref state.GuardAccessAfterPoison, Volatile.Read(ref state.DescriptorPoisonApplied) ? 1 : 0);
                    Volatile.Write(ref state.GuardAccessAfterLifetimeEnded, Volatile.Read(ref state.DescriptorLifetimeEnded));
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
    private static readonly int[] ReturnMarkers = new int[MaxOperations + 1];
    private static readonly int[] PostGcMarkers = new int[MaxOperations + 1];
    private static readonly int[] CompletionEntryMarkers = new int[MaxOperations + 1];
    private static readonly int[] CompletionExitMarkers = new int[MaxOperations + 1];

    private static readonly GCHandle ReturnPin = GCHandle.Alloc(ReturnMarkers, GCHandleType.Pinned);
    private static readonly GCHandle PostGcPin = GCHandle.Alloc(PostGcMarkers, GCHandleType.Pinned);
    private static readonly GCHandle CompletionEntryPin = GCHandle.Alloc(CompletionEntryMarkers, GCHandleType.Pinned);
    private static readonly GCHandle CompletionExitPin = GCHandle.Alloc(CompletionExitMarkers, GCHandleType.Pinned);

    private static int _sequence;
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<int, StackPoisonRequest> PendingPoisonRequests = new();

#pragma warning disable CA2255 // Test-only module initializer for diagnostic marker initialization.
    [ModuleInitializer]
    internal static void InitializeForTtd()
    {
        // Pin marker storage before the first request so static initialization
        // cannot delay the post-InvokeOperation return marker.
        Console.Error.WriteLine($"IIS-MANAGED-TTD markerArrays return=0x{unchecked((ulong)ReturnPin.AddrOfPinnedObject().ToInt64()):X} postGc=0x{unchecked((ulong)PostGcPin.AddrOfPinnedObject().ToInt64()):X} completionEntry=0x{unchecked((ulong)CompletionEntryPin.AddrOfPinnedObject().ToInt64()):X} completionExit=0x{unchecked((ulong)CompletionExitPin.AddrOfPinnedObject().ToInt64()):X}");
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

        var expectedPages = checked((int)(state.Size / (nuint)pageSize));
        for (var pageIndex = 0; pageIndex < expectedPages; pageIndex++)
        {
            var address = (byte*)state.Address + (pageIndex * pageSize);
            var observedByte = System.Threading.Volatile.Read(ref address[0]);
            GC.KeepAlive(observedByte);
        }

        var observedFaults = Interlocked.Exchange(ref state.PreReturnGuardAccessCount, 0);
        if (observedFaults < expectedPages)
        {
            throw new InvalidOperationException($"PAGE_GUARD self-test failed for sequence {sequence}: expected {expectedPages} guard faults, observed {observedFaults}.");
        }

        // Each self-test read consumes that page's one-shot guard. Re-arm all pages
        // before any descriptor is populated or passed to IIS.
        if (!VirtualProtect(state.Address, state.Size, PageReadWrite | PageGuard, out _))
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "VirtualProtect after PAGE_GUARD self-test failed.");
        }
        state.Protected = true;
        Log($"IIS-GUARD-DESCRIPTOR-PAGE-SELFTEST sequence={sequence} expectedPages={expectedPages} observedFaults={observedFaults} result=PASS");
    }

    internal static nint AllocateGuardPage(int sequence, int descriptorBytes)
    {
        var pageSize = System.Environment.SystemPageSize;
        if (sequence <= 0 || descriptorBytes <= 0 || descriptorBytes > 1024 * 1024)
        {
            throw new System.ArgumentOutOfRangeException(nameof(descriptorBytes),
                $"Guard-page test requires 1..1048576 bytes; got {descriptorBytes}.");
        }
        // The heap descriptor branch can exceed a single 4 KiB page. Reserve and
        // commit a page-rounded span so every descriptor byte is guarded together.
        var allocationBytes = checked(((descriptorBytes + pageSize - 1) / pageSize) * pageSize);

        var address = VirtualAlloc(0, (nuint)allocationBytes, MemReserve | MemCommit, PageReadWrite);
        if (address == 0)
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "VirtualAlloc for descriptor guard page failed.");
        }

        EnsureGuardPageExceptionHandler();
        var state = new GuardPageState(address, (nuint)allocationBytes);
        if (!GuardPages.TryAdd(sequence, state))
        {
            VirtualFree(address, 0, MemRelease);
            throw new System.InvalidOperationException($"Guard-page sequence {sequence} already exists.");
        }

        Volatile.Write(ref GuardPageSlots[sequence], state);
        VerifyGuardPageExceptionHandler(sequence, state, pageSize);
        Log($"IIS-GUARD-DESCRIPTOR-PAGE-ALLOCATED sequence={sequence} address={Hex(address)} allocationBytes={allocationBytes} pageBytes={pageSize} descriptorBytes={descriptorBytes}");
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

    internal static void MarkHeapDescriptorScopeExit(int sequence)
    {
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

    internal static unsafe void PoisonGuardPageDescriptors(int sequence, AsyncWriteOperationBase operation)
    {
        if (!File.Exists(@"C:\ProgramData\IisAsyncChunkLifetimeLab\enable-guard-page-descriptor-poison")) return;
        if (!GuardPages.TryGetValue(sequence, out var state)) return;

        lock (state.Gate)
        {
            if (!GuardPages.TryGetValue(sequence, out var activeState) ||
                !System.Object.ReferenceEquals(activeState, state) || state.DescriptorPoisonApplied)
            {
                return;
            }

            if (!VirtualProtect(state.Address, state.Size, PageReadWrite, out _))
            {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "VirtualProtect before descriptor poison failed.");
            }
            state.Protected = false;

            try
            {
                var chunks = (HTTP_DATA_CHUNK*)state.Address;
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
            }
            catch
            {
                if (state.ReplacementPayloadPin.IsAllocated) state.ReplacementPayloadPin.Free();
                throw;
            }
            finally
            {
                // Preserve a native access in the post-lifetime / pre-poison window,
                // then reset the primary slot so a later access can prove consumption
                // of the replacement Z-backed descriptors.
                if (state.GuardAccessCount > 0)
                {
                    Volatile.Write(ref state.PrePoisonGuardAccessCount, state.GuardAccessCount);
                    Interlocked.Exchange(ref state.PrePoisonGuardAccessPc, Interlocked.Read(ref state.GuardAccessPc));
                    Interlocked.Exchange(ref state.PrePoisonGuardAccessAddress, Interlocked.Read(ref state.GuardAccessAddress));
                    Volatile.Write(ref state.PrePoisonGuardAccessKind, state.GuardAccessKind);
                    Volatile.Write(ref state.PrePoisonGuardAccessThreadId, state.GuardAccessThreadId);
                    Volatile.Write(ref state.PrePoisonGuardAccessAfterCompletionEntry, state.GuardAccessAfterCompletionEntry);
                    Volatile.Write(ref state.PrePoisonGuardAccessAfterLifetimeEnded, state.GuardAccessAfterLifetimeEnded);
                }
                Interlocked.Exchange(ref state.GuardAccessCount, 0);
                Interlocked.Exchange(ref state.GuardAccessPc, 0);
                Interlocked.Exchange(ref state.GuardAccessAddress, 0);
                Volatile.Write(ref state.GuardAccessAfterPoison, 0);
                Volatile.Write(ref state.GuardAccessAfterLifetimeEnded, 0);
                if (!VirtualProtect(state.Address, state.Size, PageReadWrite | PageGuard, out _))
                {
                    state.Protected = false;
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "VirtualProtect after descriptor poison failed.");
                }
                state.Protected = true;
            }

            Log($"IIS-GUARD-DESCRIPTOR-POISON sequence={sequence} chunks={state.DescriptorPoisonChunks} bytes={state.DescriptorPoisonBytes} pattern=0x5A stage=after-InvokeOperation-return descriptorPoisonApplied=true");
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
            if (state.PrePoisonGuardAccessCount > 0)
            {
                var kind = state.PrePoisonGuardAccessKind == 0 ? "READ" : state.PrePoisonGuardAccessKind == 1 ? "WRITE" : state.PrePoisonGuardAccessKind == 8 ? "EXECUTE" : "OTHER";
                var module = ModuleNameForAddress((nint)state.PrePoisonGuardAccessPc).Replace(' ', '_');
                Log($"IIS-GUARD-DESCRIPTOR-PAGE-ACCESS sequence={sequence} kind={kind} address={Hex((nint)state.PrePoisonGuardAccessAddress)} pc={Hex((nint)state.PrePoisonGuardAccessPc)} module={module} threadId={state.PrePoisonGuardAccessThreadId} completionEntered={state.PrePoisonGuardAccessAfterCompletionEntry == 1} descriptorLifetimeEnded={state.PrePoisonGuardAccessAfterLifetimeEnded == 1} descriptorPoisonApplied=false phase=PRE_POISON stage=after-descriptor-lifetime-end-before-descriptor-poison");
            }
            if (state.GuardAccessCount > 0)
            {
                var kind = state.GuardAccessKind == 0 ? "READ" : state.GuardAccessKind == 1 ? "WRITE" : state.GuardAccessKind == 8 ? "EXECUTE" : "OTHER";
                var module = ModuleNameForAddress((nint)state.GuardAccessPc).Replace(' ', '_');
                Log($"IIS-GUARD-DESCRIPTOR-PAGE-ACCESS sequence={sequence} kind={kind} address={Hex((nint)state.GuardAccessAddress)} pc={Hex((nint)state.GuardAccessPc)} module={module} threadId={state.GuardAccessThreadId} completionEntered={state.GuardAccessAfterCompletionEntry == 1} descriptorLifetimeEnded={state.GuardAccessAfterLifetimeEnded == 1} descriptorPoisonApplied={state.GuardAccessAfterPoison == 1} phase=POST_POISON stage=after-descriptor-poison-before-completion-exit");
            }
            Log($"IIS-GUARD-DESCRIPTOR-PAGE-ACCESS-SUMMARY sequence={sequence} count={state.GuardAccessCount} preReturnCount={state.PreReturnGuardAccessCount} descriptorPoisonApplied={state.DescriptorPoisonApplied} poisonedChunks={state.DescriptorPoisonChunks} poisonedBytes={state.DescriptorPoisonBytes}");
            if (state.ReplacementPayloadPin.IsAllocated)
            {
                state.ReplacementPayloadPin.Free();
            }
            Volatile.Write(ref GuardPageSlots[sequence], null);

            var released = VirtualFree(state.Address, 0, MemRelease);
            Log($"IIS-GUARD-DESCRIPTOR-PAGE-RELEASED sequence={sequence} reason={reason} success={released.ToString().ToLowerInvariant()}");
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

        // Protect independent descriptor pages and, when explicitly requested,
        // schedule a one-shot overwrite of the original expired stack descriptors.
        ProtectGuardPageAfterReturn(sequence);
        PoisonGuardPageDescriptors(sequence, operation);
        if (!operation.DiagnosticHeapArray && operation.DiagnosticPoisonMarkerExists && operation.DiagnosticDescriptorSnapshot is not null)
        {
            SchedulePostReturnStackPoison(operation);
        }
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

        if (!operation.DiagnosticHeapArray)
        {
            Console.Error.WriteLine(
                $"IIS-PENDING-STACK-PROBE sequence={sequence} chunks={chunks} bufferBytes={operation.DiagnosticBufferLength} markerExists={operation.DiagnosticPoisonMarkerExists.ToString().ToLowerInvariant()} poisonApplied={operation.DiagnosticPoisonApplied.ToString().ToLowerInvariant()} descriptors={Hex(address)}");
        }
        Console.Error.WriteLine(
            $"IIS-NATIVE-PENDING-TRACE event=PENDING sequence={sequence} operationType={operation.GetType().FullName} handler=0x0 descriptors={Hex(address)} chunks={chunks} descriptorSize={elementSize} returnMarker={Hex(returnMarker)} postGcMarker={Hex(postGcMarker)} completionEntryMarker={Hex(completionEntryMarker)} completionExitMarker={Hex(completionExitMarker)} tick={Environment.TickCount64} hr=0x00000000");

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
}
'@

# Persist every marker in the app-pool-writable logs directory as well as console.
# Keep diagnostic records on stderr; IIS stdout logging captures them under the app-pool-writable logs directory.

if (Test-Path $markerPath) { throw "Refusing to overwrite existing managed marker source: $markerPath" }
[IO.File]::WriteAllText($markerPath,$markerSource,[Text.UTF8Encoding]::new($false))
Write-Host 'MANAGED_ONLY_TTD_INSTRUMENTATION=PASS'
