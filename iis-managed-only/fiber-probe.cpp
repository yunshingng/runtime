#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <http.h>
#include <malloc.h>
#include <stdint.h>
#include <string.h>
#include <mutex>
#include <vector>

namespace
{
    constexpr SIZE_T kFiberStackReserve = 1024 * 1024;
    constexpr SIZE_T kFiberStackCommit = 64 * 1024;
    constexpr DWORD kGuardPageViolation = 0x80000001u;

    struct GuardEvent
    {
        volatile LONG Count;
        DWORD AccessKind;
        DWORD ThreadId;
        DWORD CompletionEntered;
        DWORD DescriptorAccess;
        ULONG_PTR FaultAddress;
        ULONG_PTR InstructionPointer;
    };

    GuardEvent g_preCallGuardEvent{};
    GuardEvent g_postReturnGuardEvent{};
    volatile LONG g_guardPhase = 0; // 0 = inside native API call; 1 = after API return.
    volatile LONG g_completionEntered = 0;
    volatile LONG g_fiberReturnMarker = 0;
    ULONG_PTR g_guardPageStart = 0;
    ULONG_PTR g_guardPageEnd = 0;
    ULONG_PTR g_descriptorStart = 0;
    ULONG_PTR g_descriptorEnd = 0;
    PVOID g_guardHandler = nullptr;

    LONG CALLBACK FiberDescriptorGuardHandler(PEXCEPTION_POINTERS exceptionPointers)
    {
        if (exceptionPointers == nullptr || exceptionPointers->ExceptionRecord == nullptr)
        {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        PEXCEPTION_RECORD record = exceptionPointers->ExceptionRecord;
        if (record->ExceptionCode != kGuardPageViolation || record->NumberParameters < 2)
        {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        const ULONG_PTR faultAddress = static_cast<ULONG_PTR>(record->ExceptionInformation[1]);
        if (faultAddress < g_guardPageStart || faultAddress >= g_guardPageEnd)
        {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        GuardEvent* event = InterlockedCompareExchange(&g_guardPhase, 0, 0) == 0
            ? &g_preCallGuardEvent
            : &g_postReturnGuardEvent;
        if (InterlockedCompareExchange(&event->Count, -1, 0) == 0)
        {
            event->AccessKind = static_cast<DWORD>(record->ExceptionInformation[0]);
            event->ThreadId = GetCurrentThreadId();
            event->CompletionEntered = static_cast<DWORD>(
                InterlockedCompareExchange(&g_completionEntered, 0, 0));
            event->DescriptorAccess =
                faultAddress >= g_descriptorStart && faultAddress < g_descriptorEnd ? 1u : 0u;
            event->FaultAddress = faultAddress;
            event->InstructionPointer = reinterpret_cast<ULONG_PTR>(record->ExceptionAddress);
            MemoryBarrier();
            InterlockedExchange(&event->Count, 1);
        }

        // PAGE_GUARD is one-shot. Resume the exact instruction after recording it.
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    using HttpWriteResponseBytesFn = HRESULT (__cdecl *)(
        void* pInProcessHandler,
        HTTP_DATA_CHUNK* pDataChunks,
        DWORD dwChunks,
        BOOL* pfCompletionExpected);

    struct FiberCall
    {
        void* parentFiber = nullptr;
        void* handler = nullptr;
        HTTP_DATA_CHUNK* source = nullptr;
        DWORD chunkCount = 0;
        HttpWriteResponseBytesFn writeFn = nullptr;
        HTTP_DATA_CHUNK* fiberDescriptors = nullptr;
        void* fiberAllocationBase = nullptr;
        void* fiber = nullptr;
        SIZE_T descriptorBytes = 0;
        SIZE_T descriptorOffset = 0;
        SIZE_T pageSize = 0;
        void* replacementPayload = nullptr;
        SIZE_T payloadBytes = 0;
        bool postReturnGuardArmed = false;
        HRESULT hr = E_FAIL;
        BOOL completionExpected = FALSE;
        DWORD virtualQueryError = ERROR_SUCCESS;
        bool apiReturned = false;
    };

    struct HeldAllocation
    {
        void* suspendedFiber = nullptr;
        void* replacementPayload = nullptr;
        SIZE_T payloadBytes = 0;
    };

    std::mutex g_allocationLock;
    std::vector<HeldAllocation> g_heldAllocations;

    // Keep the descriptor alloca in a distinct, non-inlined stack frame.
    // Returning from this function ends that frame's lifetime while the outer
    // FiberCallProc frame keeps the same physical stack pages committed.
    __declspec(noinline) void InvokeWriteInExpiredStackFrame(FiberCall* call)
    {
        SYSTEM_INFO systemInfo{};
        GetSystemInfo(&systemInfo);
        call->pageSize = systemInfo.dwPageSize;

        // Leave an additional page between the descriptor page and the outer
        // FiberCallProc frame so PAGE_GUARD cannot fire on the outer frame.
        const SIZE_T allocationBytes = call->descriptorBytes + (call->pageSize * 2);
        void* raw = _alloca(allocationBytes);
        const uintptr_t aligned = (reinterpret_cast<uintptr_t>(raw) + call->pageSize - 1) &
                                  ~(static_cast<uintptr_t>(call->pageSize) - 1);
        auto* descriptors = reinterpret_cast<HTTP_DATA_CHUNK*>(aligned);
        memcpy(descriptors, call->source, call->descriptorBytes);

        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(descriptors, &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.AllocationBase == nullptr)
        {
            call->virtualQueryError = GetLastError();
            return;
        }

        call->fiberDescriptors = descriptors;
        call->fiberAllocationBase = mbi.AllocationBase;
        call->descriptorOffset = reinterpret_cast<uintptr_t>(descriptors) -
                                 reinterpret_cast<uintptr_t>(mbi.AllocationBase);

        // Guard the descriptor-only page before entering the real ANCM export.
        // The first event records any user-mode read/write performed synchronously
        // while http_write_response_bytes / WriteEntityChunks is on the stack.
        if (g_guardHandler == nullptr)
        {
            g_guardHandler = AddVectoredExceptionHandler(1, FiberDescriptorGuardHandler);
        }
        if (g_guardHandler == nullptr)
        {
            call->hr = HRESULT_FROM_WIN32(GetLastError());
            call->apiReturned = true;
            return;
        }

        ZeroMemory(&g_preCallGuardEvent, sizeof(g_preCallGuardEvent));
        ZeroMemory(&g_postReturnGuardEvent, sizeof(g_postReturnGuardEvent));
        InterlockedExchange(&g_completionEntered, 0);
        InterlockedExchange(&g_guardPhase, 0);
        g_guardPageStart = reinterpret_cast<ULONG_PTR>(descriptors);
        g_guardPageEnd = g_guardPageStart + call->pageSize;
        g_descriptorStart = reinterpret_cast<ULONG_PTR>(descriptors);
        g_descriptorEnd = g_descriptorStart + call->descriptorBytes;

        DWORD preCallOldProtect = 0;
        if (!VirtualProtect(descriptors, call->pageSize,
                            PAGE_READWRITE | PAGE_GUARD, &preCallOldProtect))
        {
            call->hr = HRESULT_FROM_WIN32(GetLastError());
            call->apiReturned = true;
            return;
        }

        call->hr = call->writeFn(
            call->handler,
            descriptors,
            call->chunkCount,
            &call->completionExpected);
        call->apiReturned = true;

        if (call->completionExpected && SUCCEEDED(call->hr))
        {
            // Repoint the expired descriptors at a safe Z payload immediately
            // after the real ANCM export returns, then guard the descriptor page
            // before this stack frame unwinds. There is no unguarded parent-frame
            // gap in which a late native dereference can escape observation.
            SIZE_T offset = 0;
            for (DWORD index = 0; index < call->chunkCount; ++index)
            {
                descriptors[index].FromMemory.pBuffer =
                    static_cast<BYTE*>(call->replacementPayload) + offset;
                offset += descriptors[index].FromMemory.BufferLength;
            }

            DWORD oldProtect = 0;
            if (!VirtualProtect(descriptors, call->pageSize,
                                PAGE_READWRITE, &oldProtect))
            {
                call->hr = HRESULT_FROM_WIN32(GetLastError());
                return;
            }

            InterlockedExchange(&g_guardPhase, 1);
            if (!VirtualProtect(descriptors, call->pageSize,
                                PAGE_READWRITE | PAGE_GUARD, &oldProtect))
            {
                call->hr = HRESULT_FROM_WIN32(GetLastError());
                return;
            }
            call->postReturnGuardArmed = true;
        }
        // Returning unwinds this exact descriptor frame before the parent resumes.
    }

    void WINAPI FiberCallProc(void* parameter)
    {
        auto* call = static_cast<FiberCall*>(parameter);
        InvokeWriteInExpiredStackFrame(call);
        // This one-shot marker is written only for the pending operation, immediately
        // after the descriptor-owning stack frame has returned.
        if (call->completionExpected)
        {
            InterlockedExchange(&g_fiberReturnMarker, 1);
        }
        SwitchToFiber(call->parentFiber);
    }

    HRESULT ResolveWriteExport(HttpWriteResponseBytesFn& writeFn)
    {
        HMODULE module = GetModuleHandleW(L"aspnetcorev2_inprocess.dll");
        if (module == nullptr)
        {
            return HRESULT_FROM_WIN32(GetLastError() == ERROR_SUCCESS ? ERROR_MOD_NOT_FOUND : GetLastError());
        }

        FARPROC proc = GetProcAddress(module, "http_write_response_bytes");
        if (proc == nullptr)
        {
            return HRESULT_FROM_WIN32(GetLastError());
        }

        writeFn = reinterpret_cast<HttpWriteResponseBytesFn>(proc);
        return S_OK;
    }
}

extern "C" __declspec(dllexport)
HRESULT __cdecl IisFiberProbeWriteWithStackReclaim(
    void* pInProcessHandler,
    HTTP_DATA_CHUNK* source,
    DWORD chunkCount,
    BOOL* completionExpected,
    ULONG_PTR* descriptorAddress,
    ULONG_PTR* replacementBase,
    ULONG_PTR* fiberReturnMarkerAddress,
    DWORD* probeFlags)
{
    if (pInProcessHandler == nullptr || source == nullptr || chunkCount == 0 ||
        chunkCount >= 128 || completionExpected == nullptr ||
        descriptorAddress == nullptr || replacementBase == nullptr ||
        fiberReturnMarkerAddress == nullptr || probeFlags == nullptr)
    {
        return E_INVALIDARG;
    }

    *completionExpected = FALSE;
    *descriptorAddress = 0;
    *replacementBase = 0;
    *fiberReturnMarkerAddress = reinterpret_cast<ULONG_PTR>(&g_fiberReturnMarker);
    *probeFlags = 0;

    HttpWriteResponseBytesFn writeFn = nullptr;
    HRESULT resolveHr = ResolveWriteExport(writeFn);
    if (FAILED(resolveHr))
    {
        return resolveHr;
    }

    const SIZE_T descriptorBytes = static_cast<SIZE_T>(chunkCount) * sizeof(HTTP_DATA_CHUNK);
    std::vector<HTTP_DATA_CHUNK> snapshot(source, source + chunkCount);

    SIZE_T payloadBytes = 0;
    for (const auto& chunk : snapshot)
    {
        if (chunk.DataChunkType != HttpDataChunkFromMemory)
        {
            return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
        }

        if (payloadBytes > SIZE_MAX - chunk.FromMemory.BufferLength)
        {
            return HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW);
        }

        payloadBytes += chunk.FromMemory.BufferLength;
    }

    if (payloadBytes == 0)
    {
        return E_INVALIDARG;
    }

    FiberCall call;
    call.handler = pInProcessHandler;
    call.source = source;
    call.chunkCount = chunkCount;
    call.writeFn = writeFn;
    call.descriptorBytes = descriptorBytes;
    SYSTEM_INFO systemInfo{};
    GetSystemInfo(&systemInfo);
    call.pageSize = systemInfo.dwPageSize;
    call.payloadBytes = payloadBytes;
    if (descriptorBytes > call.pageSize)
    {
        return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
    }

    call.replacementPayload = VirtualAlloc(
        nullptr,
        payloadBytes,
        MEM_RESERVE | MEM_COMMIT,
        PAGE_READWRITE);
    if (call.replacementPayload == nullptr)
    {
        return HRESULT_FROM_WIN32(GetLastError());
    }
    memset(call.replacementPayload, 'Z', payloadBytes);

    bool convertedThread = false;
    if (IsThreadAFiber())
    {
        call.parentFiber = GetCurrentFiber();
    }
    else
    {
        call.parentFiber = ConvertThreadToFiber(nullptr);
        if (call.parentFiber == nullptr)
        {
            return HRESULT_FROM_WIN32(GetLastError());
        }
        convertedThread = true;
    }

    void* fiber = CreateFiberEx(
        kFiberStackCommit,
        kFiberStackReserve,
        0,
        FiberCallProc,
        &call);
    if (fiber == nullptr)
    {
        const DWORD error = GetLastError();
        VirtualFree(call.replacementPayload, 0, MEM_RELEASE);
        if (convertedThread) ConvertFiberToThread();
        return HRESULT_FROM_WIN32(error);
    }

    call.fiber = fiber;
    SwitchToFiber(fiber);

    if (!call.apiReturned || call.fiberAllocationBase == nullptr)
    {
        DeleteFiber(fiber);
        if (call.replacementPayload != nullptr) VirtualFree(call.replacementPayload, 0, MEM_RELEASE);
        if (convertedThread) ConvertFiberToThread();
        return E_FAIL;
    }

    *descriptorAddress = reinterpret_cast<ULONG_PTR>(call.fiberDescriptors);
    *completionExpected = call.completionExpected;
    *probeFlags |= 0x1; // The API call returned from a Fiber stack frame.

    if (FAILED(call.hr) || !call.completionExpected)
    {
        DeleteFiber(fiber);
        if (call.replacementPayload != nullptr) VirtualFree(call.replacementPayload, 0, MEM_RELEASE);
        if (convertedThread && !ConvertFiberToThread())
        {
            return HRESULT_FROM_WIN32(GetLastError());
        }
        return call.hr;
    }

    // The async call is pending. The nested function that owned pDataChunks has
    // returned, but the outer Fiber keeps the same stack mapping/physical pages.
    // Convert the parent back to a normal thread without deleting the suspended
    // child Fiber; it is retained until worker-process teardown after this probe.
    if (convertedThread && !ConvertFiberToThread())
    {
        return call.hr;
    }

    auto* replacementDescriptors = call.fiberDescriptors;
    if (!call.postReturnGuardArmed || call.replacementPayload == nullptr ||
        call.descriptorOffset > kFiberStackReserve ||
        descriptorBytes > kFiberStackReserve - call.descriptorOffset ||
        (call.descriptorOffset % call.pageSize) != 0)
    {
        VirtualFree(call.replacementPayload, 0, MEM_RELEASE);
        return call.hr;
    }

    MEMORY_BASIC_INFORMATION originalStackInfo{};
    if (VirtualQuery(replacementDescriptors, &originalStackInfo, sizeof(originalStackInfo)) != sizeof(originalStackInfo) ||
        originalStackInfo.State != MEM_COMMIT ||
        originalStackInfo.AllocationBase != call.fiberAllocationBase)
    {
        VirtualFree(call.replacementPayload, 0, MEM_RELEASE);
        return call.hr;
    }

    // Descriptor mutation and post-return PAGE_GUARD setup already happened
    // inside InvokeWriteInExpiredStackFrame, before that frame unwound.
    void* replacementPayload = call.replacementPayload;
    {
        std::lock_guard<std::mutex> lock(g_allocationLock);
        g_heldAllocations.push_back(HeldAllocation{
            fiber,
            replacementPayload,
            payloadBytes
        });
    }

    *replacementBase = reinterpret_cast<ULONG_PTR>(call.fiberAllocationBase);
    *probeFlags |= 0x2;  // Original Fiber-stack allocation remains committed at same VA/PFN.
    *probeFlags |= 0x4;  // Descriptor contents were replaced in-place after nested-frame return.
    *probeFlags |= 0x8;  // Async completion was pending when the stack was reclaimed.
    *probeFlags |= 0x10; // Replacement descriptor pointer equals the old pDataChunks pointer.
    *probeFlags |= 0x20; // PAGE_GUARD is armed on the descriptor-only page.
    return call.hr;
}

extern "C" __declspec(dllexport)
int __cdecl IisFiberProbeSelfTest()
{
    SYSTEM_INFO systemInfo{};
    GetSystemInfo(&systemInfo);
    void* page = VirtualAlloc(nullptr, systemInfo.dwPageSize,
                              MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (page == nullptr)
    {
        return 0;
    }

    if (g_guardHandler == nullptr)
    {
        g_guardHandler = AddVectoredExceptionHandler(1, FiberDescriptorGuardHandler);
    }
    if (g_guardHandler == nullptr)
    {
        VirtualFree(page, 0, MEM_RELEASE);
        return 0;
    }

    ZeroMemory(&g_preCallGuardEvent, sizeof(g_preCallGuardEvent));
    ZeroMemory(&g_postReturnGuardEvent, sizeof(g_postReturnGuardEvent));
    InterlockedExchange(&g_completionEntered, 0);
    InterlockedExchange(&g_guardPhase, 0);
    g_guardPageStart = reinterpret_cast<ULONG_PTR>(page);
    g_guardPageEnd = g_guardPageStart + systemInfo.dwPageSize;
    g_descriptorStart = g_guardPageStart;
    g_descriptorEnd = g_guardPageEnd;

    DWORD oldProtect = 0;
    if (!VirtualProtect(page, systemInfo.dwPageSize,
                        PAGE_READWRITE | PAGE_GUARD, &oldProtect))
    {
        RemoveVectoredExceptionHandler(g_guardHandler);
        g_guardHandler = nullptr;
        g_guardPageStart = g_guardPageEnd = 0;
        g_descriptorStart = g_descriptorEnd = 0;
        VirtualFree(page, 0, MEM_RELEASE);
        return 0;
    }

    volatile BYTE observed = *static_cast<volatile BYTE*>(page);
    (void)observed;
    const LONG count = InterlockedCompareExchange(&g_preCallGuardEvent.Count, 0, 0);
    const bool valid = count == 1 &&
        g_preCallGuardEvent.AccessKind == 0 &&
        g_preCallGuardEvent.FaultAddress == reinterpret_cast<ULONG_PTR>(page) &&
        g_preCallGuardEvent.DescriptorAccess == 1 &&
        g_preCallGuardEvent.CompletionEntered == 0;

    RemoveVectoredExceptionHandler(g_guardHandler);
    g_guardHandler = nullptr;
    g_guardPageStart = g_guardPageEnd = 0;
    g_descriptorStart = g_descriptorEnd = 0;
    VirtualFree(page, 0, MEM_RELEASE);
    ZeroMemory(&g_preCallGuardEvent, sizeof(g_preCallGuardEvent));
    ZeroMemory(&g_postReturnGuardEvent, sizeof(g_postReturnGuardEvent));
    return valid ? 1 : 0;
}

extern "C" __declspec(dllexport)
void __cdecl IisFiberProbeMarkCompletionEntered()
{
    InterlockedExchange(&g_completionEntered, 1);
}

extern "C" __declspec(dllexport)
int __cdecl IisFiberProbeGetPreCallGuardEvent(
    ULONG_PTR* faultAddress,
    ULONG_PTR* instructionPointer,
    DWORD* accessKind,
    DWORD* threadId,
    DWORD* completionEntered,
    DWORD* descriptorAccess,
    wchar_t* modulePath,
    DWORD modulePathCapacity)
{
    // AsyncIOOperation.Complete marks the callback boundary before resource cleanup.

    if (faultAddress == nullptr || instructionPointer == nullptr ||
        accessKind == nullptr || threadId == nullptr ||
        completionEntered == nullptr || descriptorAccess == nullptr ||
        modulePath == nullptr || modulePathCapacity == 0)
    {
        return -1;
    }

    LONG count = InterlockedCompareExchange(&g_preCallGuardEvent.Count, 0, 0);
    while (count == -1)
    {
        YieldProcessor();
        count = InterlockedCompareExchange(&g_preCallGuardEvent.Count, 0, 0);
    }

    modulePath[0] = L'\0';
    if (count == 0)
    {
        return 0;
    }

    *faultAddress = g_preCallGuardEvent.FaultAddress;
    *instructionPointer = g_preCallGuardEvent.InstructionPointer;
    *accessKind = g_preCallGuardEvent.AccessKind;
    *threadId = g_preCallGuardEvent.ThreadId;
    *completionEntered = g_preCallGuardEvent.CompletionEntered;
    *descriptorAccess = g_preCallGuardEvent.DescriptorAccess;

    HMODULE module = nullptr;
    if (*instructionPointer != 0 &&
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(*instructionPointer),
            &module))
    {
        GetModuleFileNameW(module, modulePath, modulePathCapacity);
        modulePath[modulePathCapacity - 1] = L'\0';
    }

    return 1;
}


extern "C" __declspec(dllexport)
int __cdecl IisFiberProbeGetGuardEvent(
    ULONG_PTR* faultAddress,
    ULONG_PTR* instructionPointer,
    DWORD* accessKind,
    DWORD* threadId,
    DWORD* completionEntered,
    DWORD* descriptorAccess,
    wchar_t* modulePath,
    DWORD modulePathCapacity)
{
    // AsyncIOOperation.Complete marks the callback boundary before resource cleanup.

    if (faultAddress == nullptr || instructionPointer == nullptr ||
        accessKind == nullptr || threadId == nullptr ||
        completionEntered == nullptr || descriptorAccess == nullptr ||
        modulePath == nullptr || modulePathCapacity == 0)
    {
        return -1;
    }

    LONG count = InterlockedCompareExchange(&g_postReturnGuardEvent.Count, 0, 0);
    while (count == -1)
    {
        YieldProcessor();
        count = InterlockedCompareExchange(&g_postReturnGuardEvent.Count, 0, 0);
    }

    modulePath[0] = L'\0';
    if (count == 0)
    {
        return 0;
    }

    *faultAddress = g_postReturnGuardEvent.FaultAddress;
    *instructionPointer = g_postReturnGuardEvent.InstructionPointer;
    *accessKind = g_postReturnGuardEvent.AccessKind;
    *threadId = g_postReturnGuardEvent.ThreadId;
    *completionEntered = g_postReturnGuardEvent.CompletionEntered;
    *descriptorAccess = g_postReturnGuardEvent.DescriptorAccess;

    HMODULE module = nullptr;
    if (*instructionPointer != 0 &&
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(*instructionPointer),
            &module))
    {
        GetModuleFileNameW(module, modulePath, modulePathCapacity);
        modulePath[modulePathCapacity - 1] = L'\0';
    }

    return 1;
}

extern "C" __declspec(dllexport)
int __cdecl IisFiberProbeReleaseAll()
{
    std::vector<HeldAllocation> allocations;
    {
        std::lock_guard<std::mutex> lock(g_allocationLock);
        allocations.swap(g_heldAllocations);
    }

    int released = 0;
    for (const auto& allocation : allocations)
    {
        if (allocation.replacementPayload != nullptr &&
            VirtualFree(allocation.replacementPayload, 0, MEM_RELEASE))
        {
            ++released;
        }
        // The suspended Fiber owns the original stack mapping. It is intentionally
        // left allocated until this short-lived IIS worker process is terminated;
        // deleting it from an arbitrary completion thread would be unsafe.
        (void)allocation.suspendedFiber;
    }
    if (g_guardHandler != nullptr)
    {
        RemoveVectoredExceptionHandler(g_guardHandler);
        g_guardHandler = nullptr;
    }
    g_guardPageStart = g_guardPageEnd = 0;
    g_descriptorStart = g_descriptorEnd = 0;
    return released;
}
