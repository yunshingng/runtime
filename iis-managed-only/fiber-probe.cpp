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
        SIZE_T descriptorBytes = 0;
        SIZE_T descriptorOffset = 0;
        HRESULT hr = E_FAIL;
        BOOL completionExpected = FALSE;
        DWORD virtualQueryError = ERROR_SUCCESS;
        bool apiReturned = false;
    };

    struct HeldAllocation
    {
        void* reusedStack = nullptr;
        void* replacementPayload = nullptr;
        SIZE_T stackReserve = 0;
        SIZE_T payloadBytes = 0;
    };

    std::mutex g_allocationLock;
    std::vector<HeldAllocation> g_heldAllocations;

    void WINAPI FiberCallProc(void* parameter)
    {
        auto* call = static_cast<FiberCall*>(parameter);
        const SIZE_T alignment = 16;
        const SIZE_T allocationBytes = call->descriptorBytes + alignment;
        void* raw = _alloca(allocationBytes);
        const uintptr_t aligned = (reinterpret_cast<uintptr_t>(raw) + alignment - 1) & ~(alignment - 1);
        auto* descriptors = reinterpret_cast<HTTP_DATA_CHUNK*>(aligned);
        memcpy(descriptors, call->source, call->descriptorBytes);

        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(descriptors, &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.AllocationBase == nullptr)
        {
            call->virtualQueryError = GetLastError();
            SwitchToFiber(call->parentFiber);
            return;
        }

        call->fiberDescriptors = descriptors;
        call->fiberAllocationBase = mbi.AllocationBase;
        call->descriptorOffset = reinterpret_cast<uintptr_t>(descriptors) -
                                 reinterpret_cast<uintptr_t>(mbi.AllocationBase);

        call->hr = call->writeFn(
            call->handler,
            descriptors,
            call->chunkCount,
            &call->completionExpected);
        call->apiReturned = true;

        // Keep this Fiber's stack live only until the native API has returned.
        // The parent deletes the Fiber immediately after this switch.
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
    DWORD* probeFlags)
{
    if (pInProcessHandler == nullptr || source == nullptr || chunkCount == 0 ||
        chunkCount >= 128 || completionExpected == nullptr ||
        descriptorAddress == nullptr || replacementBase == nullptr || probeFlags == nullptr)
    {
        return E_INVALIDARG;
    }

    *completionExpected = FALSE;
    *descriptorAddress = 0;
    *replacementBase = 0;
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
        if (convertedThread) ConvertFiberToThread();
        return HRESULT_FROM_WIN32(error);
    }

    SwitchToFiber(fiber);
    DeleteFiber(fiber);

    if (convertedThread && !ConvertFiberToThread())
    {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    if (!call.apiReturned || call.fiberAllocationBase == nullptr)
    {
        return E_FAIL;
    }

    *descriptorAddress = reinterpret_cast<ULONG_PTR>(call.fiberDescriptors);
    *completionExpected = call.completionExpected;
    *probeFlags |= 0x1; // The API call returned from a Fiber stack.

    if (FAILED(call.hr) || !call.completionExpected)
    {
        return call.hr;
    }

    // The async call is still pending. Reacquire the exact virtual address range
    // that backed the now-deleted Fiber stack, then replace the old descriptors
    // with valid descriptors that point to a Z-filled payload buffer.
    void* reusedStack = VirtualAlloc(
        call.fiberAllocationBase,
        kFiberStackReserve,
        MEM_RESERVE | MEM_COMMIT,
        PAGE_READWRITE);
    if (reusedStack == nullptr || reusedStack != call.fiberAllocationBase)
    {
        if (reusedStack != nullptr) VirtualFree(reusedStack, 0, MEM_RELEASE);
        return HRESULT_FROM_WIN32(GetLastError() == ERROR_SUCCESS ? ERROR_NOT_ENOUGH_MEMORY : GetLastError());
    }

    if (call.descriptorOffset > kFiberStackReserve ||
        descriptorBytes > kFiberStackReserve - call.descriptorOffset)
    {
        VirtualFree(reusedStack, 0, MEM_RELEASE);
        return HRESULT_FROM_WIN32(ERROR_INVALID_ADDRESS);
    }

    auto* replacementDescriptors = reinterpret_cast<HTTP_DATA_CHUNK*>(
        static_cast<BYTE*>(reusedStack) + call.descriptorOffset);
    memcpy(replacementDescriptors, snapshot.data(), descriptorBytes);

    void* replacementPayload = VirtualAlloc(
        nullptr,
        payloadBytes,
        MEM_RESERVE | MEM_COMMIT,
        PAGE_READWRITE);
    if (replacementPayload == nullptr)
    {
        const DWORD error = GetLastError();
        VirtualFree(reusedStack, 0, MEM_RELEASE);
        return HRESULT_FROM_WIN32(error);
    }

    memset(replacementPayload, 'Z', payloadBytes);
    SIZE_T offset = 0;
    for (DWORD index = 0; index < chunkCount; ++index)
    {
        replacementDescriptors[index].FromMemory.pBuffer =
            static_cast<BYTE*>(replacementPayload) + offset;
        offset += replacementDescriptors[index].FromMemory.BufferLength;
    }

    MEMORY_BASIC_INFORMATION verify{};
    if (VirtualQuery(replacementDescriptors, &verify, sizeof(verify)) != sizeof(verify) ||
        verify.State != MEM_COMMIT ||
        verify.AllocationBase != reusedStack)
    {
        VirtualFree(replacementPayload, 0, MEM_RELEASE);
        VirtualFree(reusedStack, 0, MEM_RELEASE);
        return HRESULT_FROM_WIN32(ERROR_INVALID_ADDRESS);
    }

    {
        std::lock_guard<std::mutex> lock(g_allocationLock);
        g_heldAllocations.push_back(HeldAllocation{
            reusedStack,
            replacementPayload,
            kFiberStackReserve,
            payloadBytes
        });
    }

    *replacementBase = reinterpret_cast<ULONG_PTR>(reusedStack);
    *probeFlags |= 0x2; // Exact old Fiber-stack address was reacquired.
    *probeFlags |= 0x4; // Replaced descriptor contents at the old address.
    *probeFlags |= 0x8; // Async completion was pending when the stack was reclaimed.
    return call.hr;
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
        if (allocation.reusedStack != nullptr &&
            VirtualFree(allocation.reusedStack, 0, MEM_RELEASE))
        {
            ++released;
        }
    }
    return released;
}
