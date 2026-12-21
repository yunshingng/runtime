#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>

#include <intrin.h>

// Kernel-debugger bridge for one real expired HTTP_DATA_CHUNK range.
// These exported symbols let WinDbg read the exact address and completion sentinel.
extern "C"
{
    __declspec(dllexport) volatile LONG g_KdBreakSequence = 0;
    __declspec(dllexport) volatile LONG64 g_KdDescriptorAddress = 0;
    __declspec(dllexport) volatile LONG64 g_KdDescriptorBytes = 0;
    __declspec(dllexport) volatile LONG64 g_KdCompletionEntryMarker = 0;
    __declspec(dllexport) volatile LONG g_KdBreakArmed = 0;
    __declspec(dllexport) volatile ULONG64 g_KdFirstDescriptorSnapshot[4] = {};
}

namespace
{
    constexpr LONG kMaxSequences = 4097;
    constexpr DWORD kGuardPageViolation = 0x80000001u;
    constexpr LONG kPhasePrePoisonRead = 0;
    constexpr LONG kPhasePostPoisonRead = 1;
    constexpr LONG kPhasePrePoisonWrite = 2;
    constexpr LONG kPhasePostPoisonWrite = 3;

    struct NativeEvent
    {
        volatile LONG Count;
        LONG AccessKind;
        DWORD ThreadId;
        DWORD Reserved;
        ULONG_PTR FaultAddress;
        ULONG_PTR InstructionPointer;
        LONG CompletionEntered;
        LONG LifetimeEnded;
        LONG PoisonApplied;
        LONG Reserved2;
    };

    static_assert(sizeof(void*) == 8, "IisGuardProbe requires an x64 IIS worker.");
    static_assert(sizeof(NativeEvent) == 48, "NativeGuardEvent ABI must be 48 bytes.");

    struct NativeSlot
    {
        volatile LONG Active;
        ULONG_PTR Start;
        ULONG_PTR End;
        volatile LONG LifetimeEnded;
        volatile LONG PoisonApplied;
        volatile LONG CompletionEntered;
        volatile LONG SelfTestActive;
        volatile LONG SelfTestCount;
        volatile LONG PreReturnCount;
        NativeEvent PrePoisonRead;
        NativeEvent PostPoisonRead;
        NativeEvent PrePoisonWrite;
        NativeEvent PostPoisonWrite;
    };

    NativeSlot g_slots[kMaxSequences]{};
    PVOID volatile g_vectoredHandler = nullptr;

    void RecordEvent(NativeEvent& event, NativeSlot& slot, LONG accessKind,
                     ULONG_PTR faultAddress, ULONG_PTR instructionPointer)
    {
        if (InterlockedCompareExchange(&event.Count, -1, 0) == 0)
        {
            event.AccessKind = accessKind;
            event.ThreadId = GetCurrentThreadId();
            event.FaultAddress = faultAddress;
            event.InstructionPointer = instructionPointer;
            event.CompletionEntered = InterlockedCompareExchange(&slot.CompletionEntered, 0, 0);
            event.LifetimeEnded = InterlockedCompareExchange(&slot.LifetimeEnded, 0, 0);
            event.PoisonApplied = InterlockedCompareExchange(&slot.PoisonApplied, 0, 0);
            MemoryBarrier();
            InterlockedExchange(&event.Count, 1);
        }
    }

    LONG CALLBACK GuardPageVectoredHandler(PEXCEPTION_POINTERS exceptionPointers)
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

        const LONG accessKind = static_cast<LONG>(record->ExceptionInformation[0]);
        const ULONG_PTR faultAddress = static_cast<ULONG_PTR>(record->ExceptionInformation[1]);
        const ULONG_PTR instructionPointer = reinterpret_cast<ULONG_PTR>(record->ExceptionAddress);

        for (LONG sequence = 1; sequence < kMaxSequences; ++sequence)
        {
            NativeSlot& slot = g_slots[sequence];
            if (InterlockedCompareExchange(&slot.Active, 0, 0) == 0)
            {
                continue;
            }

            const ULONG_PTR start = slot.Start;
            const ULONG_PTR end = slot.End;
            if (faultAddress < start || faultAddress >= end)
            {
                continue;
            }

            if (InterlockedCompareExchange(&slot.SelfTestActive, 0, 0) != 0)
            {
                InterlockedIncrement(&slot.SelfTestCount);
            }
            else if (InterlockedCompareExchange(&slot.LifetimeEnded, 0, 0) == 0)
            {
                InterlockedIncrement(&slot.PreReturnCount);
            }
            else
            {
                const bool isWrite = accessKind == 1;
                const bool poisonApplied = InterlockedCompareExchange(&slot.PoisonApplied, 0, 0) != 0;
                NativeEvent& event = poisonApplied
                    ? (isWrite ? slot.PostPoisonWrite : slot.PostPoisonRead)
                    : (isWrite ? slot.PrePoisonWrite : slot.PrePoisonRead);
                RecordEvent(event, slot, accessKind, faultAddress, instructionPointer);
            }

            // PAGE_GUARD is one-shot. Windows has already cleared the modifier for
            // the faulting page; resume the exact instruction after recording it.
            return EXCEPTION_CONTINUE_EXECUTION;
        }

        return EXCEPTION_CONTINUE_SEARCH;
    }

    NativeSlot* FindSlot(LONG sequence)
    {
        if (sequence <= 0 || sequence >= kMaxSequences)
        {
            return nullptr;
        }

        NativeSlot* slot = &g_slots[sequence];
        return InterlockedCompareExchange(&slot->Active, 0, 0) != 0 ? slot : nullptr;
    }
}

extern "C" __declspec(dllexport) int __stdcall GuardProbeInstall()
{
    if (InterlockedCompareExchangePointer(&g_vectoredHandler, nullptr, nullptr) != nullptr)
    {
        return 1;
    }

    PVOID handler = AddVectoredExceptionHandler(1, GuardPageVectoredHandler);
    if (handler == nullptr)
    {
        return 0;
    }

    PVOID expected = nullptr;
    if (!InterlockedCompareExchangePointer(&g_vectoredHandler, handler, expected))
    {
        return 1;
    }

    RemoveVectoredExceptionHandler(handler);
    return 1;
}

extern "C" __declspec(dllexport) int __stdcall GuardProbeUninstall()
{
    for (LONG sequence = 1; sequence < kMaxSequences; ++sequence)
    {
        if (InterlockedCompareExchange(&g_slots[sequence].Active, 0, 0) != 0)
        {
            return 0;
        }
    }

    PVOID handler = InterlockedExchangePointer(&g_vectoredHandler, nullptr);
    if (handler == nullptr)
    {
        return 1;
    }

    return RemoveVectoredExceptionHandler(handler) != 0 ? 1 : 0;
}

extern "C" __declspec(dllexport) int __stdcall GuardProbeRegister(
    int sequence, void* address, SIZE_T size)
{
    if (sequence <= 0 || sequence >= kMaxSequences || address == nullptr || size == 0)
    {
        return 0;
    }

    NativeSlot& slot = g_slots[sequence];
    InterlockedExchange(&slot.Active, 0);
    slot.Start = reinterpret_cast<ULONG_PTR>(address);
    slot.End = slot.Start + size;
    InterlockedExchange(&slot.LifetimeEnded, 0);
    InterlockedExchange(&slot.PoisonApplied, 0);
    InterlockedExchange(&slot.CompletionEntered, 0);
    InterlockedExchange(&slot.SelfTestActive, 0);
    InterlockedExchange(&slot.SelfTestCount, 0);
    InterlockedExchange(&slot.PreReturnCount, 0);
    ZeroMemory(&slot.PrePoisonRead, sizeof(NativeEvent));
    ZeroMemory(&slot.PostPoisonRead, sizeof(NativeEvent));
    ZeroMemory(&slot.PrePoisonWrite, sizeof(NativeEvent));
    ZeroMemory(&slot.PostPoisonWrite, sizeof(NativeEvent));
    MemoryBarrier();
    InterlockedExchange(&slot.Active, 1);
    return 1;
}

extern "C" __declspec(dllexport) int __stdcall GuardProbeSetLifetimeEnded(int sequence, int value)
{
    NativeSlot* slot = FindSlot(sequence);
    if (slot == nullptr) return 0;
    InterlockedExchange(&slot->LifetimeEnded, value != 0 ? 1 : 0);
    return 1;
}

extern "C" __declspec(dllexport) int __stdcall GuardProbeSetPoisonApplied(int sequence, int value)
{
    NativeSlot* slot = FindSlot(sequence);
    if (slot == nullptr) return 0;
    InterlockedExchange(&slot->PoisonApplied, value != 0 ? 1 : 0);
    return 1;
}

extern "C" __declspec(dllexport) int __stdcall GuardProbeSetCompletionEntered(int sequence, int value)
{
    NativeSlot* slot = FindSlot(sequence);
    if (slot == nullptr) return 0;
    InterlockedExchange(&slot->CompletionEntered, value != 0 ? 1 : 0);
    return 1;
}

extern "C" __declspec(dllexport) int __stdcall GuardProbeSetSelfTestActive(int sequence, int value)
{
    NativeSlot* slot = FindSlot(sequence);
    if (slot == nullptr) return 0;
    InterlockedExchange(&slot->SelfTestActive, value != 0 ? 1 : 0);
    return 1;
}

extern "C" __declspec(dllexport) int __stdcall GuardProbeTriggerRead(int sequence)
{
    NativeSlot* slot = FindSlot(sequence);
    if (slot == nullptr)
    {
        return -1;
    }

    // Deliberate native read used only to validate the post-lifetime VEH window.
    volatile unsigned char value = *reinterpret_cast<volatile unsigned char*>(slot->Start);
    return static_cast<int>(value);
}

extern "C" __declspec(dllexport) int __stdcall GuardProbeGetSelfTestCount(int sequence)
{
    NativeSlot* slot = FindSlot(sequence);
    return slot == nullptr ? -1 : InterlockedCompareExchange(&slot->SelfTestCount, 0, 0);
}

extern "C" __declspec(dllexport) int __stdcall GuardProbeGetPreReturnCount(int sequence)
{
    NativeSlot* slot = FindSlot(sequence);
    return slot == nullptr ? -1 : InterlockedCompareExchange(&slot->PreReturnCount, 0, 0);
}

extern "C" __declspec(dllexport) int __stdcall GuardProbeGetEvent(
    int sequence, int phase, NativeEvent* destination)
{
    NativeSlot* slot = FindSlot(sequence);
    if (slot == nullptr || destination == nullptr)
    {
        return 0;
    }

    const NativeEvent* source = nullptr;
    switch (phase)
    {
    case kPhasePrePoisonRead: source = &slot->PrePoisonRead; break;
    case kPhasePostPoisonRead: source = &slot->PostPoisonRead; break;
    case kPhasePrePoisonWrite: source = &slot->PrePoisonWrite; break;
    case kPhasePostPoisonWrite: source = &slot->PostPoisonWrite; break;
    default: return 0;
    }
    LONG count = InterlockedCompareExchange(const_cast<volatile LONG*>(&source->Count), 0, 0);
    while (count == -1)
    {
        YieldProcessor();
        count = InterlockedCompareExchange(const_cast<volatile LONG*>(&source->Count), 0, 0);
    }
    destination->Count = count;
    if (count == 0)
    {
        ZeroMemory(destination, sizeof(NativeEvent));
        return 1;
    }
    destination->AccessKind = source->AccessKind;
    destination->ThreadId = source->ThreadId;
    destination->Reserved = 0;
    destination->FaultAddress = source->FaultAddress;
    destination->InstructionPointer = source->InstructionPointer;
    destination->CompletionEntered = source->CompletionEntered;
    destination->LifetimeEnded = source->LifetimeEnded;
    destination->PoisonApplied = source->PoisonApplied;
    destination->Reserved2 = 0;
    return 1;
}

extern "C" __declspec(dllexport) int __stdcall GuardProbeUnregister(int sequence)
{
    if (sequence <= 0 || sequence >= kMaxSequences)
    {
        return 0;
    }
    InterlockedExchange(&g_slots[sequence].Active, 0);
    return 1;
}

// Called only in the dedicated KD test after the managed stackalloc method has
// returned with an asynchronous write still pending. It does not touch the expired
// descriptor address; it publishes the original address and its pre-return snapshot,
// then deliberately breaks into the configured kernel debugger.
extern "C" __declspec(dllexport) __declspec(noinline) void __stdcall GuardProbeBreakOnPendingReturn(
    int sequence, void* descriptorAddress, SIZE_T descriptorBytes,
    void* completionEntryMarker, const void* firstDescriptorSnapshot)
{
    if (descriptorAddress == nullptr || descriptorBytes < sizeof(g_KdFirstDescriptorSnapshot) ||
        completionEntryMarker == nullptr || firstDescriptorSnapshot == nullptr)
    {
        return;
    }

    // If completion won the race before the managed post-return marker got here,
    // do not stop. Leave the one-shot armed state clear so a later pending write
    // can be considered.
    auto* completion = static_cast<volatile LONG*>(completionEntryMarker);
    if (InterlockedCompareExchange(completion, 0, 0) != 0 ||
        InterlockedCompareExchange(&g_KdBreakArmed, 1, 0) != 0)
    {
        return;
    }

    g_KdBreakSequence = sequence;
    g_KdDescriptorAddress = static_cast<LONG64>(reinterpret_cast<ULONG_PTR>(descriptorAddress));
    g_KdDescriptorBytes = static_cast<LONG64>(descriptorBytes);
    g_KdCompletionEntryMarker = static_cast<LONG64>(reinterpret_cast<ULONG_PTR>(completionEntryMarker));

    const auto* snapshot = static_cast<const volatile ULONG64*>(firstDescriptorSnapshot);
    g_KdFirstDescriptorSnapshot[0] = snapshot[0];
    g_KdFirstDescriptorSnapshot[1] = snapshot[1];
    g_KdFirstDescriptorSnapshot[2] = snapshot[2];
    g_KdFirstDescriptorSnapshot[3] = snapshot[3];
    MemoryBarrier();
    __debugbreak();
}
