#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

using InstallFn = int(__stdcall*)();
using RegisterFn = int(__stdcall*)(int, void*, SIZE_T);
using SetPhaseFn = int(__stdcall*)(int, int);
using GetCountFn = int(__stdcall*)(int);
using UnregisterFn = int(__stdcall*)(int);
using UninstallFn = int(__stdcall*)();

template <typename T>
T Resolve(HMODULE module, const char* name)
{
    auto proc = reinterpret_cast<T>(GetProcAddress(module, name));
    if (proc == nullptr)
    {
        printf("SELFTEST=FAIL missing_export=%s win32=%lu\n", name, GetLastError());
    }
    return proc;
}

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        printf("SELFTEST=FAIL usage=guard-probe-selftest.exe path-to-dll\n");
        return 2;
    }

    HMODULE module = LoadLibraryA(argv[1]);
    if (module == nullptr)
    {
        printf("SELFTEST=FAIL LoadLibraryA win32=%lu path=%s\n", GetLastError(), argv[1]);
        return 3;
    }

    const auto install = Resolve<InstallFn>(module, "GuardProbeInstall");
    const auto registerSlot = Resolve<RegisterFn>(module, "GuardProbeRegister");
    const auto setSelfTest = Resolve<SetPhaseFn>(module, "GuardProbeSetSelfTestActive");
    const auto getSelfTestCount = Resolve<GetCountFn>(module, "GuardProbeGetSelfTestCount");
    const auto unregisterSlot = Resolve<UnregisterFn>(module, "GuardProbeUnregister");
    const auto uninstall = Resolve<UninstallFn>(module, "GuardProbeUninstall");
    if (!install || !registerSlot || !setSelfTest || !getSelfTestCount || !unregisterSlot || !uninstall)
    {
        FreeLibrary(module);
        return 4;
    }

    if (install() == 0)
    {
        printf("SELFTEST=FAIL GuardProbeInstall\n");
        FreeLibrary(module);
        return 5;
    }

    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    void* page = VirtualAlloc(nullptr, info.dwPageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (page == nullptr)
    {
        printf("SELFTEST=FAIL VirtualAlloc win32=%lu\n", GetLastError());
        FreeLibrary(module);
        return 6;
    }

    constexpr int sequence = 1;
    if (registerSlot(sequence, page, info.dwPageSize) == 0 ||
        setSelfTest(sequence, 1) == 0)
    {
        printf("SELFTEST=FAIL native slot registration\n");
        VirtualFree(page, 0, MEM_RELEASE);
        FreeLibrary(module);
        return 7;
    }

    DWORD oldProtect = 0;
    if (!VirtualProtect(page, info.dwPageSize, PAGE_READWRITE | PAGE_GUARD, &oldProtect))
    {
        printf("SELFTEST=FAIL VirtualProtect win32=%lu\n", GetLastError());
        unregisterSlot(sequence);
        VirtualFree(page, 0, MEM_RELEASE);
        FreeLibrary(module);
        return 8;
    }

    const volatile unsigned char value = *static_cast<volatile unsigned char*>(page);
    (void)value;
    setSelfTest(sequence, 0);
    const int observed = getSelfTestCount(sequence);

    VirtualProtect(page, info.dwPageSize, PAGE_READWRITE, &oldProtect);
    unregisterSlot(sequence);
    const int uninstallResult = uninstall();
    VirtualFree(page, 0, MEM_RELEASE);
    FreeLibrary(module);
    if (uninstallResult == 0)
    {
        printf("SELFTEST=FAIL GuardProbeUninstall\\n");
        return 10;
    }

    if (observed < 1)
    {
        printf("SELFTEST=FAIL expected_faults=1 observed_faults=%d\n", observed);
        return 9;
    }

    printf("SELFTEST=PASS architecture=x64 expected_faults=1 observed_faults=%d\n", observed);
    return 0;
}
