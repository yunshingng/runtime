# IIS native descriptor lifetime: kernel-debugger proof

This is a **runtime verification procedure**, not a claim that UAF has already been observed.

## What the previous TTD run established

Run [#301](https://github.com/yunshingng/runtime/actions/runs/50784472578) used .NET 10.0.16 and the unchanged stock `aspnetcorev2_inprocess.dll`. It observed pending Stack operations after `InvokeOperation` had returned. Its user-mode TTD replay found no reads in ANCM/IIS modules. TTD is explicitly user-mode only, so that replay cannot see a descriptor read performed only in HTTP.sys/kernel mode: [Microsoft TTD limits](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/time-travel-debugging-overview).

The current test therefore uses a live kernel debugger. The diagnostic hook breaks after the managed `stackalloc` method has returned, publishes the actual descriptor address, its pre-return first-element snapshot, and the completion-entry marker, and then waits for WinDbg. It does not dereference or overwrite the expired descriptor itself.

## Safety boundary

Use a **new disposable Windows x64 VM** as the IIS target. Do not use the existing Kali VM, the physical Windows host as the IIS target, or the existing Host-Only adapter. The BCD debug setting and reboot commands below are for the disposable guest only. Do not run the test unless WinDbg is connected: the intentional `__debugbreak` is expected to stop the guest in the kernel debugger.

Preserve the raw debugger transcript and the IIS evidence directory before deleting the disposable VM. Do not clean up the evidence until it has been reviewed.

## 1. Connect the disposable VM to WinDbg

Configure COM1 on the disposable VirtualBox VM as a host-pipe server. For example, from an elevated host terminal:

```powershell
VBoxManage modifyvm "IIS-KD-Target" --uart1 0x3F8 4 --uartmode1 server "\\.\pipe\iis-kd"
```

The pipe is created by VirtualBox. Oracle documents this `server pipe-name` mode and the Windows named-pipe format in the [VirtualBox 7.1 VBoxManage manual](https://docs.oracle.com/en/virtualization/virtualbox/7.1/user/vboxmanage.html).

Inside the disposable guest, open an elevated Command Prompt:

```cmd
bcdedit /debug on
bcdedit /dbgsettings serial debugport:1 baudrate:115200
bcdedit /enum {current}
```

Reboot **the guest only**. These are Microsoft's documented serial kernel-debug settings: [BCDEdit /dbgsettings](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--dbgsettings) and [VM kernel debugging](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/attaching-to-a-virtual-machine--kernel-mode-).

On the host, start WinDbg elevated. Choose **File → Kernel Debug → COM**; set Port to `\\.\pipe\iis-kd`, Baud rate to `115200`, and check **Pipe** and **Reconnect**. Start the debugger before booting/rebooting the guest.

At the initial `kd>` prompt:

```text
.symfix
.reload
sxe ld:IisGuardProbe.dll
g
```

When WinDbg breaks because `IisGuardProbe.dll` loads:

```text
bu IisGuardProbe!GuardProbeBreakOnPendingReturn
g
```

The test request will later stop at this hook, after the descriptor's managed stack lifetime has ended and while the asynchronous write is pending.

## 2. Prepare the target guest

Use the repository branch `research/iis-kernel-descriptor-breakpoint-20261221`. The guest needs:

- .NET SDK **10.0.115**;
- ASP.NET Core / Hosting Bundle **10.0.16** with IIS InProcess support;
- Visual Studio C++ x64 build tools (only if building the probe DLL locally; otherwise use the `iis-kd-native-probe` GitHub Actions artifact);
- an elevated PowerShell session.

Example setup (adjust paths):

```powershell
$env:GITHUB_WORKSPACE = 'C:\\iis-kd\\runtime'
$env:RUNNER_TEMP = 'C:\\iis-kd\\temp'
New-Item -ItemType Directory -Force $env:RUNNER_TEMP | Out-Null

git clone --depth 1 --branch v10.0.16 https://github.com/dotnet/aspnetcore.git C:\\iis-kd\\aspnetcore
```

If building `IisGuardProbe.dll` locally, run from an elevated PowerShell session with Visual Studio C++ x64 Build Tools installed:

```powershell
$vswhere = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\\Installer\\vswhere.exe'
$vsInstall = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$vcvars = Join-Path $vsInstall 'VC\\Auxiliary\\Build\\vcvars64.bat'
$source = Join-Path $env:GITHUB_WORKSPACE 'iis-managed-only\\guard-probe.cpp'
$outDir = 'C:\\iis-kd\\native'
New-Item -ItemType Directory -Force $outDir | Out-Null
$dll = Join-Path $outDir 'IisGuardProbe.dll'
$cmd = 'call "' + $vcvars + '" && cl.exe /nologo /LD /MT /EHsc /std:c++17 /O2 /W4 "' + $source + '" /link /OUT:"' + $dll + '"'
& $env:ComSpec /d /s /c $cmd
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $dll)) { throw 'IisGuardProbe.dll build failed.' }
dumpbin /exports $dll | Select-String 'GuardProbeBreakOnPendingReturn|g_Kd'
$env:IIS_GUARD_PROBE_DLL = $dll
$env:IIS_GUARD_PROBE_SHA256 = (Get-FileHash $dll -Algorithm SHA256).Hash
```

Build the managed diagnostic assembly against the exact ASP.NET Core tag:

```powershell
& (Join-Path $env:GITHUB_WORKSPACE 'iis-managed-only\\build-managed-only.ps1') -AspNetCoreRoot 'C:\\iis-kd\\aspnetcore' -RuntimeVersion '10.0.16' -TargetFramework 'net10.0'
```

The script writes `instrumented-iis-assembly.json` under `$env:RUNNER_TEMP`. The IIS runner uses that manifest, installs the instrumented managed IIS assembly for the duration of the test, and restores the original assembly in its `finally` block. The stock ANCM DLL remains unchanged.

## 3. Run exactly one Stack request

Only after WinDbg has the `bu IisGuardProbe!GuardProbeBreakOnPendingReturn` breakpoint set, run:

```powershell
$lab = Join-Path $env:GITHUB_WORKSPACE 'iis-async-chunk-lifetime'
& (Join-Path $lab 'scripts\\run-windows-iis.ps1') `
  -LabRoot $lab `
  -AspNetCoreRoot 'C:\\iis-kd\\aspnetcore' `
  -RuntimeVersion '10.0.16' `
  -TargetFramework net10.0 `
  -Port 8086 `
  -EvidenceName kd-stack-proof `
  -KernelDebuggerStackOnly
```

This sends one loopback request to `/stream-segments?kd=1&segments=19&segmentSize=1048576`. The test route arms the hook only for this request. The resulting descriptor count should be below 128 (the Stack branch). The hook stops before the normal post-return observer and before the completion callback marker is written.

## 4. Arm hardware data breakpoints

At the `kd>` break inside `GuardProbeBreakOnPendingReturn`, read the exported values:

```text
dd IisGuardProbe!g_KdBreakSequence L1
dq IisGuardProbe!g_KdDescriptorAddress L1
dq IisGuardProbe!g_KdDescriptorBytes L1
dq IisGuardProbe!g_KdCompletionEntryMarker L1
dq IisGuardProbe!g_KdFirstDescriptorSnapshot L4
r
!process -1 0
!thread
kv
```

From !process -1 0, copy the active EPROCESS address for w3wp.exe. The break is intentionally raised by the test app inside that process, so the process context should already be w3wp. Confirm it before setting a user-virtual-address watchpoint; kernel debugging requires the owning process context for user-space addresses. See [Changing Contexts](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/changing-contexts).

Set three read/write watchpoints on fields of the first original descriptor, plus a write watchpoint on the completion-entry sentinel. Restrict them to the w3wp process with /p so an unrelated process reusing the same virtual address does not create a false hit:

```text
ba r4 /p <w3wp-EPROCESS> <descriptor-address>
ba r8 /p <w3wp-EPROCESS> <descriptor-address-plus-8>
ba r4 /p <w3wp-EPROCESS> <descriptor-address-plus-16>
ba w4 /p <w3wp-EPROCESS> <completion-entry-marker-address>
bl
g
```

On x64, ba r means read or write, not read-only. ba w means write-only. WinDbg documents the /p EPROCESS process filter, alignment requirements, and the four processor-breakpoint limit: [ba (Break on Access)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/ba--break-on-access-) and [processor breakpoints](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/processor-breakpoints---ba-breakpoints-). The three descriptor fields are at offsets 0, 8, and 16 in the x64 HTTP_DATA_CHUNK structure used by this build.

A /p w3wp-EPROCESS breakpoint only fires when the access happens in that process context. If the I/O stack later accesses a different system-space alias or runs in another process context, a miss is not evidence that the original user address was never consumed. That is why a negative watchpoint run is classified as inconclusive.

## 5. Decide whether the break is proof

When a descriptor watchpoint fires, collect:

```text
r
kv
lm a @rip
ub @rip L8
u @rip L5
dd <completion-entry-marker-address> L1
db <descriptor-address> L20
db IisGuardProbe!g_KdFirstDescriptorSnapshot L20
!thread
```

The processor breakpoint is reported after the matching instruction executes, so inspect the instruction immediately before `@rip` with `ub`. The completion marker must still be zero at the time of the descriptor access.

**Count as positive UAF evidence only when all of these are true:**

1. The hit address overlaps one of the original descriptor fields.
2. The completion-entry marker is still zero.
3. The instruction is an actual load/store of that descriptor field (verify with disassembly).
4. The instruction's module and call stack attribute the access to IIS/ANCM/HTTP.sys response processing, not CoreCLR, generic stack reuse, or the diagnostic probe.
5. The first descriptor still matches the saved pre-return snapshot for a read; for a write, capture the exact store instruction and before/after bytes.

If the hit is in CoreCLR or an unrelated stack frame, record it as stack reuse and continue; it is not UAF proof. When the `ba w4` completion marker hits, the callback has entered; record the event and remove the watchpoints with `bc *`.

A hit in IIS/ANCM/HTTP.sys before the completion sentinel, with the original descriptor fields still intact, is the runtime proof this experiment is designed to collect. **No hit is inconclusive**, not proof of absence: a kernel component could access a system-space alias rather than the original user virtual address, or the request may not exercise the relevant asynchronous path. Preserve the debugger transcript and evidence before trying another workload.
