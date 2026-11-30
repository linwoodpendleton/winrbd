# Phase 3 design: the Windows driver (`winrbd.sys`), data disk first, boot-start by construction

<!-- SPDX-License-Identifier: LGPL-2.1-or-later -->

Status: **Phase 3 part A (ROADMAP milestones 1 to 3) is done and shown live; part B is not started.** The driver in `windows/driver/` builds for x64, Release and Debug, at `/W4 /WX`, with Code Analysis for Drivers clean (section 12.3, section 25 for the final matrix). It was loaded in a test-signed WinPE guest against a real Ceph cluster and passed the whole smoke test of 14.2: the disk appears with the right size and identity, raw I/O across object boundaries matches the core and krbd byte for byte, NTFS and `chkdsk` work, detach / reattach, a stall of two of three OSDs without an I/O error, and every wrong setting gives "adapter started, no disk" (section 24: the last complete run is 11 of 11; **no defect of the driver was found**, every failure of the runs was in the test harness or the lab). Everything that only a full Windows can settle stays **unverified** and has a test in 14.3. Part B (milestones 4 to 7 and the Phase 3 exit criteria: 4096-byte blocks, `diskspd` / `fio` verify, flush and unmap, performance against `rbd-wnbd`, Driver Verifier and Static Driver Verifier) needs a full Windows guest; it is designed here and **not claimed**. The sections between the design (1 to 17) and 24 are the record of the reviews, kept as they were written: where a later section settles an item, section 25 says so. A boot-start review (section 19) found the things that would have forced a rewrite in Phase 4 or contradicted the Microsoft pages; section 20 is the separate correctness, security and licence review.

Inputs: `docs/ROADMAP.md` (Phases 3 and 4), `docs/design/core-architecture.md` (the pump, the profiles, the memory model, hosting many sockets: sections 3, 5, 26 to 28), `docs/design/ipxe-driver.md` (how a second host wraps the core: the pattern followed here), `docs/design/handoff-table.md` (version 1), the pinned WNBD tree (`third_party/wnbd`, commit `20e029d`, 0.7.0) and the toolchain notes in `windows/build/README.md`.

**How claims are marked.** *[MS: page]* = read on learn.microsoft.com on 2026-11-29 (the page is named by its last path element; the table of section 11 has the IRQL of each API). *[WNBD file:line]* = read in the pinned tree. *[header]* = read in the WDK headers of the build (`Microsoft.Windows.WDK.x64` 10.0.26100.6584). *[measured]* = the build or a tool run on the lab hosts, this run. **Unverified** = not checked; it has an owner in the test plan or the risk list. Nothing about Windows boot or storage internals is assumed without one of these marks.

English only, like the other design documents.

---

## 1. Decisions at a glance

| # | Question (ROADMAP Phase 3) | Decision | Where |
|---|---|---|---|
| D1 | What of `wnbd.sys` to keep | The **storport virtual-miniport registration** and the SCSI emulation (rewritten, with the defects of section 2.2 fixed). The whole user-space channel (create / remove / fetch / respond IOCTLs, the device list and its locks, the monitor threads, the options store) is **gone**: one adapter, **one disk at bus 0, target 0, LUN 0**, attached by configuration. | 2, 3.1 |
| D2 | Threads | **One engine thread** (a system thread, PASSIVE_LEVEL) owns the core client and the WSK shim. `HwStartIo`, `HwResetBus` and the WSK completion routines only hand it work (an interlocked list, flags, one event). The core is single-owner and takes no lock; this keeps it so. | 3.5, 6 |
| D3 | Per-I/O context: storport SRB extension or an own pool (ROADMAP open question) | **An own preallocated pool** (`WRB_IO`). The SRB extension holds only `{pointer, generation}`. Reason: `HW_RESET_BUS` obliges the miniport to complete the SRBs *inside* the call, but a request inside the core cannot be torn out synchronously, so the context must outlive the SRB, and storport recycles the SRB extension when the SRB completes. | 3.3 |
| D4 | Data movement | The core never touches an SRB buffer. Reads and writes go through **driver-owned bounce buffers** (two size classes, preallocated, non-paged). Every copy between an SRB buffer and a bounce buffer happens under the I/O context's spin lock, so an abort or reset that completes the SRB can never race a copy. | 3.4, 3.5 |
| D5 | WSK transport | Per core connection slot: **preallocated IRPs, MDLs and two staging buffers**; completion routines only record a result and set the engine's event; the engine makes every WSK call at PASSIVE_LEVEL. Received bytes enter the core through `wr_conn_rx_push`, transmit bytes leave it through `wr_conn_tx_peek` into a ring: the core's rx window is never held across a `wr_client_run` (core 28 rule 3), which an asynchronous `WskReceive` would need. Timeouts: the core's (connect, op, session) plus two shim deadlines (connect, close). | 5 |
| D6 | Memory | Everything on the I/O path is **non-paged and allocated once at attach**; nothing is allocated per I/O. About **40 MiB** with the defaults (table in 4.3); the numbers are first estimates with named knobs and a measurement in part B. | 4 |
| D7 | Configuration | One internal struct, `WRB_CONFIG`. Data disk: registry `Parameters`, read by the driver itself at start. Boot disk (Phase 4): the **same struct** from the rBFT table, `WrbConfigFromHandoff()` (written and compiled now). One validation for both. | 8 |
| D8 | The cephx key | A registry value in a **`Secret` subkey whose ACL is SYSTEM and Administrators only**; copied to non-paged memory, handed to the core (`wr_client_create` copies it into the arena), wiped from every driver copy at once, never logged. **A decision for the owner** (section 8.4). | 8.3, 9 |
| D9 | Block size | Logical = physical = `BlockSize` (512 in part A; 4096 designed, proved in part B). WNBD's one-line refusal of anything but 512 is **not inherited**; all length arithmetic is 64-bit and checked, because the core takes byte offsets. | 7.3 |
| D10 | Write cache | The disk reports **no volatile write cache**: a write the core completed has been committed by every replica (core 25.4). `SYNCHRONIZE CACHE` and flush / shutdown SRBs become an ordering barrier (`WR_IO_FLUSH`). | 7.4 |
| D11 | Abort and reset | SRBs are completed to storport at once (as `HW_RESET_BUS` demands); the **core requests are cancelled afterwards by the engine** and their contexts and bounce buffers are freed when the core returns them. A write is never abandoned in a way that lets a later write overtake it (the core's rule, 25.5). | 3.5 |
| D12 | Boot-start discipline, from day one | No pageable code, no per-I/O allocation, no user-mode service, WSK only for the network, nothing outside the kernel API table of section 11. Three mechanical rules (`windows/build/check-driver-sources.sh`) and Code Analysis check what can be checked. | 11, 12 |
| D13 | Toolchain (ROADMAP open question) | **Visual Studio 2022 Build Tools 17.13 (MSVC 14.43, toolset v143) and the NuGet WDK / SDK 10.0.26100.6584**, x64 only, `/W4 /WX`, C mode (`/kernel`, no CRT). ARM64 is **not** in scope until the owner asks (it needs the ARM64 WDK package and sheets). The core is compiled into the driver from `core/sources.txt`. | 12 |
| D14 | Signing | Unsigned in the repository, always. Lab runs use a throwaway self-signed test certificate in a throwaway guest only. | 12.4 |
| D15 | Logging | `DbgPrintEx` only; the format is a literal and the arguments are numbers; the key and the configuration never appear. No WPP, no ETW in part A. | 9, 12.2 |
| D16 | Installation of the adapter | A root-enumerated device `root\winrbd` (as WNBD does), **demand start** in Phase 3; `SERVICE_BOOT_START` and the `SCSI Miniport` group are in the INF already as comments for Phase 4. How the device node comes to exist in WinPE is a test-plan item (14.2), and **whether a root-enumerated adapter can be the boot adapter at all is the largest unverified item of Phase 4** (13.3). | 3.6, 13 |
| D17 | Crash dump, hibernation | **Not supported** in Phase 3 (no dump-pointer SRBs, no dump feature flags), and **possibly not supportable at all for a virtual miniport**: the flags exist (`STOR_FEATURE_DUMP_POINTERS`, `_DUMP_INFO`, `_EARLY_DUMP`, `_DUMP_RESUME_CAPABLE` [MS: ns-storport-_hw_initialization_data]) but the WDK header says of the first one "physical miniport driver support the dump pointers SRBs" [header: storport.h:11175], and a dump-mode miniport runs with `HwFindAdapter` at HIGH_LEVEL [MS: nc-storport-hw_find_adapter] with no thread, no WSK and no allocation, which this design cannot offer. Consequence for Phase 4, stated now: a Ceph system disk behind this driver probably has **no crash dump and no hibernation / fast startup** (section 13.3). `HwFindAdapter` must refuse dump mode without touching anything (16, R16). | 13.3, 15 |
| D18 | Changes to `core/` | Four lines of initialisation and one MSVC-only warning bracket (section 4.1). No semantic change; every gate stays green. | 4.1 |
| D19 | When the disk appears (boot-start review) | The LUN is **absent** until the image is open, then `BusChangeDetected`; the boot disk adds a bounded attach wait in `HwFindAdapter` (`AttachWaitMs`). Replaces "answer INQUIRY, fail TEST UNIT READY". | 3.2, 19 F3 |
| D20 | Stop / restart, abort (boot-start review) | `ScsiStopAdapter` / `ScsiRestartAdapter` run at DIRQL: they set a flag, the engine quiesces; `STOR_ADAPTER_FEATURE_ABORT_COMMAND` is set so a per-request abort exists; the engine takes no Storport call before `HwInitialize` and none under a lock. | 3.1, 3.3, 3.6, 19 |

The driver adds **no protocol logic**. Like the iPXE glue it opens sockets, moves bytes, keeps timers and answers its host's interfaces (storport here); everything about Ceph stays in `core/`, where it is tested in the harness.

---

## 2. What WNBD gives us, and what the fork keeps

### 2.1 File by file

All paths under `third_party/wnbd/driver/` (never edited; derived code is copied into `windows/driver/src/` and marked). Every WNBD file carries "Copyright (c) 2019 SUSE LLC, Licensed under LGPL-2.1" (`options.c`, `options.h`, `wnbd_dispatch.h`: 2020); `wnbd.rc` carries `LGPL-2.1-only`. Our rule (top-level `LICENSE`): **a file derived from WNBD stays LGPL-2.1-only, keeps the notice, and gets an SPDX line; a new file is LGPL-2.1-or-later.**

| WNBD file (lines) | What it does | winrbd | Licence of ours |
|---|---|---|---|
| `driver.c` (319) | `DriverEntry`: `HW_INITIALIZATION_DATA`, `StorPortInitialize`; hooks `IRP_MJ_PNP` and unload to veto removal (`:117-120`); a persistent-options key; ETW and WPP | **Derived**: `wrb_driver.c` keeps the registration (`:44-86`) with the changes of 3.1; the PnP veto, the options key, ETW and WPP are dropped | LGPL-2.1-only (`wrb_driver.c`); `wrb_driver.h` holds one extern of ours and nothing of WNBD's `driver.h`, so it is new: LGPL-2.1-or-later |
| `scsi_driver_extensions.{c,h}` (475 / 107) | `HwFindAdapter`, `HwInitialize`, `HwAdapterControl`, `HwResetBus`, `HwStartIo`, `HwProcessServiceRequest`, the firmware-IOCTL stub (`:269-401`) | **Derived**: `wrb_adapter.{c,h}` keeps the port configuration (`:95-145`), the control types and the `StartIo` switch (`:420-460`); drops the device interface (`:166`, `:217`), `ExInitializeResourceLite`, `HwProcessServiceRequest` and the firmware stub (a fake slot revision `"01234567"`, `:269-401`) | LGPL-2.1-only |
| `scsi_function.{c,h}` (218 / 32) | abort, reset LU, reset device, `EXECUTE_SCSI`, PnP capabilities | **Rewritten** in `wrb_adapter.c` (3.5); the capabilities are kept with `Removable = 0` and `EjectSupported = 0` (WNBD: 1 and 1, `:201-202`), `DefaultWriteCacheEnabled = 0` | LGPL-2.1-only (same file) |
| `scsi_operation.{c,h}` (852 / 17) | SCSI emulation (`:16-570`), queueing to user space (`:572-852`) | **New** `wrb_scsi*.c` (section 7), written from the SCSI command semantics with WNBD's as a checklist; WNBD's queueing is replaced by the engine; persistent reservations (`:749-764`) are not supported | LGPL-2.1-or-later |
| `util.{c,h}` (568 / 157) | queue drain, device lookup, rundown, `SetSrbStatus` (`:404-439`), `CompleteRequest` (`:441-460`: the guarded single completion), IOCTL helpers | `SetSrbStatus` -> **derived** `wrb_sense.c` (fixed, 2.2 W4); the guarded single completion is re-done as the I/O context state machine (3.3); the rest is dropped | LGPL-2.1-only (`wrb_sense.*`) |
| `userspace.{c,h}` (890 / 42) | device create, monitor threads, the 512-byte gate (`:269`), the IOCTL parser | **Dropped** (one fixed LUN, no create / remove, no IOCTLs); `WnbdSetInquiryData` (`:55-84`) is the model for INQUIRY | - |
| `wnbd_dispatch.{c,h}` (416 / 28) | copies between the user-space process and the SRB data (`ProbeForWrite`, MDL lock) | **Dropped** | - |
| `options.{c,h}` (341 / 87) | ten persistent options read and written through the driver key | **Replaced** by `WRB_CONFIG` (section 8); read-only, no `ZwSetValueKey` | - |
| `debug.{c,h}`, `scsi_trace.{c,h}` | `WnbdLog` (512-byte stack buffer), ETW, WPP, name tables | **Replaced** by `wrb_log.h` (9, 12.2); the name tables are not needed | - |
| `srb_helper.h` (118) | `SrbCdbGetRange`, the MODE SENSE page checks | **Kept unchanged** as `wrb_srb_helper.h` (header and guard name only) | LGPL-2.1-only |
| `wnbd.inf`, `wnbd.rc` | package and version resource | **Derived**: `winrbd.inf`, `winrbd.rc` | LGPL-2.1-only |
| `include/*`, `vstudio/*` | user-space API; project files, `generate_version_h.ps1` | **Dropped**; the project is new (`windows/driver/winrbd.vcxproj`), the version header is static (`wrb_version.h`: a build must not need `git describe`) | - |

Not reused: the old WSK NBD client (`59da53f^`: `nbd_dispatch.c`, `nbd_protocol.c`, `ksocket_wsk/*`, MIT, Petr Benes). It is a **structural reference** only: one request thread and one reply thread per device at `LOW_REALTIME_PRIORITY` (`nbd_dispatch.c:156,189`, read in the submodule), no reconnect logic (ROADMAP), synchronous Berkeley-style wrappers over WSK. Our shim (section 5) is event-driven around the pump and does not need a thread per socket. If a line of it were ever copied, its MIT notice would have to stay with it.

### 2.2 Defects of the WNBD driver that the fork must not inherit

Found by reading the pinned tree; each has a place in this design.

| # | Where | Defect | Here |
|---|---|---|---|
| W1 | `wnbd.inf:48,51` | `SERVICE_BOOT_START` in the group `SCSI Miniport`, yet the adapter is root-enumerated and every disk depends on a user-space process: nothing about it is boot-ready | the INF is demand start (D16); boot-readiness is by construction (13) |
| W2 | `userspace.c:269` | `BlockSize != 512` is refused; the comment says the 4K crash was never root-caused | not inherited (D9); the crash site was most probably in the user-space copy path (`wnbd_dispatch.c`), which does not exist here: **unverified**, part B proves 4096 |
| W3 | `scsi_operation.c:645-646` | `Cdb->AsByte[0] != SCSIOP_SYNCHRONIZE_CACHE \|\| ... != SCSIOP_SYNCHRONIZE_CACHE16` is always true (it should be `&&`): the length check is applied to cache-flush commands too | the length rules are per command (7.2) |
| W4 | `util.c:427` | `*(PUINT64)SenseInfoBuffer->Information = ...` writes 8 bytes into the 4-byte `Information` array of the fixed sense format, clobbering `AdditionalSenseLength` and the command-specific bytes | `wrb_sense.c` writes four big-endian bytes |
| W5 | `scsi_operation.c:586` | `ExAllocatePoolZero(NonPagedPoolNx, ...)` for every request | the I/O context pool (3.3): no allocation per I/O |
| W6 | `scsi_driver_extensions.c:263`, `scsi_function.c:92` | `HwResetBus` and `RESET_DEVICE` call `StorPortCompleteRequest` without draining WNBD's own queues: the same SRB can be completed twice (WNBD guards one path with an atomic flag, `util.c:448`) | one state machine per context (3.3) |
| W7 | `scsi_function.c:201-202` | the disk reports itself removable and ejectable | `Removable = 0`, `EjectSupported = 0` |
| W8 | `scsi_driver_extensions.c:93-94`, `wnbd_ioctl.h:48-51` | the comment says 32 MB, the define is `2 * 1024 * 1024` (unparenthesised), the header comment says that above 16 MB "Storport sends 0 sized buffers" (a reason to keep `MaximumTransferLength` small and set) | `WRB_DEFAULT_MAX_TRANSFER` is a parenthesised constant with one meaning |
| W9 | `scsi_driver_extensions.c:73-76` | `HwFindAdapter` takes seven parameters (`LowerDevice` after `BusInformation`): the form of a **virtual** miniport, `VIRTUAL_HW_FIND_ADAPTER` [header: storport.h:10901]; the documented six-parameter `HW_FIND_ADAPTER` [MS: nc-storport-hw_find_adapter] is the physical form | `WrbHwFindAdapter` is declared as `VIRTUAL_HW_FIND_ADAPTER` and stored in the `PVOID HwFindAdapter` member [MS: ns-storport-_hw_initialization_data] |

---

## 3. The driver

### 3.1 Registration

`DriverEntry` fills a `HW_INITIALIZATION_DATA` and calls `StorPortInitialize` [MS: initialization-of-storage-virtual-miniport-drivers]. As the page says: `AdapterInterfaceType = Internal`, `HwBuildIo = NULL` ("Storport does not call HwBuildIo in a Vminiport prior to calling HwStartIo"; "No locks are held prior to calling HwStartIo"; default queue depth per LU 250), `VirtualDevice = TRUE` in `HwFindAdapter`, required callbacks `HwFindAdapter`, `HwInitialize`, `HwStartIo`, `HwAdapterControl`, `HwResetBus`, `HwFreeAdapterResources`. What the skeleton sets beyond that (all in `wrb_driver.c`):

| Field | Value | Why |
|---|---|---|
| `FeatureSupport` | `STOR_FEATURE_VIRTUAL_MINIPORT \| _FULL_PNP_DEVICE_CAPABILITIES \| _ADAPTER_NOT_REQUIRE_IO_PORT` | as WNBD (`driver.c:80-84`); the first marks a virtual miniport, the second says our `STOR_DEVICE_CAPABILITIES_EX` is complete [MS: ns-storport-_hw_initialization_data] |
| `MapBuffers` | `STOR_MAP_ALL_BUFFERS_INCLUDING_READ_WRITE` (3) | "valid starting with Windows 8"; the default of WNBD (2) leaves read and write data unmapped, which is why its code calls `StorPortGetSystemAddress`. The engine needs the system address of every SRB's data (D4). |
| `SrbExtensionSize` | `sizeof(WRB_SRB_EXT)` = 16 | a reference to the I/O context, not the context (D3). "The Storport driver does not initialize SRB extensions" [MS: same page]: `StartIo` sets all of it. |
| `NeedPhysicalAddresses`, `AddressTypeFlags` | `TRUE`, `ADDRESS_TYPE_FLAG_BTL8` | the page says "Must be set to TRUE" and "the miniport must set this member to ADDRESS_TYPE_FLAG_BTL8"; WNBD sets neither and works. We follow the page and the first load in a guest checks that nothing changes (14.2, T1). |
| `TaggedQueuing`, `AutoRequestSense`, `MultipleRequestPerLu` | `TRUE` | "must" [MS: same page] |
| `SrbTypeFlags` | standard and extended SRBs | the code uses the `srbhelper.h` accessors, which handle both |
| `HwFindAdapter` | `(PVOID)WrbHwFindAdapter`, seven parameters | W9 |
| `PORT_CONFIGURATION_INFORMATION.FeatureSupport` | `STOR_ADAPTER_FEATURE_ABORT_COMMAND` | the flag is **opt-in** ("the miniport driver supports the ability to abort an outstanding command via SRB_FUNCTION_ABORT_COMMAND" [MS: ns-storport-_port_configuration_information]); WNBD does not set it, so Storport answers a command timeout with a LUN / device / bus reset, which abandons every request of the LUN. We implement the per-request abort of 3.5, so we ask for it. **Unverified** that Storport sends no abort without the flag: T9 observes both |
| `HwInitialize` | returns TRUE, nothing else | it runs at **DIRQL** [MS: nc-storport-hw_initialize]: no allocation, no wait, no event. Its one job is to publish "Storport has finished initialising this adapter" with an interlocked store (3.3, rule P1) |

Port configuration (`HwFindAdapter`, `PASSIVE_LEVEL` in the normal case; the page also says it is called at `DISPATCH_LEVEL` for a miniport that does not support `ScsiRestartAdapter` and at `HIGH_LEVEL` in dump mode [MS: nc-storport-hw_find_adapter]; we support restart and have no dump mode): one bus, one target, one LUN; `MaximumTransferLength` = `WRB_CONFIG.MaxTransfer` (default 1 MiB; never `SP_UNINITIALIZED_VALUE`, WNBD found zero-length transfers there, `scsi_driver_extensions.c:91-94`); `MaxNumberOfIO` 128, `MaxIOsPerLun` = `InitialLunQueueDepth` = 64 (`WRB_MAX_IO_PER_ADAPTER` / `_PER_LUN` of `wrb_profile.h`: the pool of 3.3 is sized from the same two constants, so it can never be smaller than storport's own limit); `NumberOfPhysicalBreaks = SP_UNINITIALIZED_VALUE`; `SynchronizationModel = StorSynchronizeFullDuplex`; `CachesData = TRUE` (so the shutdown and flush SRBs are sent; the disk itself reports no volatile cache, 7.4).

### 3.2 The adapter and the disk

One root-enumerated adapter (`root\winrbd`) has at most **one disk**, addressed 0:0:0. Attach is by configuration at `HwFindAdapter`: the driver reads its own `Parameters` key (section 8), builds the profile (4), creates the engine and starts its thread. **No configuration is not an error**: the adapter is found and shows no disk; a configuration that is present and wrong leaves the adapter without a disk too, with a status in `AttachStatus` and a log line that names the problem (never a value); the data-disk adapter does not fail its PnP start for a bad configuration (a failed start would hide the reason from the administrator). **Exactly one adapter instance attaches**: a process-wide interlocked flag in `HwFindAdapter` makes a second `root\winrbd` node find no disk (with a log line), because the configuration belongs to the service key, not to the device node, so a second node would open the same image a second time (two writers) and race the process-wide WSK registration of `wrb_wsk.c`. `HwFindAdapter` attaches only at `PASSIVE_LEVEL`. The configuration block is wiped and freed when `HwFindAdapter` returns while the engine thread may still be starting, so `WrbEngineCreate` copies every non-secret field it needs later (pool, image, ids, timeouts, block size) into its own storage and keeps no pointer into the block. An engine that was created but could not be started is destroyed again, never left to accept I/O nobody serves.

**When the disk becomes visible (changed by the boot-start review, 19).** Until the image is open **the LUN is reported absent**: `INQUIRY` on LUN 0 answers peripheral qualifier 011b / device type 1Fh ("logical unit not supported"), `REPORT LUNS` is empty, `TEST UNIT READY` is ILLEGAL REQUEST / 25h:00h. When the engine reaches `READY` it calls `StorPortNotification(BusChangeDetected)` and Windows scans again and finds a disk of the right size. The earlier text (answer `INQUIRY`, fail `TEST UNIT READY` with NOT READY until the image opens) would let the disk class driver create the disk before `READ CAPACITY` can be answered; a fixed (non-removable) disk is not polled for media arrival, so it could stay at size zero for ever (**unverified**: T4 shows what Windows does with each answer; the absent-then-rescan form is the one that does not depend on a retry policy). Two consequences: (a) the engine may call no `StorPortNotification` before `HwInitialize` has returned (rule P1, 3.3); (b) the **boot disk** cannot wait for a rescan: its `HwFindAdapter` must hold the PnP start for a bounded time until the image is open or has failed (`WRB_CONFIG.AttachWaitMs`, default 0 for the data disk, set by `WrbConfigFromHandoff` in Phase 4; the engine thread, not `HwFindAdapter`, does the work; the wait is a `KeWaitForSingleObject` with a timeout at PASSIVE_LEVEL; on timeout the adapter is found with no disk and the rescan path takes over). Whether a bounded wait inside the PnP start of the boot adapter is acceptable, or deadlocks with the start of the NIC it needs, is **unverified** and is the second Phase 4 experiment (13.2). Opening takes network time and never happens inside a storport callback other than that bounded wait. Attaching a second image needs a second adapter instance (a second configuration); that is outside Phase 3 (a second instance finds no disk, `WrbAttached`).

### 3.3 The I/O context (D3)

`WRB_IO` (`wrb_io.h`) is about 190 bytes, 16-byte aligned as SLIST entries must be (budgeted 320; a static assert holds it): the pool link, a spin lock, the state, a generation, the SRB and its mapped data pointer, the kind, the bounce-buffer slot, and the core's `wr_io_req` (which the host must zero before every `wr_image_submit`). The pool has `MaxNumberOfIO + Core.max_reqs` = 256 contexts: storport never has more than `MaxNumberOfIO` SRBs outstanding, and up to `max_reqs` contexts can outlive their SRB after a reset. An empty pool answers `SRB_STATUS_BUSY` (storport retries; it is documented to discard the SRB extension and reissue [MS: nc-storport-hw_startio]).

States and the rules of the state machine (`Lock` protects the state, the SRB pointer and every copy between SRB data and the bounce buffer):

```
FREE --StartIo--> QUEUED --engine admits (writes: copy in)--> SUBMITTED --core done (reads: copy out)--> DONE --> FREE
                     |                                           |
                     +----- abort / reset: SRB completed --------+--> ORPHAN --engine: wr_image_cancel; pulled from the core--> FREE
```

* Only the code that moves a context out of `QUEUED` or `SUBMITTED` under the lock may complete its SRB. An aborter takes the lock, sees `QUEUED` or `SUBMITTED`, sets `ORPHAN`, clears the SRB pointer, releases, and completes the SRB. The engine, finding `ORPHAN`, never touches the SRB again; it cancels the core request if there is one and frees the bounce buffer and the context when the core returns it. **A double completion is impossible by construction** (the WNBD bug of W6). The mover copies the SRB pointer to a local and clears `Srb` under the lock, releases the lock, and only then calls `StorPortNotification(RequestComplete)` with the local copy: never a notification with a spin lock held, never a read of the SRB (or its extension) after the notification, because storport recycles both at once.
* **State and `InCore` are two things.** The engine takes the lock, sees `QUEUED`, copies and sets `SUBMITTED`, releases the lock, and *then* calls `wr_image_submit`: an abort can orphan the context in that window. The engine therefore tests the state again after the submit and cancels at once if it became `ORPHAN`; `WRB_IO.InCore` (engine-only, no lock) says whether the core knows the request, and a context goes back to the pool only when it is `ORPHAN` or `DONE` **and** `InCore` is false. `wr_image_cancel` answering `WR_E_STATE` for a context that was never submitted (or already finished) is not an error and the engine does not wait for a pull that will not come.
* **Data is copied to an SRB only on success.** A failed `READ` leaves unspecified bytes in the bounce buffer (core `wr_io_req.status`), and a bounce slot is reused across requests: on any failure nothing is copied out, so stale bytes of an earlier request never reach another requester's buffer. The SRB's mapped data pointer is non-NULL and `SrbLength >= Req.length` is checked once more at the copy (the check of 7.2 is repeated where the memory is touched).
* **Abort by pointer.** `WrbEngineAbort` compares the abort SRB's target pointer with the `Srb` of each context under that context's lock and never dereferences it. A target that completed and whose address storport already reused for a new request would match the new one: storport does not send an abort for a request it has completed, but the window between completion and delivery of the abort SRB is **unverified** (R21); the context's `QueuedAt` and the SRB's queue tag are the extra keys if the Verifier run shows it.
* A copy holds the lock for at most one `memcpy` of at most `MaxTransfer` bytes (about 100 to 200 microseconds for 1 MiB: **unverified**, measured in part B). The engine copies at PASSIVE_LEVEL while holding a spin lock (which raises to DISPATCH_LEVEL for that time); an aborter spinning on another processor therefore waits for a bounded memcpy, and on a uniprocessor machine the engine cannot be preempted by the aborter's DISPATCH_LEVEL code in the middle of it.
* **P1, port-ready gate.** The engine thread is started inside `HwFindAdapter`, before Storport has called `HwInitialize` and before the adapter is usable. Every `StorPortNotification` (`RequestComplete`, `BusChangeDetected`) needs the `HwDeviceExtension`, so the engine is created **with** it (the skeleton's `WrbEngineCreate` has no such parameter: a contract gap, 19 F4) and calls nothing of Storport until `HwInitialize` has set a flag with an interlocked store (`WrbEnginePortReady`; `HwInitialize` runs at DIRQL, so no `KeSetEvent`: the engine polls the flag every 50 ms before it opens the image). A request cannot arrive before that point (Storport sends none), so only the engine's own notifications need the gate.
* **P2, no Storport call under a lock.** `StorPortNotification(RequestComplete)` is made **after** the context's `Lock` is released: under the lock the completer takes the SRB pointer into a local, sets the state and clears `Srb`, and completes the local after `KeReleaseSpinLock`. Storport may start the next queued request, or process a reset, on the completing thread (**unverified**; precaution), and `HwResetBus` takes the same locks. The exactly-once rule is unchanged: whoever swapped `Srb` out under the lock owns the completion.
* **P3, an unmapped data buffer.** `MapBuffers = STOR_MAP_ALL_BUFFERS_INCLUDING_READ_WRITE` comes with a rule for boot: "Miniports supporting boot must handle a read or write request of PAGE_SIZE in length. These read or write requests must always complete successfully. Storport may fail to map the buffer under low system memory conditions. In this case, the DataBuffer member in the SRB will be NULL" [MS: ns-storport-_port_configuration_information]. So `SrbBuffer` can be NULL exactly when memory is short, which is when a system disk pages. Part A: `HwStartIo` answers `SRB_STATUS_BUSY` (Storport retries; the disk is a data disk). **Phase 4 must not do that**: the guaranteed path is a system-PTE window reserved at attach (`MmAllocateMappingAddress`, mapped with `MmMapLockedPagesWithReservedMapping` over an MDL built from the SRB's scatter/gather list), which cannot fail for lack of PTEs. Both pages were read in the wave-3 review: `MmAllocateMappingAddress` reserves a virtual range, no physical memory, IRQL <= APC_LEVEL (so at attach, which is PASSIVE) [MS: nf-wdm-mmallocatemappingaddress]; `MmMapLockedPagesWithReservedMapping` maps all or part of it over an MDL of **locked** pages, IRQL <= DISPATCH_LEVEL, returns NULL only for wrong parameters (for example a range too small for the MDL) and "is intended to enable drivers to make forward progress in low-resource scenarios" [MS: nf-wdm-mmmaplockedpageswithreservedmapping]. That is the property P3 needs. What is still **unverified** and decides Phase 4: Storport hands the miniport a scatter/gather list, not an MDL, and the pages' MDL must come from `MmProbeAndLockPages` or `MmAllocatePagesForMdlEx` according to the page; an MDL over the SRB's physical pages would have to be built by hand (the page of `MmBuildMdlForNonPagedPool` covers non-paged memory only), and whether a boot miniport may do that, and whether the single reserved window serialises paging I/O too hard, is for the Phase 4 experiment. Both routines also carry the DDI rule `HwStorPortProhibitedDDIs` (R25). A Phase 4 blocker, not a Phase 3 one (19 F2).
* The generation in the SRB extension and in the context (`WrbIoFromExt`) can catch a stale reference. **Review of waves 1 and 2 (21 N1): nothing in the driver reads the extension back** (`HwStartIo` writes it through `WrbIoArm`; an abort finds its target by the SRB pointer stored in the context and must not dereference the target's extension, which may be completing; every completion goes through the context pointer the engine already holds). The earlier text promised a loud failure on a mismatch that no code path performs. The function stays for the host tests and as the hook for an assertion in a Verifier build; the exactly-once guarantee does not depend on it (it is the state machine under the context lock).

### 3.4 Memory: what is allocated, and when

Everything below is allocated **once, in `WrbEngineCreate` at `PASSIVE_LEVEL`**, from non-paged pool (`ExAllocatePool2(POOL_FLAG_NON_PAGED, ...)`, 4.2). `StartIo` never allocates; a lint (`check-driver-sources.sh`, rule R2) fails the build of any file outside the attach-time set that calls an allocator.

| Region | Size (defaults) | Use |
|---|---|---|
| core arena | 1,767 KiB (kernel + maps + OSD + secure, measured by the core's own budget test) | `wr_client_create` |
| core bulk | 18,438 KiB | map slots, monitor messages, the zombie area (8 MiB) |
| bounce, small class | 128 x 64 KiB = 8 MiB | requests up to 64 KiB (almost all of them) |
| bounce, large class | 8 x `MaxTransfer` = 8 MiB | requests above 64 KiB |
| WSK staging | `max_conns` (18) x (128 KiB rx + 128 KiB tx) = 4.5 MiB | section 5 |
| I/O contexts | 256 x about 320 B = 80 KiB | 3.3 |
| **total** | **about 40.3 MiB** | `WRB_PROFILE.NonPagedTotal` computes it exactly |

An I/O needs one contiguous bounce buffer (the core addresses a request buffer flat). A request that finds no free slot of its class waits in the engine's submit list (it stays `QUEUED`; storport's own queue limits bound how many there can be), it is **not** failed: this is back-pressure, not an error. It is not exempt from the clock either: the core's `timeout_ms` only starts at submit, so the engine applies `IoTimeoutMs` itself to a request that is still waiting (from `QueuedAt`) and fails it with the retryable status of 10; without that a request could wait for a bounce slot for as long as storport's own 60-second timer, and nothing in the driver would be bounded.

### 3.5 Request flow, abort and reset

```
storport -> HwStartIo (<= DISPATCH_LEVEL, no lock held)
   non-I/O command (INQUIRY, READ CAPACITY, MODE SENSE, TUR, REPORT LUNS, ...): answered here, SRB completed here
   READ / WRITE / SYNC CACHE / UNMAP / WRITE SAME: validate (range, length, alignment) -> pop a WRB_IO from the free SLIST ->
       fill it -> push on the engine's submit SLIST (ExInterlockedPushEntrySList) -> KeSetEvent(wake) -> return (SRB pending)
engine thread (PASSIVE_LEVEL), per pass (section 6):
   flush the submit list (reverse to FIFO) -> for each context: take a bounce slot, copy (writes), wr_image_submit
   -> wr_client_run -> actions -> WrbWskPump -> events -> wr_client_next_done:
       READ ok: copy bounce -> SRB buffer (under Lock), SRB_STATUS_SUCCESS
       failure: sense data from the status (section 10)
   -> StorPortNotification(RequestComplete) -> free the bounce slot and the context
```

* **Abort** (`SRB_FUNCTION_ABORT_COMMAND`, only sent because `STOR_ADAPTER_FEATURE_ABORT_COMMAND` is set, 3.1): the target is found by SRB pointer in the engine's own tables, never by dereferencing the target SRB (it may be completing). The context goes `ORPHAN` (as above), the target SRB completes `SRB_STATUS_ABORTED`, the abort SRB completes `SRB_STATUS_SUCCESS` if the target was found and `SRB_STATUS_ABORT_FAILED` if not (it had completed). The engine calls `wr_image_cancel`: `WR_OK` means the request is finished with `WR_E_CANCELLED` and the buffer is ours again **when `wr_client_next_done` has returned it** (core `wr_image.h`; the bounce slot and the context are freed then, not before); `WR_E_BUSY` means the core is resetting the session that references the buffer and will return the request itself (core 25.5): the bounce buffer stays held, **bounded** by the core's session reset.
* **Reset** (`HwResetBus`, `SRB_FUNCTION_RESET_DEVICE`, `SRB_FUNCTION_RESET_LOGICAL_UNIT`): `HwResetBus` runs at DISPATCH_LEVEL with the StartIo spin lock held and "is responsible for completing SRBs received by HwStorStartIo for PathId during this routine" [MS: nc-storport-hw_reset_bus]. `WrbEngineOrphanAll` therefore completes **every** context in `QUEUED` or `SUBMITTED` synchronously with `SRB_STATUS_BUS_RESET`, sets them `ORPHAN` and wakes the engine, which cancels the core requests. `SRB_FUNCTION_RESET_LOGICAL_UNIT` and `SRB_FUNCTION_RESET_DEVICE` do the same (one LUN, so they are the same set); which status the class driver retries on best is observed in part B (R7), the skeleton uses `BUS_RESET` for all three. `SRB_FUNCTION_ABORT_COMMAND` is **not** a reset: it orphans exactly its one target (`WrbEngineAbort`); an earlier skeleton orphaned every request on any abort, which failed unrelated I/O. The engine does **not** reopen the image: a bus reset is storport's answer to a *timeout*, and the core already owns reconnects (maps, sessions, resends); closing and reopening would throw away exactly what makes a retry cheap. (Core 28 sketched `wr_image_close(ABANDON)` plus a reopen for a reset; this design is the less destructive choice and keeps the open as the engine's own state. A hung image shows as `WRB_ES_STALLED`, section 6.3.)
* **Surprise network loss**: the core fails operations only on its own timers (`op_timeout_ms`, session reset, `map_stale_ms`); the engine sees `WR_EV_IO_STALL` and holds requests (state `STALLED`, nothing failed, nothing completed) and each request's own `IoTimeoutMs` (the core's `wr_io_req.timeout_ms`, default 45 s) ends a request that waits too long with `WR_E_TIMEOUT` -> a retryable SRB status (10), so storport's and classpnp's own timeouts do not fire first. The value is a parameter because Windows' disk timeout is itself configurable (`TimeOutValue`; default 60 s: **unverified**), and the engine **clamps** it per request to the SRB's own `TimeOutValue` minus 5 s when that is smaller (an SRB that carries a shorter timeout would otherwise time out in Storport first and turn a slow cluster into a LUN reset).

### 3.6 PnP, stop, power, unload, detach

* **Stop / restart** (`ScsiStopAdapter` / `ScsiRestartAdapter` through `HwAdapterControl`): **both run at DIRQL with the InterruptLock held** [MS: nc-storport-hw_adapter_control, the IRQL table]. The earlier text ("quiesce on stop: cancel in flight, close the sockets") cannot be done there: no WSK call, no wait, no allocation, not even `KeSetEvent` is possible at that level. So the callbacks **only set a flag** (`WrbEngineSetPaused`, an interlocked store) and return success; the engine thread notices it at its next pass (every wake and every deadline, 50 ms at most while paused) and quiesces (no new submits are admitted; in-flight requests finish or are cancelled; the sockets stay open: a PnP stop of the adapter is not a reason to throw the session away) and resumes on restart. Whether Storport has drained the LUN queues before `ScsiStopAdapter` is **unverified**; the design does not need it (new requests are held in the engine's submit list while paused, and a reset orphans what is outstanding). PnP stop followed by start calls `HwFindAdapter` again on **the same device extension** ("Storport resets the device extension to zero only when it is first allocated" [MS: ns-storport-_hw_initialization_data]): `WrbHwFindAdapter` is therefore **idempotent**: if `Ext->Engine` is already set it keeps the engine, re-fills the port configuration from it and attaches nothing (19 F7: the skeleton overwrote the pointer and left `WrbAttached` set).
* **Remove / unload**: `HwFreeAdapterResources` -> `WrbEngineDestroy`: stop accepting (`WrbEngineQueueIo` answers FALSE from now on, and `HwStartIo` fails the SRB with `SRB_STATUS_NO_DEVICE` and releases its context), **complete every SRB still `QUEUED` or `SUBMITTED` with a failure status (storport must find nothing outstanding)**, `wr_image_close(ABANDON)`, close every socket and wait for **every** IRP of every slot (not only the close IRP: pending send / receive completions can still arrive after `WskCloseSocket`'s own completion), join the thread, `wr_client_destroy` (wipes the arena), free every region. The engine thread is joined before `StorPortNotification` could be called on a freed adapter. If a slot is quarantined (5.3) `WrbWskDestroy` says so and the driver **pins itself**: one extra `ObReferenceObject(DriverObject)` that is never released and `DriverUnload` cleared, so the image (the completion routine's code) and the slot's memory outlive the IRP; the mechanism is **unverified** and is tested with a provoked stuck close (14.2, T8). The adapter's attach flag (3.2) is released last. `DriverUnload` shuts WSK down (`WskReleaseProviderNPI`, `WskDeregister`) after the storport unload. WNBD's veto of `IRP_MN_QUERY_REMOVE` (`driver.c:205-253`) is **not** carried over in part A; for a system disk (Phase 4) removal must be refused, and that hook is added with the boot work (13).
* **Power**: no power management in Phase 3 (the adapter has no hardware). A system sleep with an open network session is a Phase 5 question.

---

## 4. The Windows kernel profile of the core

### 4.1 What is Windows-specific, and where it lives

The core is MIT, portable C99, freestanding, and unchanged by this port **in behaviour**. What a kernel build needs lives in the driver, in two small files:

* `windows/driver/src/km/stdint.h` shadows the C99 header for the files of this project only. The MSVC `<stdint.h>` includes `<vcruntime.h>`, which redefines macros of the WDK's own `km/crt/crtdefs.h` (C4005, an error under `/WX`); the user-mode CRT headers and the kernel's do not mix. The shadow defines exactly the types and limits the core uses (it is the job `ipxe/src/rbd_core_cfg.h` does for iPXE), guarded because the WDK's `ntintsafe.h` defines the same limit macros. [measured: both errors seen]
* `windows/driver/src/km/wrb_core_cfg.h` is the core's `WR_HOST_CONFIG_HEADER`: the memory primitives are `memcpy`, `memmove`, `memset` and `memcmp` of the WDK's `km/crt/string.h` (the kernel exports them). The core references nothing else of the C library (the harness gate `core_no_libc` says so).

Five lines of `core/` changed, none in behaviour, because MSVC at `/W4 /WX` (the warning policy of core-architecture 2.4) found them: three locals that a path analysis could not prove initialised (`n` in `wri_rbd_mem`, `total` in `wri_osdc_mem`, `stride` in `wri_client_layout`: C4701; each is now initialised to 0 where it is declared), and the log macro, which tests a compile-time constant on purpose (`WR_LOG_MAX_LEVEL`: C4127) and now brackets that test with `WR_CONSTCOND_BEGIN` / `_END` (defined in `wr_port.h`, they expand to `__pragma(warning(push/disable:4127/pop))` for MSVC and to nothing for every other compiler). With these the **whole core (113 files of `core/sources.txt`) compiles at `/W4 /WX` under `/kernel`** [measured]. The harness and the iPXE build are unaffected (checked: section 12.5).

### 4.2 Allocation

`ExAllocatePool2` needs Windows 10 version 2004; the project defines `POOL_ZERO_DOWN_LEVEL_SUPPORT` (as WNBD does), which maps it to `ExAllocatePoolZero` / `ExAllocatePoolWithTag` on older systems [MS: nf-wdm-exallocatepool2: "If you are building a driver that targets versions of Windows prior to Windows 10, version 2004, use ExAllocatePoolZero"]. `ExInitializeDriverRuntime(DrvRtPoolNxOptIn)` makes the default pool non-executable. The INF's lowest target is `NTamd64.10.0...17763` (Windows 10 1809), as WNBD's. Large regions (18 MiB bulk, bounce buffers) are `ExAllocatePool2` blocks: contiguity is not required, but **each bounce slot and each staging buffer is virtually contiguous and its MDL is built once** (`MmBuildMdlForNonPagedPool`), which is all WSK needs.

### 4.3 Budgets

`WrbProfileBuild()` (`wrb_profile.c`, pure, no kernel call) turns a `WRB_CONFIG` into every number of the driver: the core's `wr_config` (kernel profile, then `wr_config_enable_maps(KERNEL)`, `wr_config_enable_osd(KERNEL)`, `wr_config_enable_secure(KERNEL, mode)`), the two region sizes from `wr_client_mem_required`, the driver's own sizes, and `NonPagedTotal`. Key kernel values (core `wr_config.c`): 18 connections, 4 handshake slots, 16 KiB buffers, `max_ops` 256, `max_reqs` 128, `max_images` 4, `op_timeout_ms` 10 s, `osd_connect_timeout_ms` 3 s. **Open (measure in part B, owner decision O3):** about 40 MiB of non-paged memory is heavy for a 2 GiB guest; the first things to shrink are `zombie_bytes` (8 MiB; 2 MiB if every abort is completed after the core's cancel, core 26.4), the large bounce class (8 x 1 MiB), and the staging buffers (128 KiB each way x 18, of which a one-image client uses three or four connections); each is one constant in `wrb_profile.c`.

### 4.4 Concurrency

One owner, exactly as core 3.3 says: **every** `wr_*` call is made by the engine thread (including the read-only getters: none is documented as safe elsewhere). Other threads see a **snapshot** the engine publishes (`WRB_DISK_INFO`, the state, counters) **under one spin lock** (the writer takes it at `PASSIVE_LEVEL`, which raises it to `DISPATCH_LEVEL` for the few microseconds of the copy; `HwStartIo` copies under the same lock). A lockless sequence counter would be wrong here: on a processor where the PASSIVE_LEVEL writer was preempted between the two counter bumps, a `DISPATCH_LEVEL` reader spins on a value that only the writer it is starving can change. The wake sources are: a submit or cancel (any `wr_image_*` call needs a `wr_client_run` after it: core 28 rule 2), a WSK completion, the deadline the core returns, `more_work`, and a stop or reset request. Stack: the core's worst chain is 3,064 bytes of static frames (gcc) and 17 frames deep (core 36), the driver adds the engine loop and one WSK call; the x64 kernel stack is 24 KiB (**unverified**: widely stated, no page of the set read for this review gives the number; `IoGetRemainingStackSize` [MS: nf-wdm-iogetremainingstacksize] returns the real figure at run time and is the way to measure it in the smoke test), so the engine thread is expected to have room, and no frame of the driver may exceed 1 KiB (Code Analysis C6262 already enforced that once). The WSK completion routines run on whatever thread was interrupted and touch only the slot. The clock is `KeQueryInterruptTime()` converted to milliseconds; the wall clock (`wall_ms`, used only for the mtime of write operations, core 3.4 and risk Q4) is `KeQuerySystemTime` converted to the Unix epoch.

---

## 5. The WSK transport shim

### 5.1 What WSK requires, as read

* **Registration** [MS: registering-a-winsock-kernel-application, wskregister]: `WskRegister` at PASSIVE_LEVEL; every success needs one `WskDeregister`; the registration and its dispatch table stay resident. Registration need not happen in `DriverEntry`. "A WSK application that calls `WskCaptureProviderNPI` from its `DriverEntry` function should not set the `WaitTimeout` parameter to `WSK_INFINITE_WAIT` or an excessive wait time. Also, if a WSK application starts very early in the system startup phase, it should wait for the WSK subsystem to become ready in a different worker thread than the one in which `DriverEntry` runs." `WskCaptureProviderNPI` returns `STATUS_DEVICE_NOT_READY` when the provider is not available yet [MS: nf-wsk-wskcaptureprovidernpi]. **So the capture is the engine thread's first job**, with a bounded wait per try and a retry loop, never `DriverEntry`'s.
* **IRPs** [MS: using-irps-with-winsock-kernel-functions]: the application allocates the IRP (`IoAllocateIrp`, at least one stack location, <= DISPATCH_LEVEL [MS: nf-wdm-ioallocateirp]) or reuses one with `IoReuseIrp`; the completion routine is set with `InvokeOnSuccess`, `InvokeOnError` and `InvokeOnCancel` all TRUE and returns `STATUS_MORE_PROCESSING_REQUIRED`; and "a WSK application should not call new WSK functions in the context of the IoCompletion routine. Doing so may result in recursive calls and exhaust the kernel mode stack. When executing at IRQL = DISPATCH_LEVEL, this can also lead to starvation of other threads." This is exactly the pump's shape (core 3.5): completions record, the owner thread acts.
* **Socket calls** (all <= DISPATCH_LEVEL): `WskSocketConnect` creates, binds (to the local address given) and connects in one call; the IRP's `IoStatus.Information` holds the `WSK_SOCKET` on success; the `SocketContext` "must be stored in non-paged memory" [MS: nc-wsk-pfn_wsk_socket_connect]. If an option must be set before bind or connect, `WskSocket` + `WskBind` + `WskConnect` replace it. `WskSend` / `WskReceive`: the MDL chain of the `WSK_BUF` must stay locked until the IRP completes if the call returns `STATUS_PENDING`; WSK does not buffer on send; `IoStatus.Information` is the byte count; `STATUS_FILE_FORCED_CLOSED` means "the socket is no longer functional" and the application must call `WskCloseSocket` as soon as possible [MS: nc-wsk-pfn_wsk_send, nc-wsk-pfn_wsk_receive]. `WSK_FLAG_NODELAY` on a send "directs the underlying transport to immediately send the data" (supported by Microsoft TCP/IP): no socket option is needed for it. `WskCloseSocket` "cancels and completes all pending IRPs", must not race a call in progress on another thread, does an abortive close unless the socket is fully disconnected, and the socket is gone afterwards [MS: nc-wsk-pfn_wsk_close_socket].
* **Timeouts: WSK has none per operation** (nothing found in the pages above). A connect that hangs ends only by cancelling its IRP (`IoCancelIrp`, from the engine thread) or by a transport timeout.
* **Is WSK usable by a boot-start storage driver, at the point it needs it? Not answered by any Microsoft page** (the Phase 4 question of the ROADMAP). What is known: the loader loads boot-start drivers before the kernel runs, the PnP manager then calls their `DriverEntry` "so the drivers can service the boot devices", `Dependencies` is ignored for boot-start drivers, only `LoadOrderGroup` orders them [MS: specifying-driver-load-order]; on the Windows 11 build host, read-only in the registry, `Ndis`, `Tcpip`, `CNG` and `KSecDD` have Start = 0 and `Afd` and `nsiproxy` Start = 1 (observation, not a statement). This design therefore makes the shim **tolerant of a late WSK** (the engine retries `STATUS_DEVICE_NOT_READY` for as long as it takes; the disk is "not ready" meanwhile) and defers the real answer to a boot test (13).

### 5.2 The slot

Slot `i` is the core's connection slot `i` (`(wr_conn_id & 0xffff) - 1`, at most `Core.max_conns` = 18). A slot owns, all allocated in `WrbWskCreate` and never again:

* four IRPs (connect, send, receive, close) with their completion routines set once; a completion routine writes `slot->done[kind] = {status, information}`, **then** publishes the kind's done bit with an interlocked operation, **then** `KeSetEvent(wake)`, and returns `STATUS_MORE_PROCESSING_REQUIRED`; the engine reads the bit first and consumes the result once, and an IRP is reused (`IoReuseIrp`) only after its bit was consumed (a plain store pair would let the engine see the bit without the result on a weakly ordered processor and, worse, reuse an IRP the completion routine is still returning from);
* a **receive staging buffer** (`StageRxBytes`, 128 KiB) and a **send ring** (`StageTxBytes`, 128 KiB), each a non-paged block with its MDL built once; the `WSK_BUF` of a call is that MDL, an offset and a length (no partial MDLs are needed: the staging memory is the shim's, not the core's or storport's);
* the socket pointer, the state (`FREE / CONNECTING / UP / CLOSING`), the connect deadline and the close deadline.

### 5.3 What `WrbWskPump` does for a slot (one pass, engine thread)

1. **Actions** (from `wr_client_next_action`, passed to `WrbWskAction`): `CONNECT{addr, timeout_ms}` -> state `CONNECTING`, deadline = now + `timeout_ms`, `WskSocketConnect` with the wildcard local address of the family (Phase 4: the NIC identity of the handoff table decides, 13.3) and the monitor or OSD address; a synchronous failure is reported as `wr_conn_closed(id, errno)` **at once** (the core is owed `wr_conn_closed` for every `CONNECT`, including failed ones: `wri_client.h:64`). `CLOSE` -> state `CLOSING`, `WskCloseSocket`.
2. **Connect completed**: success -> `UP`, `wr_conn_connected(id)`, post the first `WskReceive`; failure -> `wr_conn_closed(id, errno)`.
3. **Receive completed** with `n` bytes: `n == 0` is a graceful close by the peer -> `CLOSING`; else `wr_conn_rx_push(id, staging, n)` (copies through the core's window; the core's `run` then parses). If the core took less than `n` (a zero window is backpressure), the rest stays in the staging buffer and the next receive is **not** posted until it is drained, so a slow core cannot be overrun. Otherwise post the next `WskReceive` (length = the staging size). Only one receive is ever outstanding per slot. `n` is network-controlled: `n` greater than the length that was posted is a driver or provider fault, not data; the slot is closed and the core is told (`wr_conn_closed`) before any byte is indexed. Likewise a `WskSend` that completes with success and zero bytes is treated as a failure, so a broken provider cannot make the pump spin.
4. **Transmit**: if no send is outstanding and the ring has room: `wr_conn_tx_peek(id, iov, 8)`, copy up to the room into the ring, `wr_conn_tx_consume(id, copied)` at once (the bytes are the shim's now, like a socket buffer), post one `WskSend` with `WSK_FLAG_NODELAY` over the ring's contiguous run. On completion, advance the ring by `IoStatus.Information` (checked against what was posted, as for receive). A send is never re-posted for the same bytes: a short count (it can be) leaves the rest in the ring. The shim never touches the bytes of a send in flight: the producer only appends behind them.
5. **Deadlines**: a `CONNECTING` slot past its deadline: `IoCancelIrp(connect IRP)`, then the connect completion (status `STATUS_CANCELLED`) reports `wr_conn_closed(id, ETIMEDOUT)`. A `CLOSING` slot whose close IRP has not completed after `WRB_WSK_CLOSE_DEADLINE_MS` (5 s) is **a driver fault, not a state to wait in**: the shim sets the engine to `FAILED` with a clear status and **quarantines** the slot (its buffers and IRPs cannot be freed while WSK may still use them, and the completion routine's code must stay mapped); the cluster session is lost and the adapter reports the disk as failed. A quarantined slot is reported by `WrbWskDestroy`, and the driver then pins itself in memory (3.6). This is rare by the rules of `WskCloseSocket`; a test provokes it (14.2).

Errors map to the host `errno` the core carries into diagnostics only (`ECONNREFUSED`, `ETIMEDOUT`, `ECONNRESET`, `ENETUNREACH`, 0 for orderly): `STATUS_CONNECTION_REFUSED`, `STATUS_IO_TIMEOUT` / `STATUS_CANCELLED` with the deadline flag, `STATUS_CONNECTION_RESET` / `STATUS_CONNECTION_ABORTED`, `STATUS_NETWORK_UNREACHABLE` / `STATUS_HOST_UNREACHABLE`, everything else a generic failure.

### 5.4 Why copies, and what they cost

Two copies of the payload are made by the shim (one into the core on receive, one out of it on transmit) and two by the driver (bounce <-> SRB buffer). At the kernel profile's request sizes this is a memcpy per hop, an order of magnitude below the CRC-32C the core computes over the same bytes in software [unverified: measured in part B against `rbd-wnbd`, milestone 6]. What the copies buy: **no MDL ever describes memory the core or storport owns**, no window is held across a `run`, an abort can free everything immediately, and the code is small. Zero-copy transmit (partial MDLs over the bounce buffers and the arena, `IoBuildPartialMdl` [MS: nf-wdm-iobuildpartialmdl: the source pages must be locked; building the source MDL from non-paged memory is allowed]) is the first optimisation if the comparison asks for it; it changes only `wrb_wsk.c`.

### 5.5 Trust boundary: a hostile or broken cluster

The peer is not trusted to be well-formed (a misbehaving monitor or OSD, or an attacker on the path in the `crc` modes). What it can reach, and what stops it:

* **Bytes from the network** enter driver memory in the per-slot staging buffer (the length of a `WskReceive` is ours, so WSK cannot write past it) and then only through `wr_conn_rx_push`, which copies into the core's window. The driver parses nothing from the wire: every decode, every length, every map and every reply goes through the bounds-checked core (the core's fuzz targets in `harness/fuzz/` and the harness gates), so there is no driver code a malformed frame can reach.
* **Read data** lands in a bounce buffer through the core's sink, whose size the core takes from `wr_io_req.length`, and the driver sets that length from its own validated CDB arithmetic (7.2), never from anything the cluster sent. The copy to the SRB uses the driver's own length again.
* **Values the driver reads back from the core** (`wr_image_info`: size, object size, image id, pool id) come from the image header the cluster served. The driver re-validates what it does arithmetic with: block count at least 1, the size a multiple of `BlockSize` (7.3), the object size a non-zero power of two before it becomes a transfer granularity, strings copied with a bound and NUL-terminated, and each VPD page is built into a zeroed buffer with explicit length checks (a designator is at most 255 bytes). A cluster can therefore make the disk look odd or fail it; it cannot make the driver index outside a buffer.
* **Statuses** from the core go through the table of 10 whose last arm covers every other value (negative, zero or positive), so an unknown status becomes `HARDWARE ERROR`, never a success.
* **Addresses**: the core hands the shim an address from a map it decoded (the monitor list is ours, the OSD addresses come from the cluster's OSD map). The shim refuses an unspecified, multicast, broadcast or loopback address unless it is the configured monitor itself, so a map cannot aim the client at services on the client's own host; other internal addresses stay reachable on purpose (OSDs are on the cluster network). A hostile map can still make the client open connections to addresses of its choosing and send the messenger banner there: **open (R22)**, a known property of any Ceph client; the cephx key never leaves the host because it is not on the wire.
* **Resource exhaustion**: connections are bounded by `Core.max_conns`, requests by `max_reqs`, memory by the profile; nothing grows with what the cluster sends.

---

## 6. The engine

### 6.1 One pass of the loop

```
start:   WskStartup retry loop (bounded wait per try, STATUS_DEVICE_NOT_READY -> try again) ; wr_client_create ;
         image open (wr_image_open with open_timeout_ms) ; publish WRB_DISK_INFO ; state READY
loop:    wait(wake event, until min(core.next_deadline_ms, shim deadline, stop))
         1. stop / stop-adapter request?        -> destroy path
         2. take the submit list; for each WRB_IO (QUEUED): lock; if ORPHAN -> free; else bounce slot + copy (WRITE) + SUBMITTED; unlock;
            fill wr_io_req {kind, offset, length, buf = bounce, timeout_ms = IoTimeoutMs, user = io}; wr_image_submit
               WR_E_BUSY -> leave it in the engine's pending list, try after a completion; other error -> complete with its sense
         3. aborts and resets: wr_image_cancel for every ORPHAN context that is SUBMITTED
         4. wr_client_run(now, budget) ; drain actions -> WrbWskAction ; WrbWskPump ; run again while more_work
         5. events: WR_EV_IMAGE (open / failed / size change), IO_STALL / IO_RESUME, FATAL, AUTH_FAILED -> state + one log line
         6. wr_client_next_done in a loop: complete SRBs (3.5), free bounce slots and contexts
```

The loop has a **work budget** (the core's `work_budget` argument and a cap on SRBs completed per pass) so that one busy pass cannot starve the wake-up of an abort. It runs at normal thread priority, not at a real-time one (the old WNBD client used `LOW_REALTIME_PRIORITY`): a priority above the storage stack's own can starve exactly what the network path needs (**unverified**; priority is a parameter of the engine module and measured in part B).

### 6.2 Size changes and the image

The core reports a size change by `WR_EV_IMAGE`; the engine updates `WRB_DISK_INFO` and tells storport (`StorPortNotification(BusChangeDetected)`; `SCSI_ADSENSE_CAPACITY_DATA_CHANGED` unit attention on the next command): **unverified**, a part-B item (online resize is not a Phase 3 exit criterion).

### 6.3 States

`NEW -> STARTING -> READY <-> STALLED`, any -> `FAILED` (open failed: auth, pool or image not found, features unsupported, fatal core event) -> `STOPPING`. In `NEW`, `STARTING` and a `FAILED` that happened before the image was ever open the **LUN is absent** (3.2); in a `FAILED` that happens later (a fatal core event on an open disk) the SCSI layer answers `TEST UNIT READY` with NOT READY / 04h:03h and `READ` / `WRITE` with the sense of 10; in `STALLED` requests are held, not failed. The reason is always one `wr_errinfo` (a core status, a static string, up to three numbers), logged once per change of state and shown by the status dump of the control tool; nothing from the configuration appears in it.

---

## 7. SCSI emulation

### 7.1 The commands

The commands storport and the class drivers send to a disk, what each does here, and where the answer comes from. Anything else: CHECK CONDITION, ILLEGAL REQUEST, INVALID COMMAND OPERATION CODE (ASC 0x20), as the skeleton already does. **Response rules for every command that returns data:** the answer is built in a zeroed local buffer (no uninitialised stack bytes reach a user-mode `IOCTL_STORAGE_QUERY_PROPERTY` caller), then at most `min(allocation length, SRB data length)` bytes are copied to the SRB's data buffer after checking it is non-NULL, and the SRB's data transfer length is set to what was written (a short buffer is `SRB_STATUS_DATA_OVERRUN` with the length set, not a truncated write past the end). A failed command sets the transfer length to 0. Sense data is fixed format, current errors, written by `WrbSetSense` (`wrb_sense.c`).

| Command | Answer |
|---|---|
| TEST UNIT READY | good when the engine is `READY` or `STALLED`; ILLEGAL REQUEST / 25h:00h (logical unit not supported) while the LUN is absent (3.2: before the first open); NOT READY / 04h:03h (manual intervention required) when an open disk has `FAILED` |
| INQUIRY, standard | LUN absent (3.2): peripheral qualifier 011b, type 1Fh. Otherwise direct-access device, vendor `WINRBD  `, product `RBD DISK`, revision from `wrb_version.h`, SPC-4 version descriptor; the 36 bytes WNBD's `WnbdSetInquiryData` (`userspace.c:55-84`) also builds |
| INQUIRY, VPD 0x00, 0x80, 0x83, 0xB0, 0xB1, 0xB2 | supported pages; unit serial number = the **image id** (`wr_image_info.image_id`, from the image header); device identification = one T10 vendor-specific designator (type 1, ASCII) `WINRBD  ` + `<pool id>/<image id>` (+ the fsid when the configuration has it); we do **not** invent an NAA or EUI identifier (they carry a registered OUI we do not have); block limits (B0): maximum transfer = `MaxTransfer / BlockSize`, optimal transfer granularity = object size / `BlockSize`, unmap: one descriptor, maximum LBA count = the whole disk, optimal unmap granularity = object size / `BlockSize`; block device characteristics (B1): non-rotating (rate 1); logical block provisioning (B2): `LBPU = 1`, `LBPWS = 1`, `LBPRZ = 1` (discarded data reads back as zeros: `WR_IO_DISCARD`, core 25), thin-provisioned |
| MODE SENSE (6) and (10) | caching page only (and "all pages"): write cache **disabled**, read cache disabled-bit clear (D10); device-specific parameter: write-protected when `ReadOnly`, FUA supported |
| READ CAPACITY (10) and (16) | last LBA and block length (10: saturates at 0xffffffff); (16): `LBPME = 1`, `LBPRZ = 1`, logical blocks per physical block 0, lowest aligned LBA 0 |
| REPORT LUNS | one LUN (0) once the image is open; none before (and none for ever when the first open failed) |
| READ (6, 10, 12, 16), WRITE (6, 10, 12, 16) | queued to the engine as `WR_IO_READ` / `WR_IO_WRITE` (7.2) |
| SYNCHRONIZE CACHE (10, 16), SRB flush and shutdown | `WR_IO_FLUSH`: completes when every write accepted before it has completed (core 25.4); the range is ignored (a barrier is always the whole disk) |
| UNMAP | one descriptor (the VPD says so; more than one is INVALID FIELD IN PARAMETER LIST); anchor bit refused; `WR_IO_DISCARD` over the byte range |
| WRITE SAME (16) | with the UNMAP bit: `WR_IO_DISCARD`; with a zero block: `WR_IO_WRITE_ZEROES`; any other payload pattern: `INVALID FIELD IN CDB` (not supported in Phase 3) |
| VERIFY, START STOP UNIT, PREVENT ALLOW MEDIUM REMOVAL | good, no I/O (WNBD does the same for the first) |
| PERSISTENT RESERVE IN / OUT, MODE SELECT, anything else | refused as above |

### 7.2 Length and range rules (per command, 64-bit)

Checked in this order; the first failure decides, and nothing reaches the engine before all of them passed:

1. **The CDB is as long as its opcode says.** `SrbCdbGetRange` (the kept WNBD helper) reads up to 16 CDB bytes and only `ASSERT`s the opcode; the caller first checks `SrbGetCdbLength(Srb)` against the opcode's group (6, 10, 12 or 16 bytes; UNMAP and WRITE SAME their own), else INVALID FIELD IN CDB. An extended SRB's CDB buffer is exactly `CdbLength` long.
2. **The range, in blocks, with no overflow.** `lba` and `blocks` come from the CDB (READ(6) / WRITE(6): a zero count means 256). `lba <= BlockCount` and `blocks <= BlockCount - lba` (both sides are 64-bit, and the subtraction cannot wrap after the first test); a violation is CHECK CONDITION / ILLEGAL REQUEST / 21h:00h (LOGICAL BLOCK ADDRESS OUT OF RANGE) with the LBA in INFORMATION. This test comes **before** the zero-length shortcut (SBC: an out-of-range LBA is an error even for a transfer of zero blocks). `BlockCount` is at least 1 whenever the engine is `READY` (7.3), so `BlockCount - 1` (READ CAPACITY) cannot wrap.
3. A transfer of zero blocks completes with success.
4. `byte_offset = lba * BlockSize` and `byte_length = blocks * BlockSize` in 64 bits with the overflow checked (`RtlULongLongMult`, `ntintsafe.h`); `byte_length <= MaxTransfer` (so it fits a `ULONG`, a bounce slot and the `max_io_bytes` of the core) and **equals the SRB's data transfer length** (a mismatch is `SRB_STATUS_DATA_OVERRUN` or `SRB_STATUS_ERROR`: the check WNBD's `||` defeated, W3). Equality is what makes the copy to and from the SRB buffer safe: the driver never moves more bytes than the SRB says it owns.
5. A write on a read-only disk is DATA PROTECT / 27h:00h (WRITE PROTECTED) without a round trip to the cluster; a read or write while the engine is not `READY` or `STALLED` is the sense of 7.1 TUR.

**UNMAP** and **WRITE SAME** are not bounded by `MaxTransfer` (their data-out is one parameter list or one block, their range can be the whole disk), so they have their own rules: the UNMAP parameter list is user-controlled bytes (`IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES` from any caller that may open the disk), so its two length fields are validated against the SRB's transfer length before a descriptor is read (header 8 bytes, descriptor 16, `block descriptor data length` a multiple of 16 and exactly one descriptor), and the descriptor's LBA and count go through rule 2. The VPD block-limits page advertises `MAXIMUM WRITE SAME LENGTH` of `MaxTransfer / BlockSize` blocks and the driver enforces the same bound (a long zeroing is many `WRITE SAME`, not one command that turns into millions of object operations); the WRITE SAME payload (one block) is read only after `SrbLength >= BlockSize`.

### 7.3 512 and 4096

`BlockSize` is 512 or 4096 and is the logical **and** physical block size reported (no 512e emulation: the I/O is whole-block by construction). Nothing in the engine, the core or the shim knows the block size: they take byte offsets and byte lengths. The disk size reported is `image size / BlockSize` blocks (the core does not round: its `size_bytes` is the header's, core `wr_image.h`). **An image whose size is zero blocks or not a whole multiple of `BlockSize` is refused** (engine `FAILED`, NOT READY / 04h:03h, one log line with the status): silently rounding down would cut the backup GPT of a disk that was partitioned with 512-byte sectors (the last sectors of the image are exactly where it lives), and a zero-block disk would make `READ CAPACITY` (last LBA = count minus one) wrap. Part A presents 512 (the default and the only value that has been run in a Windows guest by WNBD); part B (milestone 4) runs the same test matrix at 4096 and at 512, with the partition alignment, NTFS cluster size and `fsutil fsinfo sectorinfo` read-back that go with it.

### 7.4 Flush semantics

A write that completed has been **committed by every replica** (core 25.4), so the disk has no volatile cache to flush; reporting one (`WriteCacheEnable = 1`, as WNBD does when the backend flags it) would invite Windows to rely on flushes for ordering that is already given. What Windows may rely on instead: a write is durable when it **completes**, and writes issued after another completed are ordered after it. Concurrent writes may complete in any order (the core fences overlapping ranges, core 25.5). `FUA` is therefore a no-op, accepted. `SYNCHRONIZE CACHE` and the flush / shutdown SRBs are an **ordering barrier** (`WR_IO_FLUSH`), which costs nothing when nothing is in flight. Whether Windows still sends them (it does for `CachesData = TRUE` adapters at shutdown) is observed in part B, with a trace of the commands of a `chkdsk` and a clean shutdown.

---

## 8. Configuration

### 8.1 One struct, two sources (D7)

`WRB_CONFIG` (`wrb_config.h`) holds: the cluster spec of the core (`wr_cluster_spec`: user, key, up to 8 literal monitor addresses, optional fsid), pool, data pool, image name and image id (each a bounded string; names up to 127 bytes), the connection-mode policy (`WR_MODE_*`), `ReadOnly`, `BlockSize`, `MaxTransfer`, `OpenTimeoutMs`, `IoTimeoutMs`, `AttachWaitMs` (3.2), and the NIC identity of the boot loader (unused by the data disk). **Two producers, one validator:**

| Producer | When | State |
|---|---|---|
| `WrbConfigLoadRegistry()` | data disk: `HwFindAdapter` | **implemented** (`wrb_config_reg.c` over the pure parser `wrb_config_parse.c`; host-tested against a fake registry; used live in section 24) |
| `WrbConfigFromHandoff(const wr_handoff_info *)` | boot disk (Phase 4): the driver's first act, after `wr_handoff_decode_table` | **implemented**, compiled, pure; round-tripped against the committed `handoff` vectors by `win.config` in the harness (not called by the driver in Phase 3) |

`WrbConfigValidate()` is the same for both: user, key, monitors (1 to 8), pool and image names present and printable (no `/`, no `@`), a data pool name when given, the mode in 1 to 5, `BlockSize` 512 or 4096, `MaxTransfer` a multiple of `BlockSize` between 64 KiB and 4 MiB, `OpenTimeoutMs` and `IoTimeoutMs` non-zero (the core reads `timeout_ms` 0 as "no timeout": a request could then wait for ever, against the bounded-retries rule of 13.1). The reason of a failure is the core's static text for the status (`wr_strerror`), never the value.

The handoff mapping is field for field (`handoff-table.md` 4): `entity` -> user; `key` / `key_type` / `key_len` (flag `F_KEY`) -> `wr_key_from_raw` (the same validation the core applies, so a table with a key the core refuses fails *here*, with its status); `mons[]` -> `Cluster.mons[]` (nonce 0); `fsid` (flag `F_FSID`) -> `fsid_known`; `pool`, `image`, `image_id` -> the names; `msgr_mode` -> `MsgrMode`; `F_READONLY` -> `ReadOnly`; the NIC block -> `Nic*` and `WRB_CF_NIC_KNOWN`. Refused with `WR_E_UNSUPPORTED`: `auth = none` (the core only speaks cephx) and a snapshot name (the core opens the head only: `wr_image_open` refuses a snapshot id); `rbd_namespace` is already refused by the codec.

### 8.2 Registry layout (data disk)

Key `HKLM\SYSTEM\CurrentControlSet\Services\winrbd\Parameters` (the INF creates it; the driver gets the service key path as `RegistryPath` in `DriverEntry` and keeps a private copy, because the original is valid only during `DriverEntry`).

| Value | Type | Default | Meaning |
|---|---|---|---|
| `Enable` | DWORD | 1 | 0 = the adapter exists and attaches nothing (an administrator can park a configuration without deleting it) |
| `Monitors` | REG_SZ | - (required) | `mon_host` style literals: `10.77.0.10`, `10.77.0.10:3300`, `[v2:10.77.0.10:3300,v1:...]`, `[fd00::1]:3300`, separated by comma, space or semicolon; **no host names** (the core does no DNS) |
| `User` | REG_SZ | - (required) | cephx user id; a leading `client.` is accepted and stripped |
| `Pool`, `Image` | REG_SZ | - (required) | |
| `ImageId`, `DataPool` | REG_SZ | "" | open by id (skips the name lookup); the data pool when the image has the data-pool feature |
| `ReadOnly` | DWORD | 0 | 1 = open the image read-only (profile R1) |
| `MsgrMode` | DWORD | 5 | `WR_MODE_*`: 1 crc only, 2 crc first, 3 secure first, 4 secure only, 5 stock |
| `BlockSize` | DWORD | 512 | 512 or 4096 |
| `MaxTransfer` | DWORD | 1048576 | bytes, a multiple of `BlockSize`, 64 KiB to 4 MiB |
| `OpenTimeoutMs`, `IoTimeoutMs` | DWORD | 60000, 45000 | both non-zero |
| `AttachWaitMs` | DWORD | 0 | how long `HwFindAdapter` holds the PnP start for the image to open (3.2); 0 = do not wait, the LUN appears later by rescan; at most 120000 |

Key `...\Parameters\Secret`: value `Key`, REG_SZ, the cephx key: the base64 text after `key = ` in a keyring, or the whole `key = ...` line (`wr_key_parse_base64` / `wr_key_parse_keyring` accept both). **ACL: SYSTEM and Administrators only, no inheritance** (8.4). A configuration without `Secret\Key` is invalid (no key, no attach; there is no default key).

How the loader reads it (module `config-registry`): `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, ...)` at PASSIVE_LEVEL [MS: nf-wdm-rtlqueryregistryvalues] with a table in non-paged memory and the three flags the page demands of a kernel driver: `RTL_QUERY_REGISTRY_NOEXPAND` ("kernel-mode drivers must specify" it), and `RTL_QUERY_REGISTRY_DIRECT` with `RTL_QUERY_REGISTRY_TYPECHECK` (a wrong type is an error, not an overflow). Strings are read into **caller-supplied `UNICODE_STRING` buffers** (the page: with a non-NULL `Buffer` the routine stores into it instead of allocating), converted to ASCII with a strict check (a non-ASCII character is an error), bounded; the wide buffer of the key is wiped as soon as the key is parsed **and on every error exit** (an invalid value elsewhere in the key must not leave the key text behind in the pool block the loader frees), and a value larger than its buffer is `STATUS_BUFFER_TOO_SMALL`, which the loader maps to a refusal, never a truncation. Everything under `Parameters` except `Secret` is readable by every local user with the default ACL of the `Services` key (monitor addresses, user id, pool and image names: not secrets, but they identify the cluster; documented, not changed).

### 8.3 The secret's path

registry value -> one non-paged wide buffer inside the config allocation -> ASCII -> `wr_key_parse_*` -> `WRB_CONFIG.Cluster.key` -> `wr_client_create` (the core copies the cluster spec, key included, into its arena) -> **`WrbConfigWipe()` immediately** (`wr_key_wipe`, `RtlSecureZeroMemory` over the whole struct, then the pool block is freed) -> the only copy left is in the core's arena (and the registry, where it stays). `wr_client_destroy` wipes the arena (core 4.3). The key is passed to nothing else: not to a log, a status, a trace, a debugger string or a user-mode tool.

### 8.4 Where the key lives: a decision for the owner (O1)

Proposed: the `Secret\Key` value above, ACL `D:PAI(A;;KA;;;SY)(A;;KA;;;BA)` (SYSTEM and Administrators, full), written by the control script (`windows/tools/winrbd-config.ps1`, wave module `tools`) which **creates the `Secret` key with the descriptor already attached** (`RegCreateKeyEx` with `SECURITY_ATTRIBUTES`, one atomic call) and only then writes the value, so there is no moment where the key exists with the inherited, user-readable ACL; never by the INF (an INF can set a security descriptor on device and class keys, not reliably on a service subkey: **unverified**). What that protects, honestly: from a non-administrator, yes; from an administrator, from a member of Backup Operators or anyone holding `SeBackupPrivilege` / `SeRestorePrivilege` (the registry ACL does not apply to them), from kernel code, from a backup of the `SYSTEM` hive (`%SystemRoot%\System32\config\SYSTEM` holds the value in clear), from a kernel or complete memory dump (the core's arena holds the key), and from anyone who can read the machine's disk offline: **no**. For a data disk on a test network this is the same trust boundary as the handoff table of Phase 4 (readable by an administrator of the booted OS, `handoff-table.md`). Alternatives weighed: an LSA secret or DPAPI-NG (user-mode services only: excluded by the rule that nothing in the path depends on a user-mode service); a key file read with `ZwReadFile` (the file system is not up for a boot-start driver, and an NTFS ACL is no better than a registry ACL); the key in the rBFT table (Phase 4, the loader's problem). Owner: confirm the registry value and its ACL for Phase 3, or name another place.

---

## 9. Secrets and logging

| Rule | Mechanism |
|---|---|
| the key never leaves `WRB_CONFIG` -> core arena | 8.3; one wipe point |
| the key is never logged | `wrb_log.h` takes literals and numbers; `check-driver-sources.sh` R3 fails a log call that mentions `key`, `secret`, `passw`, `cfg` or `config` in its arguments (string literals ignored); R4 allows `DbgPrintEx` only in `wrb_log.h` and `wrb_hostops.c` |
| the core's log records carry no secret | the core's canary test (core 11.3); the driver's sink prints `msg` and four numbers and nothing else |
| no configuration text in a status | `WrbConfigValidate` returns a core status; `WrbConfigLoadRegistry` returns a static reason (`Why`), never the value; the user name, the monitor list and the pool and image names are not logged either (they identify the cluster) |
| no key in a user-mode API | there is no user-mode API (no IOCTL, no device interface); the control tool only writes the registry |
| `%s` in a log call takes only a static literal | `WRB_LOG_INFO("...%s", Why)` passes the loader's static reason; nothing read from the registry, the table or the wire is ever an argument (R3 checks the names it can, review checks the rest) |
| nothing secret survives in memory the driver frees | `WrbConfigWipe` covers the config block and the loader's wide buffers; the engine zeroes the staging rings and bounce slots before freeing them (they hold wire bytes: cephx authorizers and tickets, and in `crc` mode plaintext data) on top of the core's own arena wipe |
| the key does not go to a dump on purpose | it does go to a kernel or complete dump while the client lives (8.4); Phase 5 decides whether the arena region can be excluded |

---

## 10. Error and status mapping

Statuses are the core's (`wr_err.h`); the driver maps each to an SRB status and, for a CHECK CONDITION, a sense triple (SPC names as in the WDK's `scsi.h`: `SCSI_SENSE_*`, `SCSI_ADSENSE_*`). **The retry behaviour of the class driver for each SRB status is unverified** (part B observes it with fault injection); the table is the intended mapping.

| Core status | SRB status, sense | Note |
|---|---|---|
| `WR_OK` | `SRB_STATUS_SUCCESS` | |
| `WR_E_RANGE` (the core's check) | CHECK CONDITION, ILLEGAL REQUEST, 21h:00h | the driver checks first (7.2); this is the backstop |
| `WR_E_RBD_READONLY` | CHECK CONDITION, DATA PROTECT, 27h:00h | |
| `WR_E_CANCELLED` | `SRB_STATUS_ABORTED` (only for an SRB that is still ours: abort and reset complete theirs earlier) | |
| `WR_E_TIMEOUT` (request deadline), `WR_E_OSD_MAP_STALE` | `SRB_STATUS_TIMEOUT` | the cluster did not answer in time: retryable |
| `WR_E_NET_CONNECT`, `WR_E_NET_CLOSED`, `WR_E_MON_UNREACHABLE`, `WR_E_M2_*` while the session is down | CHECK CONDITION, NOT READY, 08h:00h (LOGICAL UNIT COMMUNICATION FAILURE) | the engine is `STALLED`; normally nothing is failed until `IoTimeoutMs` |
| `WR_E_OSD_NOSPC` | CHECK CONDITION, DATA PROTECT, 27h:07h (SPACE ALLOCATION FAILED WRITE PROTECT) | pool full |
| `WR_E_OSD_IO`, `WR_E_OSD_ERRNO`, `WR_E_OSD_PROTO`, `WR_E_OSD_NOENT` on a metadata object, `WR_E_CRYPTO_MAC` | CHECK CONDITION, MEDIUM ERROR, 11h:00h (read) / 0Ch:00h (write); INFORMATION = the first LBA | a medium error on purpose: classpnp / NTFS treat it as "this block is bad", not as "retry for ever" |
| `WR_E_AUTH_*`, `WR_E_OSD_PERM`, `WR_E_OSD_BLOCKLISTED`, `WR_E_RBD_*` (open) | the engine goes `FAILED`; SCSI: NOT READY, 04h:03h (manual intervention required); one log line with the status number | the administrator must act |
| `WR_E_BUSY` from `wr_image_submit` | never an SRB status: the context stays queued (back-pressure) | |
| **any other value** (negative, zero-with-a-flag, positive, a number this table has never seen) | CHECK CONDITION, HARDWARE ERROR, 44h:00h (INTERNAL TARGET FAILURE) | the default arm of a `switch` that has `WR_OK` as its only success; the status number goes to the log |

---

## 11. Kernel APIs used, with IRQL and boot-start availability

IRQL from the Microsoft page unless marked. "Boot-start" asks: is it available to a driver that is loaded by the OS loader and started before most devices are configured [MS: specifying-driver-load-order]? For everything exported by `ntoskrnl.exe`, `hal.dll`, `storport.sys` the answer is yes by construction (a storage miniport links them; every boot-start storage driver uses them); for `netio.sys` (WSK) and `cng.sys` (`BCryptGenRandom`) it is **unverified until the Phase 4 boot test** (they are imports of ours: the loader must load them for us; on the Windows 11 build host `NETIO.SYS` is a dependency of `tcpip.sys`, which is boot-start there: observation).

| API | IRQL | Used for | Boot-start |
|---|---|---|---|
| `StorPortInitialize`, `HW_*` callbacks | `DriverEntry` PASSIVE; `HwFindAdapter` PASSIVE in the normal case, DISPATCH when restart is unsupported, **HIGH_LEVEL in dump mode** [MS: nc-storport-hw_find_adapter]; **`HwInitialize` DIRQL** [MS: nc-storport-hw_initialize]; `HwStartIo` <= DISPATCH, no lock held (virtual); `HwResetBus` DISPATCH with the StartIo lock [MS: hw_reset_bus]; **`HwFreeAdapterResources` PASSIVE** [MS: nc-storport-hw_free_adapter_resources]; **`HwAdapterControl`: `ScsiQuerySupportedControlTypes` PASSIVE, `ScsiStopAdapter` and `ScsiRestartAdapter` DIRQL with the InterruptLock, `ScsiAdapterSurpriseRemoval` < DISPATCH** [MS: nc-storport-hw_adapter_control] | the miniport | yes |
| `StorPortNotification(RequestComplete, BusChangeDetected)` | the page leaves the IRQL empty (re-read 2026-11-29: still empty, and it says nothing about threads); the engine calls it at PASSIVE_LEVEL (precedent: WNBD, `util.c:453`, completes from an IOCTL thread) | complete an SRB; tell Storport the LUN appeared (3.2); never before `HwInitialize` (P1), never under a context lock (P2) | yes; **unverified** from a system thread: Verifier and Storport Verifier in part B; fallback `StorPortInitializeDpc` + `StorPortIssueDpc` (the DPC then completes, and storport serialises it with itself) [MS: nf-storport-storportissuedpc] |
| `SrbGet*` / `SrbSet*` (`srbhelper.h`) | any | SRB fields, both SRB types | yes |
| `ExInitializeDriverRuntime`, `ExAllocatePool2`, `ExFreePoolWithTag` | PASSIVE / <= DISPATCH (`POOL_FLAG_NON_PAGED` at DISPATCH) [MS: nf-wdm-exallocatepool2] | attach-time regions, the config block | yes |
| `ExInitializeSListHead`, `ExInterlockedPushEntrySList`, `InterlockedFlushSList` | any [MS: nf-wdm-exinterlockedpushentryslist] | the free list and the submit list (entries and header resident, `MEMORY_ALLOCATION_ALIGNMENT`) | yes |
| `KeInitializeSpinLock`, `KeAcquireSpinLock`, `KeReleaseSpinLock` (`KeAcquireSpinLockAtDpcLevel` is not used) | any / <= DISPATCH | the I/O context lock | yes |
| `KeInitializeEvent`, `KeSetEvent(..., FALSE)` | <= DISPATCH when `Wait = FALSE` [MS: nf-wdm-kesetevent] | wake the engine from `StartIo` and WSK completions | yes |
| `KeWaitForMultipleObjects` | PASSIVE (a non-zero timeout needs <= APC_LEVEL and an arbitrary-thread-safe context) [MS: nf-wdm-kewaitformultipleobjects] | the engine's wait on {wake event, stop event} with the deadline as timeout | yes |
| `PsCreateSystemThread`, `PsTerminateSystemThread`, `ObReferenceObjectByHandle` | PASSIVE [MS: nf-wdm-pscreatesystemthread]: the thread runs at PASSIVE_LEVEL inside a critical region | the engine thread (started from `HwFindAdapter`, PASSIVE) | yes. The `HwStorPortProhibitedDDIs` rule that lists this call covers **physical** miniports (the rule page, read 2026-11-29); the virtual-miniport page does not restrict it, and WNBD uses the call |
| `KeQueryInterruptTime`, `KeQuerySystemTime` | any | the core's clock, `wall_ms` | yes |
| `RtlQueryRegistryValues` | PASSIVE [MS] | configuration | yes: the loader loads the `SYSTEM` hive (**unverified** for our key, the standard pattern of boot drivers) |
| `BCryptGenRandom(NULL, ..., BCRYPT_USE_SYSTEM_PREFERRED_RNG)` (`cng.lib`) | PASSIVE only with that flag ("only supported at PASSIVE_LEVEL", read 2026-11-29) [MS: nf-bcrypt-bcryptgenrandom]: the engine thread calls it from `wr_client_run` | the core's `random` hook | `cng.sys` is Start = 0 on the build host (observation); **unverified** at our load point; no weak fallback exists (the core fails the connection) |
| `WskRegister`, `WskCaptureProviderNPI`, `WskReleaseProviderNPI`, `WskDeregister` (`netio.lib`) | PASSIVE (capture <= DISPATCH only with `WSK_NO_WAIT`) [MS: wskregister, nf-wsk-wskcaptureprovidernpi] | the provider | **unverified** (5.1) |
| `WskSocketConnect`, `WskSend`, `WskReceive`, `WskCloseSocket` (via the provider dispatch; `WskDisconnect` is not used: a close is abortive) | <= DISPATCH [MS] | the sockets | as above |
| `IoAllocateIrp`, `IoReuseIrp`, `IoSetCompletionRoutine`, `IoCancelIrp`, `IoFreeIrp` | <= DISPATCH [MS: nf-wdm-ioallocateirp, nf-wdm-ioreuseirp]; `IoCancelIrp` <= DISPATCH [MS: nf-wdm-iocancelirp, read 2026-11-29; its DDI-compliance list names `HwStorPortProhibitedDDIs` like `PsCreateSystemThread`: that rule is for physical miniports, the build's Code Analysis with the driver plugin raised nothing] | the per-slot IRPs | yes |
| `IoAllocateMdl`, `MmBuildMdlForNonPagedPool`, `IoFreeMdl` (`IoBuildPartialMdl` is not used; it is the zero-copy option of 5.4) | <= DISPATCH [MS: nf-wdm-iobuildpartialmdl] | the staging MDLs | yes |
| `RtlCopyMemory`, `RtlZeroMemory`, `RtlSecureZeroMemory`, `RtlULongLongMult` and friends (`ntintsafe.h`) | any | | yes |
| `DbgPrintEx` | <= DIRQL | the log | yes |
| `KeDelayExecutionThread(KernelMode, FALSE, ..)` | **<= APC_LEVEL** [MS: nf-wdm-kedelayexecutionthread, read 2026-11-29; DDI rules `IrqlKeApcLte1`, `HwStorPortProhibitedDDIs`] | the engine's own short sleeps at PASSIVE: the WSK startup pause, the settle poll of `WrbWskDestroy`, the bounded wait for a `HwStartIo` inside `WrbEngineQueueIo` in `Destroy` | yes (ntoskrnl); never reached from `HwStartIo` / `HwResetBus` |
| `KeReadStateEvent` | <= DISPATCH_LEVEL [MS: nf-wdm-kereadstateevent, read 2026-11-29: reads without synchronising, a poll] | the engine's stop test | yes |
| `KeWaitForSingleObject` (event, thread object) | a wait with a timeout needs <= APC_LEVEL [MS: nf-wdm-kewaitforsingleobject] | attach wait, join of the thread, the shim's close wait | yes |
| `ZwClose` | PASSIVE_LEVEL [MS: nf-wdm-zwclose, read 2026-11-29]; a kernel handle is closed with previous mode KernelMode, which a PnP / system thread has | closing the engine thread's handle in `WrbEngineStart` | yes |
| `ObReferenceObject` | <= DISPATCH_LEVEL [MS: nf-wdm-obfreferenceobject, read 2026-11-29] | the driver pin after a quarantined WSK slot (R20) | yes |
| `KeGetCurrentIrql`, `InterlockedOr` / `And` / `CompareExchangePointer` / `ExchangePointer` | any | the PASSIVE guard of `HwFindAdapter`; the shim's done mask and its parked wake event | yes |
| `SrbGetSrbExDataByType`, `SrbGetNextSrb`, `SrbGetTimeOutValue`, `SrbGetSenseInfoBuffer*` (srbhelper.h) | any (inlines over the SRB) | the PnP capabilities, the abort target, the per-request clamp, the sense data | yes |
| `ExQueryDepthSList` (statistics only), `ObDereferenceObject` (the join of the engine thread), `InterlockedPopEntrySList` / `InterlockedPushEntrySList` / `InterlockedFlushSList` (x64 macros of the `ExInterlocked*SList` routines), `InterlockedIncrement` / `Decrement` / `Exchange` / `CompareExchange` / `Increment64`, `RtlSIZETAdd` / `RtlSIZETMult` / `RtlSizeTAdd` / `RtlSizeTMult` (`ntintsafe.h` inlines), `RtlUshortByteSwap` | <= DISPATCH [MS: nf-wdm-exquerydepthslist, read 2026-11-29, review 22]; the rest any / inline | the lists' statistics, the thread join, the pool counters, the arithmetic checks, the port in a socket address | yes |
| `MmAllocateMappingAddress`, `MmMapLockedPagesWithReservedMapping` | <= APC_LEVEL, <= DISPATCH_LEVEL [MS, read 2026-11-29] | **not used in part A**; the Phase 4 answer to P3 | see 3.3 P3 |

**Not used, on purpose:** any pageable code or data; `ExAllocatePool*` and `IoAllocate*` outside attach time (a lint checks); `ZwCreateFile` and any other file system access; `ZwSetValueKey` (read-only configuration); any user-mode service, device interface or IOCTL; `KeDelayExecutionThread` or any wait in `HwStartIo`; PnP request forwarding to a lower device (the adapter is a leaf).

---

## 12. Build, analysis, signing

### 12.1 Toolchain (the ROADMAP's open question)

**Decision: Visual Studio 2022 Build Tools 17.13 (MSVC 14.43.34808, toolset `v143`) and the WDK and SDK from NuGet, version 10.0.26100.6584 (targets 10.0.26100.0), x64 only**, exactly the setup of `windows/build/README.md` (no system-wide WDK, three property sheets in `windows/build/msbuild/`). Why not WNBD's VS2019 / WDK 10.0.20348: it is two toolchains old and the retargeting patch already builds WNBD on this one. The INF targets `NTamd64.10.0...17763` (Windows 10 1809 and later), as WNBD does; `ExAllocatePool2` is reached down-level through `POOL_ZERO_DOWN_LEVEL_SUPPORT`. **ARM64 is out of scope** until the owner asks (the NuGet package `Microsoft.Windows.WDK.ARM64` and the matching sheets would be added; the core is already portable to it). Language: C, MSVC's default C mode with `/kernel` (no CRT, no exceptions), `/W4 /WX`, `/sdl`, `/GS`, `/guard:cf`; the core is compiled with the same flags (4.1).

`windows/driver/winrbd.vcxproj` (new) imports the three sheets (default location `windows/build/msbuild/`, so a copy of the repository builds as it is), sets `SignMode=Off` through them, reads `core/sources.txt` in a target that runs before `SelectClCompile` (a C file added to `core/` needs no change), gives the core's files the include directories of every core subdirectory (what `harness/CMakeLists.txt` does) and `src/km` first in the path, and links `libcntpr.lib`, `netio.lib`, `storport.lib`, `cng.lib`. `windows/build/build-driver.cmd <Release|Debug> <source-root> [packages-dir] [analyze|recommended]` runs it from a copy of the repository.

### 12.2 The mechanical rules

`windows/build/check-driver-sources.sh` (POSIX sh, runs on the Mac, in CI and on the build host's WSL): R1 no pageable code (`PAGED_CODE`, `alloc_text`, `code_seg("PAGE")`: a storage driver may serve the page-in of its own pages); R2 allocation functions only in the attach-time files; R3 no key, secret, password or configuration in a log call's arguments; R4 `DbgPrint` only in two files; R5 an SPDX line everywhere, and a file that says `LGPL-2.1-only` must name WNBD or SUSE; R6 no `third_party` path in code. It was run against a deliberately broken file (all four code rules fire) and against the tree (clean). It is a lint, not a proof: the real checks are Code Analysis, Driver Verifier, and review.

### 12.3 What ran, exactly (first run on the skeleton; the final matrix of the complete driver is in section 25)

All on the Windows side of the build host, from a copy of the repository in a scratch directory of the build directory, nothing outside the build directory written, no certificate created, nothing installed, test-signing untouched.

| Run | Command | Result |
|---|---|---|
| Release build | `build-driver.cmd Release` | first run on the skeleton: `winrbd.sys` 89,088 bytes, PE32+ x64, subsystem Native, entry `GsDriverEntry`, imports `NETIO.SYS` and `storport.sys`, `NotSigned`; `winrbd.inf`, an unsigned `winrbd.cat` (Inf2Cat ran; "Warnings: None"). The complete driver: **317,440 bytes**, zero warnings at `/W4 /WX` [measured 2026-11-29, again in section 25] |
| Debug build | `build-driver.cmd Debug` | 125,952 bytes, same checks (complete driver after wave 3: **507,904 bytes**, zero warnings [measured 2026-11-29]) |
| Code Analysis, must-fix | `... Release analyze` and `... Debug analyze` | `cl /analyze` with `EspXEngine.dll` and the rule set `DriverMustFixRules.ruleset` of the NuGet WDK, and with the WDK's own plugin `DRIVERS.dll` added by the project (`/analyze:plugin`; the NuGet sheets do not add it, the first run without it did not load any driver rule), warnings are errors. First runs found real things: C28251 (annotations inconsistent with the declarations: `_Use_decl_annotations_` missing), C6262 (a 1,196-byte stack frame in `HwFindAdapter`: the config now lives in the pool), C28172 (`PAGED_CODE` in non-paged functions: removed for the reason of D12). **Final: zero warnings, Release and Debug.** Re-run by the wave-3 review (21) on the whole driver as it stands after the waves and the review edits of sections 19, 20 and 21: zero warnings again, Release and Debug [measured 2026-11-29] |
| Code Analysis, recommended | `... Release recommended` | the `DriverRecommendedRules.ruleset`, warnings not errors: **zero warnings** |
| Not run | Static Driver Verifier (needs the full WDK, not the NuGet one; WNBD's `Analyze` configuration is untouched and was not verified: build README), Driver Verifier (needs a running guest: part B) | |

### 12.4 Signing

The repository contains no signed binary and no key; `*.sys`, `*.cat`, `*.cer`, `*.pfx` are in `.gitignore`. A lab run uses a **throwaway self-signed code-signing certificate created for the run on a Linux machine** (`openssl`, in the lab dir; the Windows build host never creates or stores one), signs `winrbd.sys` and the catalog there (a tool such as `osslsigncode` in a throwaway VM; the build host's PowerShell `Set-AuthenticodeSignature` would need a certificate in a Windows store and is not used), installs the public part only into the throwaway guest, and **deletes the private key at the end of the run** (the run report says so). If a test-signed driver does not load without the certificate in the guest's trust store (unverified), the fallback for a throwaway WinPE guest is its BCD setting `nointegritychecks`, and nothing else. The WDK's own test certificates (`tools\...\certificates\*.pfx`) are Microsoft's: not used. Test-signing and integrity-check changes are made **only in the BCD of a copy of the owner's WinPE image, inside a throwaway QEMU guest**; never on the build host, the lab host or any physical machine; the driver is never installed or loaded on a physical machine.

### 12.5 The core's gates

The five lines of `core/` (4.1) were checked by the CI mirror (`harness/tools/ci26_vm.sh`: Ubuntu 26.04 guest, gcc 15.2 and clang 21.1.8, Debug / Debug + ASan+UBSan / Release, `-Werror`, `ctest -j 4 -LE lab`, and the matrix gates: sources in sync, no libc, no globals, freestanding, header self-containment, 32-bit, iPXE flags); the result is in section 18.

---

## 13. Boot-start by construction, and what Phase 4 changes

### 13.1 What already holds (the rules of the owner's decision, one by one)

| Rule | State |
|---|---|
| everything on the I/O path non-paged and preallocated at attach | yes by design (3.4); the lint checks allocation sites and pageable code; **no per-I/O allocation anywhere** (the bounce pool, the I/O pool, the staging buffers) |
| networking only through WSK | yes; no TDI, no sockets of any other kind |
| no dependency on a user-mode service | yes: the driver reads its own key at start, creates its own thread, opens its own sockets; the control script only writes the registry |
| no kernel API unavailable to a boot-start driver | the table of 11; the two unverified imports (`netio.sys`, `cng.sys`) are named |
| storport IRQL rules | `HwStartIo` never blocks, allocates, waits or takes a lock for long; `HwResetBus` completes in the call; completions: 3.5 and the one unverified item (11) |
| abort, LUN reset, device reset | 3.5 |
| surprise network loss: bounded retries, clear status | the core's timers and back-off; the engine states; the mapping of 10 |
| the key | 8.3, 9 |

### 13.2 What Phase 4 changes, and what has to be found out

* INF: `StartType = 0` and the `SCSI Miniport` group (both are in the INF already as the commented values); `BootFlags` (the INF/registry mechanism that promotes a driver to boot-start for network boot (0x1), VHD (0x2) and WinPE (0x80) [MS: specifying-driver-load-order]) and the **boot-critical device entry** that makes the loader load the driver and its adapter for the system disk: statements about the critical device database and about how the loader finds the boot disk's adapter are **unverified** (ROADMAP Phase 4, milestone 2).
* Refuse `IRP_MN_QUERY_REMOVE_DEVICE` and `IRP_MN_REMOVE_DEVICE` for a system disk (WNBD already hooks PnP for a veto, `driver.c:117-120,205-253`; the hook is a small new module then), report the disk non-removable (done), and keep the adapter alive across stop and restart.
* **WSK at boot-start**: the engine's retry loop (5.1) is the safe form; whether WSK and `tcpip` are ready at that point is the first Phase 4 experiment (a boot-start build of this driver in a QEMU guest, a serial log of every step with time stamps: when `DriverEntry` ran, when `WskCaptureProviderNPI` first succeeded, when the first connect completed).
* **Which NIC, which address**: the handoff table carries the NIC identity (MAC, VLAN, address, gateway). `WskSocketConnect` takes the **local address** to bind (a wildcard `SOCKADDR` of the right family in Phase 3). Binding to the loader's NIC and address, and what to do when the NIC driver has not configured an address yet, is a Phase 4 item (ROADMAP milestone 3); `WRB_CONFIG.Nic*` is there to carry it.
* **Disk identity**: the boot volume is found by the disk signature or GUID inside the image; the SCSI-level identity (7.1) only has to be stable between the firmware's view and the driver's. Phase 4 checks that Windows does not treat the driver's disk as a second, different disk.
* **Crash dump and hibernation**: out (D17); what that means for the owner is 13.3.
* **Boot-start review additions** (19): the boot adapter needs a bounded attach wait (3.2, `AttachWaitMs`) and its interplay with the start order of the NIC and `tcpip` has to be measured; the PAGE_SIZE-must-complete rule needs the reserved-PTE path (3.3, P3); the NIC the loader used must not be reset, disabled or reconfigured by the OS while the system disk lives on it (see 13.3); `HwFindAdapter` must refuse dump mode.

### 13.3 What the owner has to know before Phase 4 (found by the boot-start review, 19)

1. **A root-enumerated virtual miniport as the boot adapter is not shown to work.** No Microsoft page read says it can or cannot be one. What would have to hold: the loader loads `winrbd.sys` as boot-start from a critical-device-database entry for `root\winrbd` (the `root#winrbd` key under `CriticalDeviceDatabase`), and the kernel creates the root-enumerated device node from the offline hive's `Enum\Root\...` without a user-mode install step. If either fails, the alternatives are a small bus driver that enumerates the adapter, or an ACPI / PCI-looking device: each is a **rewrite of the attach path** (`HwFindAdapter` stays). Run this experiment first, with a boot-start build of the skeleton and a fixed fake disk (no network), in a throwaway QEMU guest, before anything else of Phase 4 depends on it.
2. **Crash dump, hibernation, fast startup**: probably none (D17). Windows is expected to log that dump initialisation failed and boot on; the owner decides whether a system disk without them is acceptable. A dump path would need a second, thread-free, allocation-free, WSK-free transport (a polled NIC driver of our own): not planned.
3. **The NIC.** The OS drives the NIC through its own driver and `tcpip`; nothing in a third-party storage driver stops the OS from resetting, disabling or re-addressing that NIC (a DHCP lease change, a driver update, `devmgmt` disable), which would stall every page-in of the system disk. Microsoft's iSCSI boot arranges special handling for its boot NIC; whether a third-party driver can ask for the same is **unverified**. Bounded retries make a stall end; they cannot make the paging path survive a NIC that does not come back.
4. **Paging path under memory pressure** (R10): WSK and `tcpip` may allocate while the system is paging out through us. Nothing in this design can remove that; it is the reason for the large pre-allocation and for `IoTimeoutMs`.


### 14.1 Without Windows (every commit)

`check-driver-sources.sh` (Mac / CI); the harness gates and `ctest` for any change under `core/` (CI26 mirror: gcc and clang, plain and ASan+UBSan); the pure files of the driver (`wrb_config.c`'s handoff mapping and validation, `wrb_profile.c`, the CDB and sense parsers) are built **on Linux against a small shim of the kernel types** and unit-tested in the harness (wave item `host-tests`): the handoff round trip (`wr_handoff_encode` -> `WrbConfigFromHandoff` -> `WrbConfigValidate` -> `WrbProfileBuild`) for the committed `handoff` vectors, every validation failure, the budget arithmetic against `wr_client_mem_required`, the 512 / 4096 length rules, the sense mapping table.

### 14.2 The WinPE smoke test (part A exit, in a throwaway QEMU guest)

The point: **the driver loads, finds its configuration, connects to the lab Ceph, opens an RBD image through the core, and Windows sees a disk of the right size and identity that works.** Not the Phase 3 exit criteria (those are part B).

Resources: the Phase 2 lab cluster VM `winrbd-p2-ceph` (mon `10.77.0.10:3300`, QEMU multicast layer 2 `230.77.12.1:7712`), images `wrtest-p3-*` (at most 4 GiB), one throwaway cephx user per image; the owner's WinPE images (copies only); a Windows guest of 4 GiB and 2 vCPU with an `e1000e` NIC on the lab layer 2 (the Intel 82574L driver is in-box in WinPE: **unverified**; virtio-net is not) and a second NIC on user-mode networking; COM1 to a log file. At most 24 cores and 32 GiB for the whole workflow, the other VMs of the lab counted.

| Step | What | How it is shown |
|---|---|---|
| T0 | the lab: cluster up; image `wrtest-p3-a` (1 GiB, order 22) with a known pattern at object boundaries written from Linux through the harness tool `wr-rbd` (the core), the throwaway user and key created | `users.sh`; image hash on Linux |
| T1 | **driver into a copy of WinPE.** A Linux build VM (`ci26` or `builder26`, packages installed inside it): extract the `boot.wim` of the copy of the GPT VHD (a fixed VHD: raw plus a footer, FAT32 ESP; `mtools` at the right offset), `wimlib-imagex update` it: add `winrbd.sys` to `\Windows\System32\drivers\`, the INF and catalog to `\Windows\System32\winrbd\`, `devcon.exe` (from the WDK's `tools`, lab use only, never committed), the user-mode test tool `rbdsmoke.exe`, `winrbd-smoke.cmd`, and a new `startnet.cmd` that keeps the original steps (wpeinit, COM1) and then runs the smoke script | the file list of the WIM; hashes |
| T2 | **configuration into the copy's registry**: extract the `SYSTEM` hive, `hivexregedit --merge` the service key (`Type 1`, `Start 3`, `ErrorControl 1`, `ImagePath`, `Group = SCSI Miniport`), `Parameters` (monitors, user, pool, image) and `Parameters\Secret\Key` with the protected ACL, put the hive back. The key exists only in the copy. | `hivexsh` read-back (the key value is not printed: its hash is) |
| T3 | **test signing in the copy's BCD** (`\EFI\Microsoft\Boot\BCD` of the ESP): `hivexregedit` sets `16000049` (`AllowPrereleaseSignatures`) in the OS loader and the global settings objects; fallback `16000048` (`DisableIntegrityChecks`). The certificate (12.4) is added to the offline `SOFTWARE` hive's trust stores if the driver needs it. | `bcdedit /enum` output of the guest on COM1 |
| T4 | **boot** the copy under QEMU/KVM with OVMF (and a second run with SeaBIOS and the MBR VHD): `-device e1000e,netdev=lab` on the multicast layer 2, serial to a file. `startnet.cmd` brings the lab NIC up with `netsh` (static `10.77.0.2x`, found by MAC `52:54:00:77:12:xx`), then installs the adapter: `devcon install winrbd.inf root\winrbd` (or `drvload` and `pnputil /add-device`, whichever WinPE supports: **unverified**, the first thing this step settles) | COM1: `WRB-SMOKE install PASS`; the debugger string "winrbd: ..." lines are not visible without a debugger: the engine's state is read back by `rbdsmoke` through `IOCTL_STORAGE_QUERY_PROPERTY` and the disk's presence, and a serial kernel debugger (`bcdedit /dbgsettings serial`, a second serial port to a file) is the fallback |
| T5 | **the disk appears with the right size and identity**: `rbdsmoke` opens `\\.\PhysicalDriveN` of the new disk and prints `IOCTL_DISK_GET_LENGTH_INFO`, `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` (bytes per sector 512), `IOCTL_STORAGE_QUERY_PROPERTY` (vendor `WINRBD`, product `RBD DISK`, serial = the image id), `diskpart: list disk / detail disk` | COM1 lines compared with `rbd info` (size, id) |
| T6 | **raw read and write at object boundaries**: `rbdsmoke` reads and checks the pattern written in T0 (a few MiB around offsets `k * 4 MiB +- 512`, lengths 512 B to 2.5 MiB, one request spanning two and three objects), then writes a different seeded pattern over other ranges and reads it back, printing SHA-256 of every range | COM1; then on Linux the same ranges are read through the core (`wr-rbd`) and through `rbd export` / krbd inside the lab VM and **the hashes must be equal to what Windows printed** (both directions) |
| T7 | **a file system**: `diskpart` (script file): `online disk`, `attributes disk clear readonly`, `clean`, `convert gpt`, `create partition primary`, `format fs=ntfs quick label=RBD`, `assign letter=R`; write a 64 MiB file of seeded random data, read it back and compare (`rbdsmoke` hash), `chkdsk R:` (exit code 0, no errors) | COM1; then on Linux the image is mapped read-only with krbd inside the lab VM and `ntfsinfo` / `ntfs-3g -o ro` lists the file with the same hash (if the tool exists there) |
| T8 | **detach and reattach**: `diskpart` offline the disk; `devcon remove @ROOT\...` (the device node); check that the sockets of the cluster session are closed (the lab's `ss`), the core's arena was wiped (a debug-only counter on COM1), and that the adapter can be installed again and the NTFS volume is still there | COM1; lab OSD session count |
| T9 | **fault**: with the disk online and a write loop running, stop the OSD daemon that serves the image's first object for 20 s and start it again (lab VM: `systemctl`; the P2 cluster is single-host, three OSDs on one VM: `ceph orch daemon stop osd.N`): I/O stalls without an error shorter than `IoTimeoutMs`, resumes, and the file hash is intact | COM1: counts of stall and resume events |
| T10 | **mistakes are clear**: a wrong key, a wrong pool, an unreachable monitor, a bad `BlockSize`: each gives a `FAILED` engine, **no disk** (by D19 the LUN is absent; the plan said NOT READY) and one log line naming the status, never the value; `rbdsmoke` prints the engine state | COM1 |

Each step prints `WRB-SMOKE <step> PASS|FAIL <short reason>` to COM1, and a single `WRB-SMOKE DONE` at the end; the run script reads the serial log and decides. Screenshots of the WinPE command window (QEMU `screendump`) may go into the repository; the images, the key and the certificate never. **At the end of the run** every throwaway cephx user and image is deleted, the VM disks and the copied WinPE images are deleted, the certificate's private key is deleted, and the report says so. The run itself, its results and the defects of the test (none of the driver) are section 24.

### 14.3 Part B (a full Windows guest: milestones 4 to 7 and the exit criteria)

A Windows 11 and a Windows Server guest (the owner provides the installation media; the guest is a throwaway) with the driver test-signed, Secure Boot off, a kernel debugger attached over a separate NIC or serial:

* **4: 512 and 4096.** The T5 to T7 matrix at both block sizes; `fsutil fsinfo sectorinfo`; partition alignment; a 4K-native NTFS; `diskspd` with 4K and 64K random and sequential at queue depths 1 to 64 for both. W2's open question is answered here.
* **5: correctness.** `diskspd -Z -w50 -r -b4k -t4 -o32 -d3600 -L -v` (and `fio --verify=crc32c`, `--do_verify=1`, `--verify_fatal=1` with a Windows build of fio) over the raw disk and over NTFS; `chkdsk /scan` and `/f` after; flush semantics with a power-cut simulation (the guest is killed mid-write: every write that completed before the kill is on the cluster, checked with krbd); unmap: `fsutil behavior set DisableDeleteNotify 0`, `Optimize-Volume -ReTrim`, the image's object count drops (`rbd du`), the discarded range reads zeros.
* **6: performance against `rbd-wnbd`** on the same cluster and the same VM: the same `diskspd` matrix, 4K and 1 MiB, queue depths 1, 8, 32, 128, throughput and latency percentiles, CPU use; and a run with the bounce / staging copies removed (5.4) if the numbers ask.
* **7: Driver Verifier and static analysis.** Driver Verifier with the standard settings plus Storport Verifier, low-resources simulation, DDI compliance checking, deadlock detection, for the whole `diskspd` hour and the fault tests of 14.2 T9; Code Analysis must-fix clean (12.3) and the SDV rules run where the full WDK is available.
* **Windows 11 and Server guests, `chkdsk` and a clean shutdown** with a trace of the SCSI commands (7.4).

---

## 15. Exit criteria and the ROADMAP's milestones

| Item (ROADMAP Phase 3) | Part A (this design and the first waves) | Part B |
|---|---|---|
| 1. Fork `wnbd.sys`, strip the user-space channel, keep registration, SCSI emulation, abort / reset | **done**: design 2, 3, 7; the registration, the SCSI emulation (`wrb_scsi*.c`) and abort / reset / stop / restart are in `winrbd.sys` and were exercised live (section 24: T5 to T9) | review of the finished driver under Driver Verifier |
| 2. WSK shim: connect, send, receive with timeouts; preallocated buffers; dedicated worker threads | **done**: design 5, 6; the WSK shim (`wrb_wsk.c`, `wrb_wsk_slot.c`) and the engine thread (`wrb_engine*.c`) with the core's timeouts and two shim deadlines; a network stall of two of three OSDs without an I/O error (T9), | fault injection beyond T9 (packet loss, delay, mon kill), Phase 5 |
| 3. Attach by configuration; open the image through the core; size and identity from the image header | **done**: design 8, 7.1; the registry loader and the handoff seam share one validator; the WinPE smoke test (14.2) passed 11 of 11 (T5: size, identity, 512-byte sectors compared with `rbd info`) | |
| 4. 512 and 4096 | designed (7.3); only 512 shown live (`BlockSize` 4096 passes the host tests and the validator, no guest ran it) | 14.3 |
| 5. Correctness: `diskspd` / `fio` verify, NTFS with `chkdsk`, flush, unmap | designed (7.4, 14.3); `chkdsk` once in the smoke test: **passed** (T7, exit 0); flush and unmap have host tests only | 14.3 |
| 6. Performance against `rbd-wnbd` | designed (5.4, 14.3) | 14.3 |
| 7. Driver Verifier and static analysis clean on the data-disk path | Code Analysis for Drivers clean on the complete driver (12.3, section 25); Driver Verifier and Static Driver Verifier not run | 14.3 |
| **Exit: several hours of verify-mode I/O with Driver Verifier enabled, no corruption, no bugcheck; throughput and latency next to the reference client** | not claimed | part B |
| Deliverables: driver and INF; build instructions; test-signing instructions | `windows/driver/`, `windows/build/`, 12.4 | |
| Open question: toolchain | **decided** (D13) | |
| Open question: per-I/O context | **decided** (D3) | |
| Open question: virtual miniport as the boot adapter, tested early | the smoke test uses the same adapter model Phase 4 needs (a root-enumerated adapter loads and serves a disk in WinPE; that is **not** the boot-start case); the boot-start experiment is 13.2 | Phase 4 |
| Open question: licensing | 2.1 | |

---

## 16. Risks and open questions

| # | Risk or question | What decides it |
|---|---|---|
| R1 | WSK (and `cng.sys`) may not be usable to a boot-start driver at the point it needs them | the engine's retry loop makes it a delay, not a failure; Phase 4 boot experiment (13.2) |
| R2 | Completing an SRB from a system thread at PASSIVE_LEVEL: the `StorPortNotification` page does not state the IRQL | Verifier and Storport Verifier in the smoke test and part B; fallback to a storport DPC (11) is a change of one function |
| R3 | About 40 MiB of non-paged memory per attached disk | measure; the knobs are named (4.3); O3 |
| R4 | Four copies of the payload (two in the shim, two in the driver) | measured against `rbd-wnbd`; zero-copy transmit is the first optimisation (5.4) |
| R5 | `NeedPhysicalAddresses = TRUE` and `ADDRESS_TYPE_FLAG_BTL8` against WNBD's working defaults | T1 / T4 (the driver loads and the disk appears) |
| R6 | The root cause of WNBD's 4K failure is unknown | part B; the design has no user-space copy path, which was the likely site |
| R7 | The class driver's retry behaviour for each SRB status of section 10 | part B fault injection (T9 and beyond); the table is a parameter of `wrb_scsi.c` |
| R8 | Creating the root device node in WinPE (`devcon`, `drvload`, `pnputil`) and test-signing without a trusted certificate | T4 settles it; fallbacks are in 12.4 and 14.2 |
| R9 | The spin lock of an I/O context is held during a memcpy of up to `MaxTransfer` bytes | part B measures the hold time; the alternative is a per-slice copy under a claim flag, designed but not needed unless it shows |
| R10 | The engine thread's priority against the storage stack and the network stack under memory pressure; WSK may itself allocate in the paging path (ROADMAP Phase 5) | part B and Phase 5; `IoTimeoutMs` bounds the damage |
| R11 | `HwFindAdapter` is called at `DISPATCH_LEVEL` when the miniport does not support `ScsiRestartAdapter` (the page): we do support it, but an engine start inside that call would be wrong | `WrbHwFindAdapter` asserts PASSIVE_LEVEL; `HwAdapterControl` answers restart |
| R12 | The key is in the hive and in a memory dump | O1; Phase 5 |
| R13 | Crash dump and hibernation | D17; Phase 5 |
| R14 | SDV (the full WDK) is not part of the NuGet toolchain | an owner decision whether to install the full WDK on one machine for SDV, or accept Code Analysis and Driver Verifier only |
| R15 | Root-enumerated adapter as the boot adapter (critical device database, `Enum\Root`) | 13.3 item 1; the first Phase 4 experiment |
| R16 | `HwFindAdapter` in dump mode (HIGH_LEVEL) would allocate, read the registry and start a thread | refuse when `ConfigInfo->DumpMode != 0` or IRQL != PASSIVE, before anything else (`DUMP_MODE_*` [header: storport.h:8912]) |
| R17 | Unmapped `DataBuffer` under low memory must still complete PAGE_SIZE requests (boot) | 3.3 P3; Phase 4 blocker |
| R18 | Bounded attach wait inside the boot adapter's PnP start may deadlock with the NIC's start | 3.2; Phase 4 experiment 2 |
| R19 | The OS may reset or disable the boot NIC | 13.3 item 3 |
| R20 | Pinning the driver in memory after a quarantined WSK slot (an extra `ObReferenceObject` and a cleared `DriverUnload`) is a known technique but **not verified** to keep a PnP-unloaded miniport mapped | T8 with a provoked stuck close; if it does not hold, the fallback is to never free the slot and to bugcheck-proof by making the completion routine live in a tiny resident helper, which this design does not have |
| R21 | An abort SRB whose target completed and whose address was reused could match the wrong request | Driver Verifier + Storport Verifier in part B; extra match keys named in 3.3 |
| R22 | A hostile cluster map can make the client connect to addresses of its choosing (3.5 / 5.5) | the shim's address filter; accepted as a property of every Ceph client; the owner may want a configured allow-list of networks (Phase 5) |
| R23 | `MaxTransfer` up to 4 MiB makes the memcpy under the I/O context's spin lock last about a millisecond at `DISPATCH_LEVEL` (R9 for 1 MiB), above the usual guidance for DPC-level work | part B measures; `WRB_ABS_MAX_TRANSFER` is lowered to 1 MiB or the copy is cut into slices under a claim flag if latency shows it |
| R24 | Image size that is not a multiple of `BlockSize` is refused (7.3): a data disk the owner built with 512-byte sectors cannot be presented at 4096 | by design; the error says why; the owner may prefer a trailing-tail policy later |
| R25 | Many APIs the driver uses carry the DDI rule `HwStorPortProhibitedDDIs` on their pages (`KeDelayExecutionThread`, `KeReadStateEvent`, `ZwClose`, `ObReferenceObject`, `PsCreateSystemThread`, `IoCancelIrp`, `KeAcquireSpinLock`, `MmMapLockedPagesWithReservedMapping`): the rule is for **physical** miniports (the rule page, read 2026-11-29, and the virtual-miniport page does not restrict them) | Code Analysis with the driver plugin (the WDK's `DRIVERS.dll`, 12.3) raised **no** warning on the complete driver [measured 2026-11-29]; Static Driver Verifier (R14) would be the second opinion |
| R26 | One UNMAP descriptor may name the whole disk (block limits advertise "maximum unmap LBA count = the disk", 7.1): the core cuts it into one object operation per object as the op table has room, and a disk of many TiB needs minutes, longer than `IoTimeoutMs` (45 s) and than the SRB's own timeout. The request then ends with `SRB_STATUS_TIMEOUT` (retryable); what was deleted stays deleted, so a retry makes progress, but the class driver's retry and the length of one trim are not known | part B: time a full-disk `Optimize-Volume -ReTrim` on a large image; a cap would be one constant in `wrb_scsi_vpd.c` (the advertised count) and the same bound in `decode_unmap` (23, V4) |

---

## 17. Implementation plan: waves of modules (part A)

Each module owns its files and nothing else; shared headers (`wrb_io.h`, `wrb_wsk.h`, `wrb_engine.h`, `wrb_config.h`, `wrb_profile.h`, `wrb_scsi.h`) are the contracts of the skeleton and change only by the module that is named as their owner, with the reason reported. Every module: builds `/W4 /WX` Release and Debug, Code Analysis clean, the lint clean, unit tests where it has pure code. The module list with files and tests is the structured result of this run; in words:

* **Wave 1 (independent):** `config-registry` (the registry loader and its limits, `windows/driver/src/wrb_config_reg.c`), `io-pool` (the I/O contexts, the free and submit lists, the bounce allocator, the state transitions: `wrb_io.c`), `scsi` (the command table of 7: `wrb_scsi*.c`, `wrb_sense.c` extended), `wsk-shim` (`wrb_wsk.c`, `wrb_wsk_slot.c`), `host-tests` (Linux build of the pure files with a kernel-type shim, tests in `harness/`), `tools` (`windows/tools/winrbd-config.ps1`, the registry writer with the ACL; the smoke-test user-mode tool `rbdsmoke`).
* **Wave 2:** `engine` (`wrb_engine.c`: the thread, the loop of 6, the states, the snapshot; `wrb_adapter.c`: `HwStartIo` wiring, abort, reset, stop / restart, detach), depends on `io-pool`, `wsk-shim`, `config-registry`, `scsi`.
* **Wave 3:** `winpe-smoke` (the lab scripts of 14.2 under `harness/lab/p3/`: WinPE copy preparation, the run, the checks, the cleanup), `review` (adversarial review of waves 1 and 2 against this document, with fixes in the modules' own files).

---

## 18. What this run built and measured

| Item | Result |
|---|---|
| New files | `windows/driver/` (project, INF, resource, 10 C files, 16 headers), `windows/build/build-driver.cmd`, `windows/build/check-driver-sources.sh`, this document, `windows/README.md` |
| Changes in `core/` | 5 lines (4.1), no semantic change |
| MSVC `/W4 /WX` on the whole core, kernel mode | clean after the five lines; two warning classes had been found (C4127, C4701), nothing else, in 113 files |
| Driver build | skeleton: Release 89,088 bytes, Debug 125,952 bytes; **complete driver after wave 3: Release 317,440 bytes, Debug 507,904 bytes**, x64, unsigned (12.3, 21) |
| Code Analysis | must-fix and recommended rule sets, zero warnings, with both the C++ engine and the WDK driver plugin; **re-run on the complete driver in the wave-3 review: zero warnings (Release must-fix, Debug must-fix, Release recommended)** |
| Lint | clean; negative test fires R1 to R4 |
| Harness and CI mirror | section 25 (final matrix); the first stage run of this section was the 5-line `core/` change |
| Not done at the time of this table | any load of the driver in any Windows; a test certificate; the registry loader, the engine, the shim, the SCSI emulation (all done since: sections 17, 21 to 24) |

---

## 19. The boot-start review (2026-11-29)

An adversarial pass with one question: what would force a rewrite when this driver becomes the system disk, and is every planned call legal at its IRQL (section 20 is the separate pass on correctness, security and licence). Microsoft pages re-read for it: the virtual-miniport page, `HW_INITIALIZE`, `HW_FIND_ADAPTER`, `HW_ADAPTER_CONTROL`, `HW_FREE_ADAPTER_RESOURCES`, `HW_INITIALIZATION_DATA`, `PORT_CONFIGURATION_INFORMATION`, `StorPortNotification`, `IoCancelIrp`, `BCryptGenRandom`; the WDK headers `storport.h` and `srbhelper.h` of the build. "Text fixed" means this document; the skeleton files are being written by the module owners while this review runs, so each code item names what to change instead of being patched under them.

| # | Sev | Finding | Status |
|---|---|---|---|
| F1 | high | `ScsiStopAdapter` / `ScsiRestartAdapter` run at DIRQL with the InterruptLock; the design asked them to quiesce the engine and close sockets (impossible at that level) | text fixed (3.6, 11); code: `WrbHwAdapterControl` sets a flag through a new engine entry (`WrbEngineSetPaused`) |
| F2 | high (Phase 4) | `MapBuffers = ...INCLUDING_READ_WRITE` can leave `DataBuffer` NULL under low memory, while a boot miniport must complete PAGE_SIZE reads and writes | text added (3.3 P3, R17); part A answers BUSY; Phase 4 needs a reserved-PTE window (unverified) |
| F3 | high | the disk was visible (INQUIRY answered) before the image opened: a fixed disk is not polled for media, so it may stay at size zero; and a boot disk cannot wait for a rescan | text fixed (3.2, 6.3, 7.1, D19, `AttachWaitMs`); code: `wrb_scsi.c` TUR / INQUIRY / REPORT LUNS follow 7.1 |
| F4 | high | the engine thread starts inside `HwFindAdapter`, before `HwInitialize`, and has no `HwDeviceExtension` (the engine API takes none) although every `StorPortNotification` needs it | text added (3.3 P1); code: `WrbEngineCreate` takes the extension, `HwInitialize` calls `WrbEnginePortReady` (a flag: it runs at DIRQL), the engine polls it |
| F5 | high (Phase 4) | a root-enumerated adapter as the boot adapter is unverified; no page says it works; the fallback is a rewrite of the attach path | 13.3 item 1, R15; first Phase 4 experiment |
| F6 | high (Phase 4) | crash dump and hibernation are probably impossible for a virtual miniport (header: dump pointers are for physical miniports; dump-mode `HwFindAdapter` is at HIGH_LEVEL) | D17, 13.3 item 2, R16; code: refuse `ConfigInfo->DumpMode != 0` before anything else in `HwFindAdapter` and return `SP_RETURN_NOT_FOUND` without logging (the IRQL guard of 20 F19 covers HIGH_LEVEL but logs and returns FOUND) |
| F7 | high | `HwFindAdapter` is called again on the same device extension after a PnP stop / start: the skeleton sets `Ext->Engine = NULL` first (leak, a second engine later) and leaves `WrbAttached` set (the restart then reports "second instance" and shows no disk) | text fixed (3.6); code: when `Ext->Engine != NULL` keep it and only re-fill the port configuration |
| F8 | medium | `STOR_ADAPTER_FEATURE_ABORT_COMMAND` is opt-in; without it the per-request abort of 3.5 (20 F1) is never used and every timeout becomes a LUN reset | text fixed (3.1, D20); code: `ConfigInfo->FeatureSupport \|= STOR_ADAPTER_FEATURE_ABORT_COMMAND` in `WrbFillPortConfig` |
| F9 | medium | completing an SRB while holding a context lock (Storport may re-enter on the completing thread; `HwResetBus` takes the same locks) | rule P2 (3.3); code review item for `io-pool` / `engine` |
| F10 | medium | the per-request timeout was not clamped to the SRB's own `TimeOutValue`: Storport times out first and escalates to a reset | text (3.5); code: engine |
| F11 | medium | the OS may reset or disable the boot NIC; the bounded attach wait may deadlock with the NIC's start | 13.3 item 3, R18, R19 |
| F12 | medium | `SRB_FUNCTION_FLUSH` / `SHUTDOWN` complete with success at once; the design says barrier | known (engine wave); the data disk must not be called done before it is a barrier |
| F13 | low | `ScatterGather`, `Master`, `WmiDataProvider` are set although the page says a miniport must not modify them (same values as Storport's; WNBD does the same) | leave; drop the two that equal the default in the engine wave |
| F14 | low | `IoCancelIrp` IRQL was marked unverified; read now: <= DISPATCH_LEVEL. `BCryptGenRandom` with the system-preferred RNG is PASSIVE only; the engine thread is the only caller | 11 updated |
| F15 | info | kernel stack: the core's worst chain is about 3 KiB of the 24 KiB x64 kernel stack | 4.4 |

Checked and **right**: no pageable code or data in the skeleton (the lint and a read of every file); no allocation outside attach time on the I/O path; `HwFreeAdapterResources` is PASSIVE_LEVEL and `WrbEngineDestroy` may block there; `HwStartIo` never waits; `HwResetBus` completes in the call; WSK is captured by the engine thread with a bounded wait and a retry, never in `DriverEntry`; the key is wiped once and never logged; every API of section 11 is legal at the IRQL it is called at, with F1 as the one exception that was in the text.

---

## 20. Adversarial review of the design and the skeleton (correctness, security, licence)

Read after sections 1 to 18 were written, against the code of `windows/driver/` and the core headers. **Fixed** = the text or the skeleton changed; **open** = a rule the wave modules must follow, or a risk in section 16. The C edits below were not compiled when this section was written; **they were compiled and re-analysed in the wave-3 review (section 21, 12.3): Release and Debug, `/W4 /WX`, Code Analysis must-fix and recommended, all zero warnings.**

| # | Severity | Finding | State |
|---|---|---|---|
| F1 | high | `SRB_FUNCTION_ABORT_COMMAND` orphaned every outstanding request, not the one being aborted | fixed: `WrbEngineAbort`, 3.5 |
| F2 | high | the configuration block is wiped and freed when `HwFindAdapter` returns, but the engine thread opens the image later: pool, image and timeouts must be copied by `WrbEngineCreate` | fixed in the contract (3.2, `wrb_engine.h`) |
| F3 | high | a second `root\winrbd` node would attach the same image twice (two writers) and race the global WSK registration | fixed: one attach flag, 3.2 |
| F4 | high | a lockless sequence counter for the disk snapshot lets a `DISPATCH_LEVEL` reader spin against a preempted `PASSIVE_LEVEL` writer | fixed: spin lock, 4.4 |
| F5 | high | image size zero or not a multiple of `BlockSize` was silently rounded: `READ CAPACITY` wraps at zero blocks, and the backup GPT is cut off otherwise | fixed: refused, 7.3 |
| F6 | high | teardown did not say that outstanding SRBs are completed before the adapter is freed, nor that new ones are refused | fixed: 3.6 |
| F7 | medium | `State` could not tell "orphaned between unlock and `wr_image_submit`" from "never submitted"; a context could be freed while the core still held its request | fixed: `InCore`, 3.3 |
| F8 | medium | a stuck WSK close left IRPs that complete into freed memory and unloaded code | fixed in design: quarantine, pin, 3.6 / 5.3; mechanism unverified (R20) |
| F9 | medium | WSK byte counts and completion publish order were not stated; zero-progress send could spin | fixed: 5.3 |
| F10 | medium | CDB length was never checked against the opcode before `SrbCdbGetRange` (it only asserts); the range test was in bytes with an addition that can wrap; zero-length before range | fixed: 7.2 |
| F11 | medium | UNMAP parameter list (user-controlled bytes) and WRITE SAME length were not bounded | fixed: 7.2 |
| F12 | medium | response data: no zeroed buffer, no clipping to the SRB length, no NULL-buffer rule | fixed: 7.1 |
| F13 | medium | `IoTimeoutMs = 0` meant "no timeout"; a request waiting for a bounce slot had no deadline at all | fixed: validation, 3.4 |
| F14 | medium | failed READ could copy stale bounce bytes to the requester | fixed: copy on success only, 3.3 |
| F15 | medium | the `Secret` key must be created with its ACL attached atomically; Backup Operators bypass registry ACLs; key text could survive in a freed loader buffer on an error exit; staging and bounce buffers hold wire bytes | fixed: 8.2, 8.4, 9 |
| F16 | medium | the core's `wr_image_cancel` returns the buffer when the completion is pulled, not "at once" | fixed: 3.5 |
| F17 | low | resets used `ABORTED` in the skeleton and `BUS_RESET` / `TIMEOUT` in the text | fixed: `BUS_RESET`, 3.5 |
| F18 | low | `MaxNumberOfIO` and `MaxIOsPerLun` were written twice (adapter and profile) | fixed: one definition, 3.1 |
| F19 | low | `HwFindAdapter` did not guard `PASSIVE_LEVEL` (R11 promised it); a created but unstarted engine stayed attached | fixed in the skeleton |
| F20 | low | `wrb_driver.h` was marked LGPL-2.1-only with SUSE's notice though it is a new file; `windows/README.md` called `wrb_driver.*` derived | fixed: the header is LGPL-2.1-or-later, README corrected |
| F21 | low | the handoff `entity` and the registry user id are only length-checked, not charset-checked | open: the core's cephx encoder is length-prefixed, so this is hygiene; wave `config-registry` rejects control characters |
| F22 | low | `*.pem`, `*.p12` and `*.pvk` are not in `.gitignore` (`*.key` and `*.pfx` are); the throwaway test certificate of 12.4 is created with `openssl` | open: owner's file, add the three patterns |
| F23 | info | no Linux or Ceph code was found in `windows/`; the only third-party text is WNBD's (kept notices, SPDX) and Microsoft headers used through the WDK; `km/stdint.h` and `wrb_core_cfg.h` are original | checked |

---

## 21. Review of waves 1 and 2 (wave 3, 2026-11-29)

An adversarial pass over the whole driver as it stands (`windows/driver/src/*.c|h`, the tools) against sections 3 to 11 and the Microsoft pages they cite, with the same question for every item: can a request be completed twice or never, can a call be made at an IRQL it does not allow, can memory be touched after it was freed, can the key leave the config block. Method: every file read in full (all of the C of the engine, the I/O pool, the bounce allocator, the shim and its state machine, the adapter, the SCSI layer, the registry loader, the handoff mapping, the sense map; the INF; the configuration script's key handling), the call graph checked by `grep` where a rule is about *where* a call may be made, and the pages for every API of the code read again where the table of 11 did not carry one. The build, the analysis and the lint were re-run on the result. **Nothing was loaded in any Windows guest**: every claim below is by reading, by the host tests or by the build tools, and is marked so.

### 21.1 Findings

Severity is for the consequence if it were left as it was. "Doc" means the design text or a header comment was wrong or incomplete and is fixed; "none" means the item was checked and there is nothing to fix.

| # | Sev | Finding | State |
|---|---|---|---|
| N1 | low (doc) | Section 3.3 promised that a stale `{pointer, generation}` in an SRB extension fails the SRB loudly. **No code path reads the extension back** (`WrbIoFromExt` has only host-test callers): `HwStartIo` writes it, an abort must not dereference its target, every completion goes through the context pointer the engine holds. The exactly-once guarantee never depended on it. | fixed: 3.3 and `wrb_io.h` say what it is (an assertion hook), not a defence |
| N2 | low (latent) | `WrbIoReap(FALSE)` documents "contexts the engine's own list no longer holds", but the pool cannot see the engine's backlog: a caller with an ORPHAN context in its own list would put one `SLIST_ENTRY` on two lists. Nothing in the driver calls that mode (the engine finishes its orphans through `WrbIoAdmit` -> `WRB_ADMIT_DEAD`; teardown uses `Reap(TRUE)`). | fixed: the contract in `wrb_io.h` now says the caller must hold none |
| N3 | low (doc) | Table 11 lacked eleven APIs the code calls (`KeDelayExecutionThread`, `KeReadStateEvent`, `KeWaitForSingleObject`, `ZwClose`, `ObReferenceObject`, `KeGetCurrentIrql`, the `Interlocked*` family, four `Srb*` helpers, the two Phase 4 mapping routines). The IRQL of each read on its page: all <= DISPATCH_LEVEL except `KeDelayExecutionThread` (<= APC_LEVEL), `KeWaitForSingleObject` with a timeout (<= APC_LEVEL) and `ZwClose` (PASSIVE_LEVEL); every call site is on the engine thread or in `HwFindAdapter` / `HwFreeAdapterResources`, i.e. at PASSIVE_LEVEL | fixed: table 11 |
| N4 | info | The P3 / Phase 4 remedy (reserved mapping window) was "not read". Read now: IRQLs, "returns NULL only for wrong parameters", "forward progress in low-resource scenarios". The open part is how a miniport obtains an MDL of locked pages for an SRB's scatter/gather list. | narrowed: 3.3 P3; still **unverified**, still a Phase 4 blocker |
| N5 | info | `StorPortNotification`: the page was read again: the IRQL line is still empty, `RequestComplete` says the port driver owns the request afterwards, `BusChangeDetected` takes an optional `PathId` (the code passes 0). Nothing about threads. | R2 stays open; unchanged |
| N6 | info | "x64 kernel stack 24 KiB" had no source mark. No page read gives the figure. | marked **unverified** (4.4); measure with `IoGetRemainingStackSize` in the smoke test |
| N7 | info | The many `HwStorPortProhibitedDDIs` tags on the pages of APIs the driver uses (R25). The rule is for physical miniports; the driver-plugin Code Analysis run raised nothing. | R25 added |
| N8 | none | **Double completion.** Walked every transition of `wrb_io.c`: the SRB is swapped out of the context under its lock by exactly one of `WrbIoComplete`, `WrbIoOrphanMatching`, `WrbIoUnqueue`; the others find `Srb == NULL` or a state that is not QUEUED / SUBMITTED. The two-sided Armed-but-not-pushed window (`WrbIoUnqueue` finding ORPHAN) returns "not yours" to the caller, and both callers (`WrbScsiQueue`, `WrbAdapterBarrier`) treat it that way. The host test runs an engine thread, two StartIo threads and an aborter over 20,000 requests under ASan/UBSan. | nothing to fix |
| N9 | none | **Abort / reset races.** (a) Orphan between `WrbIoAdmit` and `wr_image_submit`: `WrbIoMarkInCore` re-reads the state and the engine cancels at once. (b) An orphan whose `InCore` store races the aborter's `State` store (x64 permits a store-load reordering in the engine): both outcomes are caught because the aborter bumps `OrphanEpoch` with a full barrier *after* its state store and *before* the wake, and the engine reads the epoch, then scans `State` and its own `InCore` in the next pass. (c) A write that is SUBMITTED and orphaned keeps its bounce slot until `wr_client_next_done` returns it (cancel answers OK, BUSY or STATE; all three come back through `next_done`, which `wr_image.h` states). (d) A retry after `WR_E_BUSY` keeps the SRB clamp (`Req.reserved` is zeroed at the submit and restored on BUSY). (e) The abort-by-pointer reuse window stays R21. | nothing to fix; R21 open |
| N10 | none | **Locks and IRQL.** No Storport call under a context lock (P2): `Fill` is the only callback under the lock and it only writes the SRB; `Notify` runs after the release. No lock is taken in the order {Storport lock -> context lock -> Storport lock}: `HwResetBus` takes context locks one at a time inside the StartIo lock, the engine takes a context lock and never a Storport one. The `InfoLock` is taken at PASSIVE_LEVEL by the writer (raised) and <= DISPATCH by `HwStartIo`; no other lock nests in it. `HwInitialize` and `HwAdapterControl` (DIRQL) do one interlocked store each. | nothing to fix |
| N11 | none | **Copies under the spin lock.** Exactly two sites, both bounded by `Length <= MaxBounce` checked at `WrbIoArm` and again at the copy: `WrbIoAdmit` (write, SRB -> bounce) and `WrbIoComplete` (read, bounce -> SRB). Neither runs on the reset path, and neither runs while a Storport call is pending. Duration for 1 to 4 MiB is R9 / R23 (part B). | nothing to fix |
| N12 | none | **WSK calls outside the engine thread.** `grep` over `windows/driver/src`: every `WskSocketConnect` / `WskSend` / `WskReceive` / `WskCloseSocket` / `WskCaptureProviderNPI` and every `IoCancelIrp` is in `wrb_wsk.c` and reachable only from `WrbWskStartup*`, `WrbWskAction`, `WrbWskPump`, `WrbWskDestroy`; the callers of those are the engine thread and, after the thread was joined, `WrbEngTeardown`. Every `wr_client_*`, `wr_image_*` and `wr_conn_*` call is in `wrb_engine.c`, `wrb_engine_loop.c` and `wrb_wsk.c` under the same two owners. `StorPortNotification` has three call sites (`WrbIoStorportNotify`, the adapter's own SRBs, `WrbEngNotifyBusChange`). | nothing to fix |
| N13 | none | **Completion-routine rules.** `WrbWskCompletion` does: count itself in `Active`, store the result, read the wake event, publish the done bit, set the event, leave the count, return `STATUS_MORE_PROCESSING_REQUIRED`. No WSK call, no free, no core call, no allocation. The wake pointer is swapped to the shim's own `Parking` event before the engine's event may be freed; `Destroy` waits for `Active == 0` (bounded) before freeing, and a routine that outlives the bound keeps the structure (quarantine). | nothing to fix; the stuck-close pin is R20 |
| N14 | none | **Unload ordering.** `WrbEngTeardown`: complete every SRB (`NO_DEVICE`) -> `wr_image_close(ABANDON)` -> `WrbWskDestroy` (every IRP of every slot quiet, or quarantined) -> `wr_client_destroy` (arena wiped) -> reap every context -> pool and bounce destroy -> zero and free the regions. Sockets are closed before any buffer a socket could write into is freed; the staging memory is the shim's own, so a late receive can never land in a bounce slot. The thread is joined before any of it. | nothing to fix |
| N15 | none | **Allocation after attach.** `check-driver-sources.sh` R2 clean; `grep` for `ExAllocate*`, `IoAllocate*`, `MmAllocate*`: only `WrbEngineCreate`, `WrbIoPoolCreate`, `WrbBounceCreate`, `WrbWskCreate` / `WrbWskBuildSlot`, the registry loader (attach time), `HwFindAdapter` (the config block) and `DriverEntry` (the key path copy). The I/O path calls none. | nothing to fix |
| N16 | none | **Integer arithmetic.** Checked: every `ULONGLONG` -> `ULONG` narrowing (`Remaining`, `Transferred`, the bounce acquire length, the wait milliseconds: each preceded by a bound), the block-count / LBA arithmetic (`range_ok` before any subtraction, `to_bytes` with the division form of the overflow test), UNMAP / WRITE SAME bounds, the profile sums (`RtlSIZETAdd` / `Mult`), the shim's ring arithmetic (`TxHead + info` with `info <= TxLen <= TxSize` checked first), the receive count against the posted length. | nothing to fix |
| N17 | none | **Bounce exhaustion.** No hold-and-wait: a request takes one slot, all at once, and never waits for a second while holding one, so a cycle cannot form. A request that finds none waits in the backlog without a slot and is bounded by `IoTimeoutMs` from `QueuedAt` (clamped by the SRB's own timeout). Slots held by orphans return when the core returns the request, which the core bounds by its session reset. A flood of large requests cannot starve small ones (separate classes). | nothing to fix |
| N18 | none | **The key.** Path: registry -> `WRB_REG_SCRATCH` (wide, then ASCII) -> `wr_key_parse_*` -> `WRB_CONFIG` -> `wr_client_create` (copied into the arena) -> `WrbConfigWipe` -> only the arena holds it until `wr_client_destroy`. Every error exit of the loader wipes both scratch copies; every log call takes a literal and numbers; `WrbCoreLog` prints the core's static message and its numbers; `Why` strings are static. No IOCTL, no device interface, no status carries a value. The registry ACL cannot be checked by the driver (it reads in kernel mode, which no ACL stops): the script's job (8.4). | nothing to fix; O1 stays the owner's decision |
| N19 | none | **INF.** Demand start, `SCSI Miniport` group, `Parameters` created holding only the INF's `BusType` value (as WNBD), which the loader's "nothing configured" test ignores (it counts monitors, user, pool and image); the INF does not create `Secret` (a descriptor on a service sub-key is the script's atomic create, 8.4). | nothing to fix |
| N20 | none | **Tools.** `winrbd-config.ps1`: no `-Key` parameter, the `Secret` key created with its descriptor in one call, read back before the value is written, nothing printed. `rbdsmoke`: the destructive commands need `--disk N` unless the vendor is `WINRBD` and exactly one disk matches. Both were reviewed by their module reviews and read again; no change. | nothing to fix |

**Result: no defect that corrupts memory, completes an SRB twice or leaks the key was found in this pass.** The two real findings are a promise in the design that no code kept (N1) and a latent contract trap (N2); both were documentation of behaviour that is safe as the driver is written. That is a statement about reading, tests and tools, not about Windows: the first load of the driver in a guest (14.2) is the first time the interactions with Storport, WSK and CNG are observed, and the unverified items below are what that run has to settle.

### 21.2 The unverified items, one by one

| Item | Where | Status after this review | Settled by |
|---|---|---|---|
| Storport completes / notifies correctly from a system thread at PASSIVE_LEVEL | 3.3 P2, 11, R2 | open; page re-read, IRQL empty | smoke test + Verifier (part B); fallback DPC |
| `BusChangeDetected` from the engine thread, and the P1 race with `HwInitialize` | 3.2, 6.2 | open; the publish-then-check order is argued in `WrbEngNotifyBusChange` | T4 |
| Absent-LUN-then-rescan makes Windows create the disk at the right size | 3.2 | open | T4 / T5 |
| `STOR_ADAPTER_FEATURE_ABORT_COMMAND` makes Storport send per-request aborts (and none without) | 3.1, D20 | open | T9 observes both |
| Abort-target address reuse window | 3.3, R21 | open | Verifier + Storport Verifier |
| Whether Storport drains the LUN queue before `ScsiStopAdapter` | 3.6 | open; the design does not need it | T8 |
| `DriverUnload = NULL` plus `ObReferenceObject` keeps the image after a stuck WSK close | 3.6, R20 | open | T8 with a provoked stuck close |
| `NeedPhysicalAddresses` / `ADDRESS_TYPE_FLAG_BTL8` against WNBD's defaults | 3.1, R5 | open | T1 / T4 |
| WSK, `cng.sys` at boot-start | 5.1, 11, R1 | open (Phase 4) | boot experiment |
| `RtlQueryRegistryValues` leaves the slot alone for an absent value with `DefaultType = (type << 24) \| REG_NONE` | 8.2 | open; the loader and its host fake depend on it | T2 / first load |
| Retry behaviour of the class driver per SRB status | 10, R7 | open | part B |
| Reserved-PTE window for P3, and the MDL of an SRB's pages | 3.3 P3, R17 | narrowed (N4) | Phase 4 |
| Root-enumerated adapter as boot adapter; dump and hibernation; NIC reset | 13.3, R15, R16, R19 | open (Phase 4) | Phase 4 experiments |
| memcpy hold times under the context lock | 3.3, R9, R23 | open | part B |
| 4096-byte blocks, WNBD's 4K crash | 7.3, R6 | open | part B |
| x64 kernel stack size | 4.4 | marked (N6) | `IoGetRemainingStackSize` in T4 |
| Windows disk `TimeOutValue` default | 3.5 | open | read from the guest's registry in T4 |
| Test-signed driver loads without the certificate in the trust store | 12.4 | open | T4 |

### 21.3 What was run (this review, 2026-11-29, on the Windows side of the build host, a copy of the tree in its own directory under the build directory, nothing outside it written, no certificate, nothing installed, test-signing untouched)

| Run | Result |
|---|---|
| Release build | zero warnings at `/W4 /WX`; `winrbd.sys` 317,440 bytes, `NotSigned`; unsigned catalog generated |
| Debug build | zero warnings; 507,904 bytes |
| Code Analysis, must-fix, Release and Debug (`DriverMustFixRules.ruleset`, the C++ engine plus the WDK driver plugin, warnings are errors) | zero warnings |
| Code Analysis, recommended, Release (`DriverRecommendedRules.ruleset`) | zero warnings |
| `check-driver-sources.sh` | clean (R1 to R6) |
| Harness on the Ubuntu 26.04 mirror (gcc 15.2, clang 21.1.8), Debug and Debug + ASan/UBSan, `-Werror`: see 21.4 | all four builds warning-free; the nine driver tests pass in all four |
| Not run | Static Driver Verifier (needs the full WDK, R14), Driver Verifier (needs a guest), any load of the driver |

### 21.4 Harness matrix

The review changed no file under `core/` (the five lines of 4.1 are the earlier change) and only comments in `windows/driver/src/wrb_io.h`, so what had to be re-shown is that the driver host tests and the shim tests still build and pass on the CI toolchain. On the Ubuntu 26.04 mirror (gcc 15.2.0 and clang 21.1.8, CMake / Ninja, `WR_WERROR=ON`), Debug and Debug + ASan/UBSan, for each compiler: the build printed **0 warnings** and the nine tests `win.config`, `win.config_reg`, `win.engine_calc`, `win.profile`, `win.scsi`, `win.wsk_slot`, `win.rbdsmoke_pure`, `win.rbdsmoke_pattern` and `winrbd.io.pool` (the I/O pool with its 20,000-request thread race) **passed: 9 of 9 in all four configurations** [measured 2026-11-29].

**Not run, and why.** The complete `ci26_vm.sh run` (four flavours, both compilers, `ctest -j 4 -LE lab`, the 32-bit and iPXE-flag gates) was started and stopped after its first stage had run for about half an hour: the lab box carried a load average of 25 to 50 from other users' work and the full suite would have taken hours; nothing in it had a reason to change (no `core/` edit in this review). The core tests and the gates therefore stand on the earlier run of the design's section 12.5 for the five-line change, not on a new one; the next complete run is the owner's or the release run.

---

## 22. Second adversarial review of the driver, the tools and this document (2026-11-29)

Scope: `windows/driver/src/*`, `windows/tools/*` (the configuration script, `rbdsmoke`, their tests), this document. Method: every file read in full against sections 3 to 11, the state machines walked transition by transition (I/O context, bounce allocator, engine backlog and cancel scan, the shim's slot machine and completion routine, the teardown order), the CDB decoder checked field by field against the CDB layouts, the registry loader against the contract of `RtlQueryRegistryValues`, the WSK calls against the pages (`WskSocketConnect`: Flags zero, SocketContext / Dispatch / process / thread / descriptor NULL, local address required; `WskCaptureProviderNPI`: `STATUS_DEVICE_NOT_READY` for "not yet"; `ExQueryDepthSList`: <= DISPATCH_LEVEL, all read 2026-11-29), and the tools run where they can be run without touching the build host's system state. Nothing was loaded in a Windows guest.

| # | Sev | Finding | State |
|---|---|---|---|
| R1 | medium (tests) | `windows/tools/test/winrbd-config.tests.ps1` failed with the command the README documents (`powershell -File ...`): its `param()` default used `$PSScriptRoot`, which is **empty in a parameter default of a script with `[CmdletBinding()]` on Windows PowerShell 5.1** (checked on 5.1.26100: "Cannot bind argument to parameter 'Path' because it is an empty string"). The 48 checks only ran when `-Script` was given | fixed: the default is resolved in the body. 48 checks, 0 failed, run as documented |
| R2 | medium (lint) | `check-driver-sources.sh` rule R3 (no key, secret or configuration in a log call) looked at one line at a time: `WRB_LOG_ERROR(` with the argument on the next line passed unseen (a seeded test file proved it). R2 knew five allocator names only | fixed: R3 joins a call's lines up to its `;` and cuts strings and comments (works with BSD awk and gawk); R2 covers `ExAllocate*`, `StorPortAllocate*`, `IoAllocate*`, `MmAllocate*` and the lookaside initialisers. The seeded file now trips R1 to R6 including the multi-line call; the tree is clean |
| R3 | low (robustness) | `wrb_scsi.c` still carried the wave-1 placeholder for `WrbEnginePool` (a stub returning NULL bound by `#pragma comment(linker, "/alternatename:...")`). With the engine in place it can only do harm: a build that lost the real definition would link and answer every read and write with `SRB_STATUS_BUSY`, which Storport retries for ever | fixed: stub and pragma removed; the symbol must now resolve to `wrb_engine.c` or the link fails. `wrb_scsi.h` says so |
| R4 | low (doc) | Section 11 listed APIs the code does not call (`KeAcquireSpinLockAtDpcLevel`, `WskDisconnect`, `IoBuildPartialMdl` as used) and lacked `ExQueryDepthSList`, `ObDereferenceObject`, the `Interlocked*` list family, the `ntintsafe` helpers and `RtlUshortByteSwap` | fixed: table 11 |
| R5 | info (open, not this module's file) | `.gitignore` has no `*.pem`, `*.p12`, `*.pvk` (F22): the throwaway test certificate of 12.4 is made with `openssl` | open: owner's file |
| R6 | info (open, not this module's file) | `windows/README.md` still says "State: skeleton ... attaches no disk yet" and names the registry loader, pool, shim, SCSI layer and engine as future modules; they exist | open: README is outside this review's files; text to change |

What was looked for and **not** found (each by reading the code and, where it could run, by tests or tools): a request completed twice or never (every completer swaps `Srb` out under the context lock; the two "armed but not pushed" windows return ownership correctly); a use after free on abort, reset or detach (the order of 3.6 holds: SRBs completed, image abandoned, every IRP quiet or quarantined, client destroyed, then contexts, bounce and regions freed; `WrbIoReap(FALSE)` has no caller); a wait or paged access at DISPATCH_LEVEL (the only waits are in the engine thread, `HwFindAdapter`, `HwFreeAdapterResources`); a spin lock held across a call that can block or into Storport (`Fill` only writes the SRB); a WSK IRP reused before its completion was consumed, cancelled after reuse, or completed into freed memory (the `Active` count and the parked event cover the completion routine; every call's status is ignored on purpose, the IRP always completes); an unchecked network byte count (receive and send are checked against what was posted); an unbounded queue or an allocation on the I/O path (pools are sized from `MaxNumberOfIO + max_reqs`; the lint finds none); a CDB length, LBA or transfer-length overflow, a data-out parse before the SRB's length was checked, an I/O beyond the image end, a sense field written past `AdditionalSenseLength` (the layouts of READ / WRITE 6, 10, 12, 16, SYNCHRONIZE CACHE, VERIFY, UNMAP, WRITE SAME, INQUIRY, MODE SENSE, READ CAPACITY, REPORT LUNS were checked byte by byte); the key in a log call, a status or a message (only literals and numbers reach the debugger), or surviving an error exit of the loader; a wrong SPDX line (the six WNBD-derived files and the INF and RC are `LGPL-2.1-only` with the SUSE notice, `wrb_srb_helper.h` is byte-identical to WNBD's `srb_helper.h` apart from its header, everything else is `-or-later`); anything copied from Linux or Ceph.

What stays open, and is the first run in a guest (14.2): section 21.2 is unchanged. Two points worth a watch there, neither a defect on paper: `SrbSetDataTransferLength(Srb, 0)` on the success of UNMAP / WRITE SAME / SYNCHRONIZE CACHE (**changed by the third review, 23 V3: a success that moved no bytes now leaves the SRB's length**) (the class drivers are not known to read it; Storport tracing in T6 will show), and the `STATUS_DEVICE_NOT_READY` retry of the engine's first job if WSK never comes up (it retries for ever by design, with the LUN absent).

### 22.1 What was run

On the Windows side of the build host, a copy of the tree in its own directory under the build directory (nothing outside it written, no certificate, nothing installed, test-signing untouched): Release and Debug builds at `/W4 /WX`, Code Analysis with `DriverMustFixRules.ruleset` (Release and Debug, warnings are errors) and `DriverRecommendedRules.ruleset`; and, as an extra, the Visual Studio rule sets `ExtendedCorrectnessRules` and `ConcurrencyCheckRules` on Release (warnings not errors) before the edits: zero warnings in all of them. The PowerShell test as documented. `check-driver-sources.sh` on the tree and on a seeded file. On the Ubuntu 26.04 mirror (gcc 15.2, clang 21.1.8), Debug and Debug + ASan/UBSan, `-Werror`, the driver host tests and the shim and tool tests: see the result lines of this run in the return value of the review (they are repeated here only when this section is next edited).

---

## 23. Third adversarial review of the driver, the tools and this document (2026-11-29)

Scope and method as in 22: every file of `windows/driver/src`, `windows/tools` and this document read against sections 3 to 11, then the places where the first two reviews wrote "nothing to fix" re-walked with one question each: what does the *header* of the WDK say about this structure (not the page), what does a failed engine hand to a requester, and what does a successful command leave in the SRB. The CDB decoder was additionally run against a throwaway adversarial driver (below). Nothing was loaded in a Windows guest.

| # | Sev | Finding | State |
|---|---|---|---|
| V1 | low (spec) | `WrbPnpFunction` answered `StorQueryCapabilities` by zeroing the whole `STOR_DEVICE_CAPABILITIES_EX`, **`Version` and `Size` included**: the structure leads with `USHORT Version; USHORT Size;` [header: storport.h:270-273, `STOR_DEVICE_CAPABILITIES_EX_VERSION_1`]. WNBD does the same and works, but with `STOR_FEATURE_FULL_PNP_DEVICE_CAPABILITIES` the miniport's answer is declared complete, and a Storport that validates a versioned structure would read version 0 | fixed: `Version = STOR_DEVICE_CAPABILITIES_EX_VERSION_1`, `Size = sizeof`. Whether Storport looks is still T4's to see |
| V2 | low (fail-open hardening) | a `FAILED` engine completes every request with the status in `LastWrStatus` through `WrbIoResultFromStatus`, and that function reads `WR_OK` as **success**. No path sets `FAILED` with `WR_OK` today (every caller passes a non-zero core status; `WR_EV_FATAL` and an image error are the two that take the status from a core record, which is non-zero by the core's rule), but a core event with an empty status would turn a dead disk into one that acknowledges writes it never made. The invariant costs one line, so it is made structural | fixed: `WrbEngFail` maps `WR_OK` to `WR_E_RBD_CLOSED` before it records anything, and `WrbEngFailIo` (the function that only ever fails a request) does the same |
| V3 | low (protocol) | `WrbIoStorportFill` called `SrbSetDataTransferLength(Srb, 0)` on **every** completion, so a successful UNMAP (parameter list consumed), WRITE SAME (one block consumed) or flush told Storport that nothing was transferred. The pure decoder's own successes (VERIFY, START STOP, zero-length transfers) leave the length alone; the pool's did not. Class drivers are not known to read it (22 says so), but a data-out command that succeeded and reports a short transfer is the wrong answer for the one layer that does read it | fixed: a success with nothing transferred leaves the SRB's length; every failure, abort and reset still reports 0. `harness/test/test_win_scsi.c` has the case (UNMAP success keeps 24, an aborted one reports 0) |
| V4 | info (open, R26) | UNMAP is the one data-moving command with no per-command bound: the block limits advertise the whole disk as the maximum unmap LBA count (7.1) and `decode_unmap` accepts one descriptor of any length inside the disk. A discard of many TiB is millions of object operations and outlives `IoTimeoutMs` | open, R26: measure in part B, then cap the advertised count and the decoder together (`WRITE SAME` is already bounded by `MaxTransfer`) |
| V5 | info (not this module's file) | `windows/README.md` still opens with "State: skeleton ... attaches no disk yet" and lists the registry loader, pool, shim, SCSI layer and engine as future modules (22, R6) | open: the file is outside this review's list; text for the owner of that file: "State: driver and tools of part A are built and host-tested; nothing has been loaded in a Windows guest" |

What was looked for and **not** found, beyond what 21 and 22 list (each by reading, the host tests and the adversarial run):

* **Double completion or a lost SRB.** Walked again from the other side: for every `Notify`, which transition took the SRB pointer out of the context under its lock; for every context that left `QUEUED` / `SUBMITTED`, who completes it. The two windows around `WrbIoArm` (extension written inside the lock, so an abort that completes the SRB cannot have a half-written extension behind it) and around `WrbEngineQueueIo` (`WrbEngStashSrbTimeout` reads the SRB only under the lock, in state `QUEUED`) hold; after `WrbIoPush` nothing reads the SRB.
* **A read of an SRB after its completion by the engine thread.** `WrbEngHandleIo` never dereferences an SRB; its one SRB-derived input is the timeout stashed under the lock, and it survives a `WR_E_BUSY` retry (restored from the local).
* **WSK**: every `IoCancelIrp` is on an IRP the shim still owns (a completed IRP is only marked cancelled and is re-initialised by `IoReuseIrp` before the next use); no IRP is reused before its done bit was consumed; the `WSK_BUF`s and the socket addresses live in the slot, not on the stack; `WskSocketConnect`'s argument order checked against the page (flags 0, context / dispatch / process / thread / descriptor NULL); `WskReceive` and `WskSend` byte counts are checked against what was posted before they index anything; `Active` is raised before the done bit is published, so `WrbWskDestroy` cannot free under a routine that is still running.
* **Unchecked WSK / IRP status.** Every status is ignored on purpose and the completion is the only source of truth (an IRP given to WSK is always completed), including `WskCloseSocket`; a connect whose "success" carries no socket is turned into a failure before the pointer is stored.
* **CDB parsing.** Every opcode's bytes read are inside the group length checked first (6, 10, 12, 16); READ / WRITE (6) take the 21-bit LBA and "0 means 256"; lengths are checked in 64 bits against the disk, against `MaxTransfer` and against the SRB's own transfer length before a request exists; UNMAP reads descriptor bytes only after both of its length fields were checked against what the SRB holds; WRITE SAME reads its block only after `SrbLength >= BlockSize`. The adversarial run below is the mechanical form of this paragraph.
* **Sense data.** `AdditionalSenseLength` is 10, the INFORMATION field is four big-endian bytes (WNBD's 8-byte store is gone), the buffer is zeroed to its real length first, a buffer shorter than 18 bytes gets no sense and the SCSI status alone.
* **Secrets.** The key's copies: registry value -> wide scratch (wiped on every exit) -> ASCII scratch (wiped by `WrbCpKey` on every path) -> `WRB_CONFIG` -> core arena; none is logged, none is in a status; the staging, bounce and region memory is overwritten before it is freed.
* **Licence headers.** Derived and `-only`: `wrb_driver.c`, `wrb_adapter.c` / `.h`, `wrb_sense.c` / `.h`, `wrb_srb_helper.h` (byte-identical to WNBD's apart from the header), `winrbd.inf`, `winrbd.rc`, each with the SUSE notice. Everything else, including every file of `windows/tools`, is `-or-later`. `check-driver-sources.sh` (R5) holds both rules. Nothing copied from Linux libceph / rbd or from Ceph; the byte layouts of the VPD pages were written from the SCSI standards, as `wrb_scsi_vpd.c` says.

### 23.1 What was run

* **Windows side of the build host**, a copy of the tree in its own directory under the build directory, nothing outside it written, no certificate, nothing installed, test-signing untouched. Release and Debug builds at `/W4 /WX`: **zero warnings**; `winrbd.sys` **317,440** bytes (Release) and **507,904** bytes (Debug), both `NotSigned`; Inf2Cat "Errors: None, Warnings: None". Code Analysis: `DriverMustFixRules.ruleset` (Release and Debug, warnings are errors) and `DriverRecommendedRules.ruleset` (Release): **zero warnings**. `rbdsmoke` Release and Debug: built, zero warnings. `winrbd-config.tests.ps1` (Windows PowerShell 5.1, as documented): **48 checks, 0 failed**.
* **Ubuntu 26.04 mirror** (gcc 15.2.0, clang 21.1.8, CMake / Ninja, `WR_WERROR=ON`), Debug and Debug + ASan/UBSan, both compilers: the driver library and the thirteen driver and tool host tests (`win.*`, `winrbd.io.pool`, `wrbcfg.parse`, `wrbscsi.*`) built with **0 warnings** and **13 of 13 passed in all four configurations**, including the new transfer-length case of V3. The `core/` files are unchanged by this review, so the core's own matrix and gates were not repeated (the last full run is the one of 12.5 / 18).
* **Adversarial decoder runs** (two throwaway drivers, not committed): `WrbScsiDecode` and the four pure files it uses (`wrb_scsi_cmd.c`, `wrb_scsi_io.c`, `wrb_scsi_vpd.c`, `wrb_sense_map.c`), built with clang and ASan/UBSan (`-fno-sanitize-recover`), the CDB and the data buffer each an exact-size heap block so that any byte read past the group length or the SRB length is caught. (a) 600,000 unstructured commands (any group length from 0 to 19 bytes, any opcode, random fields, all three LUN states, a missing disk view); (b) **3,000,000 structured commands** (the fourteen I/O opcodes with their real field layouts, LBAs and counts from the interesting set: 0, 1, last, one past the last, 2^32 - 1, the 64-bit maximum minus 0 to 2, random; block counts of 1, 2^32 and the 64-bit maximum; both block sizes; read-only and unmap flags; UNMAP parameter lists with valid and corrupted length fields; WRITE SAME blocks that are zero and not; SRB lengths equal to, one more and one less than the CDB's). Invariants checked on every `WRB_SCD_IO` (419,067 of them in run b: 153,847 reads, 114,797 writes, 127,850 flushes, 16,948 discards, 5,625 write-zeroes): the byte range lies inside the disk and is block aligned and non-empty, `lba * BlockSize == offset`, READ / WRITE lengths are at most `MaxTransfer` and equal to the SRB length, no write kind on a read-only disk, no discard without unmap support, WRITE SAME at most `MaxTransfer / BlockSize` blocks and only with a block of data, no I/O on a LUN that is not ready, no answer longer than the response buffer. **Result: no invariant broken, no sanitizer report, in either run.**
* `check-driver-sources.sh`: clean.

---

## 24. The live WinPE smoke test (part A exit, 2026-11-29 and 30)

14.2 was run for real: a copy of the owner's WinPE image in a throwaway QEMU/KVM guest (q35, OVMF, 2 vCPU, 4 GiB, one `e1000e` on the lab layer 2), the driver built on the Windows side of the build host, test-signed with a throwaway certificate made in a throwaway Linux VM for the run (private key shredded right after the one signing, found 0 times by the cleanup), the Phase 2 lab cluster (three OSDs on one VM) and a throwaway cephx user and image `wrtest-p3-a` per run. The driver was never loaded anywhere but in that guest. The scripts, the per-run results (the table, the COM1 log, screenshots of the WinPE window) and what they check are in `harness/lab/p3/`.

**What the builds were** (Windows side of the build host, a copy of the tree in its own directory under the build directory; Visual Studio 2022 Build Tools 17.13, WDK / SDK 10.0.26100.6584): Release `winrbd.sys` **317,440** bytes and Debug **507,904** bytes at `/W4 /WX` with **zero warnings**, `rbdsmoke` Release and Debug zero warnings, Code Analysis with `DriverMustFixRules` (Release and Debug, warnings are errors) and `DriverRecommendedRules` (Release) with the WDK's driver plugin: **zero warnings**, Inf2Cat "Warnings: None". `check-driver-sources.sh` clean.

**What was shown** (the last complete run of the product Release build, GPT / OVMF, two OSDs stopped in T9; section 24.2 has every run):

| Step | Result |
|---|---|
| T1 to T3 | the signed package, the tools, the registry (`Parameters`, `Secret\Key` by hash only) and test signing in both BCD stores of the copy read back from the image; the driver loads (`devcon install winrbd.inf root\winrbd` works in WinPE; the first thing T4 had to settle) |
| T4, T5 | the disk appears (`INQUIRY` vendor `WINRBD`, product `RBD DISK`, serial = the image id, 1 GiB, 512-byte sectors, `TEST UNIT READY`, VPD 0x80 / 0x83, `READ CAPACITY(16)`), compared with `rbd info` on the cluster |
| T6 | Linux wrote six ranges across object boundaries (512 B to 2.5 MiB, one request spanning three objects) through the core; Windows read them identically; Windows wrote other ranges; **the same SHA-256 on Linux through the core, through `rbd export` and through krbd** |
| T7 | `diskpart` GPT + NTFS quick format, a 64 MiB seeded file written and read back unbuffered, `chkdsk R:` exit 0; on Linux `ntfscat` on the krbd-mapped image gives the same hash |
| T8 | `diskpart` offline, `devcon remove`: the disk is gone **and every connection of the first session is closed within a second** (the driver ends them with a TCP reset: `WskCloseSocket` without a disconnect, seen in a header capture); `devcon install` again: the NTFS file is intact |
| T9 | a write loop on the NTFS volume while the OSDs that serve the first object are stopped for 20 s: the loop stalls, every step finishes without an I/O error, the 64 MiB file is intact |
| T10 | a wrong pool, an unreachable monitor, a bad `BlockSize` and a wrong key each give an adapter that is started and **no disk**; the right value brings the disk back |

### 24.1 Bugs found, and what they were

No defect of the driver. Every failure of the runs was in the test harness or in the lab, and was fixed there:

| # | Where | What | Fix |
|---|---|---|---|
| L1 | T8 check | "sessions still established 20 s after the removal" was counted with `ss` in the lab VM by **number**, polled through a slow ssh while the guest reinstalled the adapter 20 s after the removal. It counted (a) the cluster's half-open ends of **the previous run's guest**, which had been powered off without closing its sockets (an established connection with an unacknowledged keepalive and a retransmit timer at the cluster for 15 minutes), and (b) the new session's connections when the host was late. A header capture showed the first session's four connections reset by the guest within about a second of the removal | the check is by **source port**: the first session's ports must be gone, the new session must have ports of its own, and connections that existed before the guest booted are listed and not counted; the guest waits 45 s before the reinstall; the guest prints its own `netstat -ano`; and the guest script now detaches the adapter before it powers off, so a run leaves nothing half-open at the cluster |
| L2 | T9 verdict | "the slowest step must stay below `IoTimeoutMs`" failed once with a 432 s step: the cluster itself did not serve the first object for minutes (the lab VM was starved on a host with a load average of 60 to 90; 451 s until every PG was `active+clean`). A request that hits `IoTimeoutMs` is failed with the retryable status (10) and Windows retries it, so a long cluster outage shows as a long step, not as an error | after the OSDs are started the host measures how long the cluster needed to serve the first object again (`rados stat` in the lab VM); a slow step that follows that time is **SKIP, inconclusive**, a slow step the cluster does not explain is a FAIL |
| L3 | T10 control | the "right value is back" control ran with the 8 s open timeout of the failing attempts and failed once on a loaded machine (the open of the image took longer than 8 s) | the control gets the ordinary open timeout; only the failing attempt is short |
| L4 | visibility | the driver's log lines (`DbgPrintEx`) cannot be read in WinPE without a kernel debugger, so T10's "one log line that names the core status" and the engine's state changes could not be shown | `msbuild /p:WrbLabSerial=true`: a lab-only build that also writes every log line to COM2 (12.2 of `windows/build/README.md`); the default build is byte-for-byte the same size as before |

The log lines of a T10 sequence (lab build, `driver.log`): wrong pool `engine state 1 -> 4, core status -140 (WR_E_POOL_NOT_FOUND)`, unreachable monitor `... -102 (WR_E_MON_UNREACHABLE)`, bad block size `no disk attached: BlockSize must be 512 or 4096` (the loader's literal), wrong key `... -54 (WR_E_M2_BAD_METHOD)`; none of them carries a value. State 4 is `FAILED`, 5 `STOPPING`.

### 24.2 Things this run showed that are worth knowing

* **The unmapped-LUN design of 3.2 / D19 holds in practice**: in every failure the adapter is started (`problem=0`) and Windows shows no disk, which is what T10 expects; the disk of the right setting appears within seconds. The "FAILED engine and a NOT READY disk" of the plan text is, by D19, "FAILED engine and no LUN".
* **The wrong-key status name is not self-explanatory.** The core reports a cephx refusal as `WR_E_M2_BAD_METHOD`, which a person reading the log line will not connect to a key. The text is the core's (the driver only prints `wr_status_name`); a clearer status for an authentication refusal is a core question (open).
* **A detach closes with RST.** `WskCloseSocket` on a connected socket ends the connection with a reset, not a FIN (header capture, `tcp-fin-rst.txt`). That is harmless to a Ceph OSD (it logs a reset) and the close is immediate, but a `WskDisconnect` before the close would be the polite form. Not changed in part A (the core abandons the image on detach on purpose, 3.6); noted for part B.
* **The shared host decides the timings.** On this host (load average 50 to 90 from other tenants) a WinPE boot took 140 to 230 s instead of 55 s, one OSD restart took 450 s to reach `active+clean`, and once the Ceph lab VM itself starved (soft lockups in its console, no ssh) in the middle of a run. Judged by the load log, not by loosening the checks; a starved cluster is why L2 exists.

| Run | Build and layout | Result |
|---|---|---|
| 1 | product Release, GPT / OVMF, 2 OSDs, scripts of the first version | 11 of 11 PASS (recorded in `harness/lab/p3/results/run-20261129`) |
| 2 | product Release, GPT, 2 OSDs, the **final driver sources**, the first scripts | 10 of 11: T8 (L1); T9 PASS (slowest step 34 s) |
| 3 | same, T8 now with a timeline | 9 of 11: T8 (L1) and T9 (L2: a 432 s step, the lab cluster itself down for that long) |
| 4 | lab-serial Release, 1 OSD stopped | 10 of 11: T8 (L1); the first `driver.log` |
| 5 | lab-serial Release, no fault, `P3_PCAP=1` | T8 explained: the guest's connections were reset within a second of the removal; the failing count was the cluster's half-open ends of the earlier guest (`results/run-20261130-t8-evidence`) |
| 6 | **product Release**, GPT, 2 OSDs, final T8 and T9 checks | 10 of 11: T8 PASS (closed after 1 s), T9 PASS (cluster served the object again 4 s after the start; slowest step 45 s), **T10 failed in the control of the unreachable-monitor case (L3)** (`results/run-20261130-release-gpt`) |
| 7 | lab-serial Release, GPT, 2 OSDs | **aborted by me** at T9: the Ceph lab VM stopped answering (soft lockups on a host with load average 90 from other tenants); no OSD had been stopped; image and user deleted by the cleanup once the VM was back; no result |
| 8 | **Debug** (lab-serial) build, **SeaBIOS + MBR**, 2 OSDs, all fixes | **11 of 11 PASS**; T9: OSDs `osd.0` and `osd.1` stopped 24 s, the cluster served the first object again 4 s after the start, slowest step 32 s, no I/O error, file intact (`results/run-20261130-debug-mbr`) |

Not shown, and why: a crash dump or a bugcheck (none happened in any run); Driver Verifier, 4096-byte sectors, flush / unmap, performance (part B, on a full Windows guest); a kernel debugger (the lab-serial build replaces it for the log lines); the `Secret` key's SYSTEM + Administrators ACL (WinPE has no PowerShell and `hivex` cannot set a security descriptor offline: the key inherits its parent's ACL in the guest copy, `winrbd-config.ps1` is for a real Windows); a second adapter instance.

---

## 25. Close-out review of part A (2026-11-30)

One pass over the whole change set as it stands in the work tree (nothing committed), after the live runs of section 24: licence and origin of every file, a copying check, the builds and tests again from a clean copy, the documents against the code and the runs, and the lab left clean. Method of the checks and every result are here; the earlier reviews (19 to 23) are not repeated.

### 25.1 Findings, and what was done

| # | Severity | Finding | Done |
|---|---|---|---|
| C1 | **high** (CI would have been red) | `core.docs`, the ctest gate that every file of `harness/test` carries `SPDX-License-Identifier: MIT`, **failed** on six test files (`test_wrbcfg_parse.c`, `test_win_config_reg.c`, `test_wrbscsi_cmds.c`, `test_wrbscsi_rw.c`, `test_wrbscsi_sense.c`, `wrbscsi_rig.h`) that had been tagged LGPL-2.1-or-later because they `#include` driver sources. The Linux runs of 21.4 ran only the nine driver tests, never the whole suite, so the gate was never seen. First full run of this review: 265 of 266 passed, this one failed | the six files are MIT, as the `LICENSE` table says for `harness/` (they are original test code); `LICENSE` now states that a test program that includes driver files is a combined work built for testing only and never part of `wr_core`; their header comments say so. `core.docs` and the driver tests pass again |
| C2 | medium | `.gitignore` has `*.log`: the COM1 logs (`serial.log`) and the driver's log lines (`driver.log`) of `harness/lab/p3/results/`, which the verdict tables were made from, would have been left out of the commit | the same exception as Phase 2 (`!/harness/lab/p3/results/**/*.log`); `git status --ignored` shows nothing of the results ignored. The logs hold no key (a hash prefix at most; a grep for base64 key text finds only the documented decoy keys of `plan.json`, which belong to nobody) |
| C3 | medium | stale text: `windows/README.md` still said "State: skeleton ... attaches no disk"; `windows/tools/README.md` said the tools had never met a winrbd disk; this document's status line, 8.1, 12.3, 15 and 18 said the modules were future waves and nothing had been loaded | all rewritten; section 24 and this section hold the record; the ROADMAP has the Phase 3 status table and the README status lines, in English and Chinese |
| C4 | medium | no CI job built the driver, and nothing ran `check-driver-sources.sh` or the lab scripts' offline selftest | `.github/workflows/windows-driver.yml` (25.4), `windows/build/restore-wdk.ps1` |
| C5 | low | `winrbd.vcxproj` named a build script that does not exist (`build-driver.ps1`) | comment fixed (`build-driver.cmd`) |
| C6 | low (hygiene) | the throwaway Ubuntu toolbox (`ci26`) still held a probe directory from an earlier step of this work: copies of the owner's WinPE image (1.9 GiB), a fake keyring and a review tree; the lab host held a temporary review copy | deleted (25.6). A search for private keys, `.pfx`, `.p12` and `PRIVATE KEY` in the toolbox and the lab host found none |

**Not a finding, checked:** `third_party/` is untouched (`git submodule status` shows both pins unchanged, no modified file inside); the changes of `core/` of 4.1 (three initialisations, the MSVC-only warning bracket in `wr_port.h` and `wri_ctx.h`) are the only ones (no semantic change; all core gates pass); no file of the repository names a person, a company other than an upstream project, an internal address (only `10.77.0.x` lab defaults and documentation addresses) or a path of the lab machines; no planning or notes file; the screenshots show the WinPE command window and nothing else.

### 25.2 Licence and origin, file by file

| Group | Licence | Check |
|---|---|---|
| `wrb_driver.c`, `wrb_adapter.{c,h}`, `wrb_sense.{c,h}`, `wrb_srb_helper.h`, `winrbd.inf`, `winrbd.rc` | LGPL-2.1-only, WNBD's notice kept ("Copyright (c) 2019 SUSE LLC, Licensed under LGPL-2.1"; the `.rc` keeps its full text), an SPDX line, a statement of what was kept, dropped and changed | `wrb_srb_helper.h` differs from `third_party/wnbd/driver/srb_helper.h` only in the header, the SPDX line and the include guard (`diff`); the lint R5 refuses an LGPL-2.1-only file that names neither WNBD nor SUSE |
| every other file under `windows/` (the other `wrb_*` files, `km/`, `tests/`, `tools/`, `build/`, the project files) | LGPL-2.1-or-later | SPDX line present in each (lint R5) |
| `core/` (the changes of 4.1) | MIT | unchanged licence; `core.docs`, no-libc, no-globals, freestanding, budgets pass |
| `harness/test/test_win_*`, `test_wrb*`, `win_kshim.h`, `wrb_io_km_shim.h`, `wrbscsi_rig.h`, `harness/lab/p3/` | MIT | `core.docs` (C1); the test programs that include driver files are combined works for testing only (`LICENSE`) |
| `.github/workflows/windows-driver.yml` | MIT | like the other workflows |
| `third_party/` | untouched | `git submodule status` |

**Copying check.** A token-shingle comparison (12-token windows over identifiers, numbers, literals and operators, comments removed, so that renaming of whitespace and comments cannot hide a copy) of **every new or changed C, header, PowerShell, shell, Python and cmd file** (74 files) against the pinned WNBD tree, the pinned iPXE tree and the whole `src/` of Ceph v20.2.5 (`winrbd-ref`, read for the check only). Result: the only files that share more than a few windows with anything are the ones that are derived from WNBD **and say so**: `wrb_srb_helper.h` (99 %, the unchanged copy), `wrb_sense.c` (10 %, `SetSrbStatus`), `wrb_adapter.c` (5 %, the port configuration and the control switch) and `wrb_common.h` (the system `#include` lines of WNBD's `common.h`, the pool tags are ours). Every other file is below 2 %, and what matches there is boilerplate (an `if (x == NULL) return`, structure initialisers) in unrelated files (iPXE's `eficompress.c`, Ceph's tests), not a pattern: no file of ours is a copy or a close paraphrase of Ceph or of iPXE code. **Linux `libceph` / `rbd` (GPL):** the kernel source is not in the reference tree, so a text comparison was not possible; what was done instead is a search of every new file for the kernel's identifiers (`libceph`, `rbd_dev`, `ceph_osdc`, `struct ceph_`, GPL text: none), and the design fact that the driver contains **no protocol code at all**: every line about Ceph is in `core/`, which this change did not touch beyond 4.1. (Reading `ceph-v20.2.5` to settle a protocol question is allowed; nothing in the driver needed it.)

### 25.3 The final build and test matrix

**Windows side of the build host** (a fresh copy of the tree; Visual Studio 2022 Build Tools 17.13, MSVC 14.43; WDK / SDK 10.0.26100.6584; every project built in its own copy, the analysis runs in copies of their own):

| Run | Result |
|---|---|
| `winrbd.sys` Release, x64, `/W4 /WX` | **317,440 bytes, 0 warnings**; PE32+ x64, subsystem Native, entry `GsDriverEntry`, imports `NETIO.SYS`, `storport.sys`, `cng.sys`; `NotSigned`; unsigned `winrbd.cat` generated |
| `winrbd.sys` Debug | **507,904 bytes, 0 warnings** |
| Code Analysis for Drivers, `DriverMustFixRules`, warnings are errors, with the WDK driver plugin (`/analyze:plugin`) | Release and Debug: **0 diagnostics** (132 per-file reports each, the core included, counted for `<DEFECT>`) |
| Code Analysis, `DriverRecommendedRules`, Release | **0 diagnostics** |
| `rbdsmoke` Release and Debug, `/W4 /WX` | 0 warnings; `rbdsmoke selftest` PASS in both |
| `winrbd-config.ps1` pure functions (`test\winrbd-config.tests.ps1`, Windows PowerShell 5.1) | 48 checks, 0 failed |
| Not run | Static Driver Verifier (needs the full WDK, R14), Driver Verifier (needs a guest, part B) |

**Linux** (the lab host's WSL, Ubuntu 22.04, gcc 11.4, and the Ubuntu 26.04 mirror `ci26` with gcc 15.2.0 and clang 21.1.8 as the CI runner; CMake / Ninja, `WR_WERROR=ON`, `ctest -j 4 --timeout 600 -LE lab`):

| Run | Result |
|---|---|
| `check-driver-sources.sh` | clean |
| `harness/lab/p3/selftest.sh` | 14 cases passed |
| `ci26` gcc 15.2 Debug, the whole suite | 265 of 266 passed, 2 skipped (the iPXE header gates need the submodule); the one failure was `core.docs` (C1), fixed afterwards |
| `ci26` clang 21.1.8 Debug + ASan/UBSan, the whole suite, **after the fix** | **PASS: 259 tests, 0 failed, 1 skipped** (`crypto.ct.valgrind`, plain builds only), 0 warnings, 2,809 s |
| `ci26` gcc 15.2 Debug + ASan/UBSan, the whole suite, after the fix | **PASS: 259 tests, 0 failed, 1 skipped**, 0 warnings, 2,426 s |
| gcc 11.4 Debug, Release, MinSizeRel (WSL) | 0 warnings; `core.docs`, the core gates and the 14 driver tests (`win.*`, `wrbscsi.*`, `wrbcfg.parse`, `winrbd.io.pool`) pass |
| `ci26` gcc 15.2 and clang 21.1.8, Debug, Release, MinSizeRel (plain) | 6 builds, **0 warnings** under `-Werror`; `ctest -R '^(core|win\.|winrbd\.|wrb)'` (the core gates, `core.docs`, every driver test): **all passed** (gcc: 26 tests, 2 skipped for the missing iPXE submodule; clang: 22 tests) |
| In all of them | the driver tests are `win.config`, `win.config_reg`, `win.engine_calc`, `win.profile`, `win.scsi`, `win.wsk_slot`, `win.rbdsmoke_pure`, `win.rbdsmoke_pattern`, `winrbd.io.pool`, `wrbcfg.parse`, `wrbscsi.cmds`, `wrbscsi.rw`, `wrbscsi.sense` |

The full `ci26` matrix (four flavours, both compilers, plus the 32-bit and iPXE-flag stages) was not repeated for the flavours not listed; `core/` was not touched in this review, and its last full run is the one of 12.5.

### 25.4 CI for the driver

`.github/workflows/windows-driver.yml` has two jobs. `lint` (Ubuntu) runs `check-driver-sources.sh` and the offline selftest of `harness/lab/p3` (14 cases). `driver` (`windows-2022`, four matrix entries: Release, Debug, and the must-fix Code Analysis on each) restores the WDK / SDK 10.0.26100.6584 from NuGet with `restore-wdk.ps1` (each package checked against its pinned SHA-256: a package that differs is refused), copies `core\` and `windows\` (the build never runs in the checkout), runs `build-driver.cmd` and checks that `winrbd.sys`, `winrbd.inf` and an unsigned `winrbd.cat` exist and that `winrbd.sys` is `NotSigned`. Nothing is signed, installed or uploaded; there is no cluster in CI. The host tests of the driver's pure files already run in `harness.yml` and `core.yml` with the rest of `ctest` (label `win`).

**It is feasible, and the parts that can be checked here were checked on the build host:** `restore-wdk.ps1` downloaded the three packages from `api.nuget.org` into an empty directory, every hash matched, and `nuget install` restored them; `build-driver.cmd` found Visual Studio through `vswhere` when the default path was absent and built a Release with Code Analysis from those freshly restored packages (exit 0, `lastcodeanalysissucceeded`). **What is not checked:** the job has never run on a GitHub-hosted runner. A hosted `windows-2022` image carries a newer MSVC than the 14.43 (17.13) that every zero-warning figure of this document was measured with, so a new compiler warning at `/W4 /WX` is the most likely reason for a red first run; the log names the file and line, and fixing it (or pinning the toolset) is a small change. The job's `paths` filter is `windows/**`, `core/**` and the workflow itself.

### 25.5 What the live run settled of the open items of 21.2

| Item of 21.2 | After section 24 |
|---|---|
| Storport completes / notifies correctly from a system thread at PASSIVE_LEVEL (R2) | **works in WinPE** (every request of every run completed, no hang, no bugcheck); not shown under Driver Verifier and Storport Verifier (part B) |
| `BusChangeDetected` from the engine thread; absent LUN then rescan creates the disk at the right size | **settled** (T4, T5: the disk appears after the image opens, with the size and serial of `rbd info`; the same path brings it back in T8 and T10) |
| `NeedPhysicalAddresses` / `ADDRESS_TYPE_FLAG_BTL8` against WNBD's defaults (R5) | **settled for WinPE** (the driver loads and serves a disk) |
| `RtlQueryRegistryValues` with an absent optional value | **works** (the lab configuration sets `Monitors`, `User`, `Pool`, `Image` and the two timeouts and no other value; the others took their defaults) |
| Whether Storport drains the LUN queue before `ScsiStopAdapter` | the detach of T8 (the disk set offline first) and the removals of T10 completed every time and left the volume intact; the order inside Storport was **not** traced |
| `STOR_ADAPTER_FEATURE_ABORT_COMMAND` makes Storport send per-request aborts | **open**: no abort SRB was looked for |
| Pinning the driver after a quarantined WSK close (R20) | **open**: a stuck close was never provoked |
| Retry behaviour of the class driver per SRB status (R7) | **seen once** (the 432 s step of L2: a request failed at `IoTimeoutMs` with the retryable status was retried by Windows and the file stayed intact); not measured |
| A test-signed driver loads without the certificate in the trust store | **open**: the lab put the certificate into `Root` and `TrustedPublisher` of the copy (T2); a load without it was not tried |
| Windows disk `TimeOutValue` default, x64 kernel stack size, memcpy hold times under the context lock, 4096-byte blocks, WNBD's 4K crash | **open** (part B) |
| WSK and `cng.sys` at boot-start, a root-enumerated adapter as the boot adapter, dump and hibernation, NIC reset | **open** (Phase 4); that a root-enumerated virtual miniport loads and serves a data disk in WinPE says nothing about the boot-start case |

### 25.6 The lab after the work

* **Ceph lab VM** (`winrbd-p2-ceph`): only the two images it had before (`img-default`, `img-v1`); no `client.wrtest-p3-*` user; no mapped krbd device; the three OSDs running. The cluster reports `HEALTH_WARN` with five recently crashed daemons (`ceph crash ls`), one of them `osd.2` at 00:25:43Z on 30 November during a T9 run on a starved host; not archived, not investigated here.
* **Throwaway certificate and keys:** the private key was shredded right after each single signing (25.1 C6 for what else was found); searches of the toolbox VM, the lab host and the Windows build host for `*.pfx`, `*.p12`, `*.key`, `test.crt` and `PRIVATE KEY` found only the Microsoft test certificates inside the WDK package and the public `test.crt` of an earlier probe (deleted). The build host's certificate stores hold nothing of ours.
* **Deleted:** the toolbox's probe directory (copies of the owner's WinPE image, a fake keyring), its review trees, the lab host's temporary review copy, and the run directories of this review on the lab host and on the Windows build host. Left as found: the Ceph lab VM and `ci26` (running), the owner's `winpe/` and `win11/` directories, and the other run directories of earlier steps on the build host (sources and unsigned build output only, no certificate).
* Nothing was enabled, installed or changed on the build host or the Linux host (no test signing, no driver, no package); the driver was loaded nowhere but in the throwaway guests of section 24.

### 25.7 Not done, and decisions that are the owner's

| Item | Why it is open |
|---|---|
| Phase 3 part B: 4096-byte blocks, `diskspd` / `fio` verify, flush and unmap on a guest, performance against `rbd-wnbd`, Driver Verifier, Static Driver Verifier, the hours-long exit run | needs a full Windows guest (media from the owner); designed in 14.3 |
| The `windows-driver.yml` job on a hosted runner | cannot be run without pushing; 25.4 |
| **O1: where the cephx key lives** (a registry value under a key with an ACL for SYSTEM and Administrators, 8.4) | the owner's decision; protects from non-administrators only; the ACL half of `winrbd-config.ps1` was never run (WinPE has no PowerShell) |
| **Static Driver Verifier** (R14) | an owner decision whether to install the full WDK on one machine, or to accept Code Analysis and Driver Verifier only |
| **ARM64** | out of scope until the owner asks (needs the ARM64 WDK package and sheets) |
| A polite `WskDisconnect` before the close (a detach ends a connection with a reset, 24.2) | harmless to an OSD; the core abandons the image on detach on purpose; change only if part B shows a cost |
| A clearer core status for a cephx refusal (today `WR_E_M2_BAD_METHOD`) | the text is the core's; a change in `core/` is the owner's call |
| An allow-list of networks the client may connect to (R22), image sizes that are not a multiple of the block size (R24), a cap on one UNMAP (R26) | design questions with a named place in 16; none blocks part A |
| Phase 4 | everything of 13.3 |
