/* SPDX-License-Identifier: LGPL-2.1-only */
/*
 * Copyright (c) 2019 SUSE LLC
 *
 * Licensed under LGPL-2.1 (see LICENSE)
 *
 * winrbd: derived from scsi_driver_extensions.c, scsi_function.c and the PnP capabilities of WNBD 0.7.0 (third_party/wnbd/driver).
 * Kept: the storport callbacks, the port configuration, and the SRB function switch. Dropped: the user-space device interface, the
 * device list and its locks, the firmware IOCTL stub, HwProcessServiceRequest. Changed: one fixed LUN; reset and abort go through the
 * engine instead of draining WNBD's own queues; the device reports itself non-removable. Added by the engine module: the dump-mode refusal,
 * the idempotent restart of HwFindAdapter, the port-ready flag of HwInitialize, the stop / restart flag of HwAdapterControl, the per-request
 * abort feature flag, and flush / shutdown as an ordering barrier through the engine.
 *
 * Kernel APIs of this file, IRQL and boot-start availability (IRQL from the Microsoft page, learn.microsoft.com/en-us/windows-hardware/drivers/;
 * all are exports of ntoskrnl.exe or storport.sys, available to a boot-start storage miniport, design 11):
 *   HwFindAdapter body: KeGetCurrentIrql (any), ExAllocatePool2 / ExFreePoolWithTag (<= DISPATCH_LEVEL; used at PASSIVE_LEVEL only),
 *     InterlockedCompareExchange / InterlockedExchange (any); HwFindAdapter itself runs at PASSIVE_LEVEL in the normal case and at HIGH_LEVEL in
 *     dump mode, which is refused before anything is touched [nc-storport-hw_find_adapter]
 *   HwInitialize: runs at DIRQL [nc-storport-hw_initialize]: one interlocked store inside WrbEngineSetPortReady
 *   HwAdapterControl: ScsiStopAdapter / ScsiRestartAdapter run at DIRQL with the InterruptLock held [nc-storport-hw_adapter_control]: one interlocked
 *     store inside WrbEngineSetPaused (a restart: two more, the shutdown count and the engine's shutdown mark); lab builds only: one log line, see the call;
 *     ScsiQuerySupportedControlTypes at PASSIVE_LEVEL
 *   HwResetBus (DISPATCH_LEVEL, StartIo lock held) and HwStartIo (<= DISPATCH_LEVEL, no lock held for a virtual miniport): the engine calls of
 *     wrb_engine.h, which only take per-context spin locks, pop and push interlocked lists and set an event (KeSetEvent with Wait FALSE)
 *   HwFreeAdapterResources: PASSIVE_LEVEL [nc-storport-hw_free_adapter_resources]: WrbEngineDestroy, which waits for its thread
 *   StorPortNotification(RequestComplete): the abort / reset / pnp / unsupported-function arms of HwStartIo complete their own SRB here
 *   SrbGet* / SrbSet* (srbhelper.h inlines), RtlZeroMemory: any
 */
#include "wrb_adapter.h"
#ifdef WRB_BOOT_EXPERIMENT
#include "wrb_attachexp.h"
#include "wrb_bootexp.h"
#endif
#include "wrb_config.h"
#include "wrb_driver.h"
#include "wrb_handoff_find.h"
#include "wrb_io.h"
#include "wrb_log.h"
#include "wrb_profile.h"
#include "wrb_scsi.h"
#include "wrb_sense.h"
#include "wrb_srb_helper.h"

/* Only one adapter instance may attach the configured image. The configuration is the service's (one Parameters key), not the device
 * node's, so a second root\winrbd node would open the SAME image a second time (two writers) and race the process-wide WSK
 * registration (wrb_wsk.c). A second instance is found and shows no disk. */
static volatile LONG WrbAttached;

static VOID WrbFillPortConfig(PPORT_CONFIGURATION_INFORMATION ConfigInfo, ULONG MaxTransfer)
{
	/* Port configuration (kept from WNBD where it is a property of a virtual disk adapter). */
	ConfigInfo->MaximumTransferLength = MaxTransfer;
	ConfigInfo->MaxNumberOfIO = WRB_MAX_IO_PER_ADAPTER;
	ConfigInfo->MaxIOsPerLun = WRB_MAX_IO_PER_LUN;
	ConfigInfo->InitialLunQueueDepth = ConfigInfo->MaxIOsPerLun;
	ConfigInfo->NumberOfPhysicalBreaks = SP_UNINITIALIZED_VALUE;
	ConfigInfo->AlignmentMask = FILE_BYTE_ALIGNMENT;
	ConfigInfo->NumberOfBuses = 1;
	ConfigInfo->MaximumNumberOfTargets = 1;
	ConfigInfo->MaximumNumberOfLogicalUnits = 1;
	ConfigInfo->ScatterGather = TRUE;
	ConfigInfo->Dma64BitAddresses = SCSI_DMA64_MINIPORT_FULL64BIT_NO_BOUNDARY_REQ_SUPPORTED;
	ConfigInfo->Master = TRUE;
	ConfigInfo->CachesData = TRUE;
	ConfigInfo->WmiDataProvider = FALSE;
	ConfigInfo->SynchronizationModel = StorSynchronizeFullDuplex;
	ConfigInfo->VirtualDevice = TRUE;
	/* Opt-in: without it Storport answers a command timeout with a LUN / device / bus reset, which abandons every request of the LUN, and the
	 * per-request abort of WrbEngineAbort is never used (design 3.1, review finding F8). */
	ConfigInfo->FeatureSupport |= STOR_ADAPTER_FEATURE_ABORT_COMMAND;
}

/* Phase 4 part B (design 28.2): the registry names no disk, so the boot loader's rBFT table is asked. The identity (monitors, user, pool, image,
 * mode, NIC) comes from the table; the registry adds only how this machine reaches it (options, and the key when the table has none). A registry
 * that DOES name a disk always wins: that is a data disk and the table (the system disk's) is not its business. Returns STATUS_OBJECT_NAME_NOT_FOUND
 * when there is nothing to attach (no table, or Enable = 0), a success with *Cfg filled, or a status with a static *Why. */
static NTSTATUS WrbAttachConfigFromHandoff(WRB_CONFIG *Cfg, const char **Why)
{
	const char *HoWhy = NULL;
	const char *OvWhy = NULL;
	int CoreStatus = 0;
	ULONG Wait;
	ULONG Open;
	NTSTATUS St;

	St = WrbHandoffLoad(Cfg, &CoreStatus, &HoWhy);
	if (St == STATUS_NOT_FOUND) {
		return STATUS_OBJECT_NAME_NOT_FOUND; /* *Why stays the registry's reason: no disk configured */
	}
	if (!NT_SUCCESS(St)) {
		*Why = HoWhy;
		return St;
	}
	St = WrbConfigLoadOverlay(&WrbServiceKey, Cfg, &OvWhy);
	if (!NT_SUCCESS(St)) {
		WrbConfigWipe(Cfg);
		*Why = OvWhy;
		return St;
	}
	Wait = Cfg->AttachWaitMs;
	Open = Cfg->OpenTimeoutMs;
	WRB_LOG_INFO("HwFindAdapter: configuration from the rBFT table, attach wait %lu ms, open timeout %lu ms\n", Wait, Open);
	return STATUS_SUCCESS;
}

_Use_decl_annotations_ ULONG WrbHwFindAdapter(PVOID DeviceExtension, PVOID HwContext, PVOID BusInformation, PVOID LowerDevice,
					      PCHAR ArgumentString, PPORT_CONFIGURATION_INFORMATION ConfigInfo, PBOOLEAN Again)
{
	PWRB_EXTENSION Ext = (PWRB_EXTENSION)DeviceExtension;
	WRB_CONFIG *Cfg;     /* in the pool, not on the stack: about 1.2 KiB, and it holds the cephx key until WrbConfigWipe() */
	WRB_ENGINE *Eng = NULL;
	const char *Why = NULL;
	NTSTATUS Status;
	wr_status St;
	ULONG MaxTransfer = WRB_DEFAULT_MAX_TRANSFER;

	UNREFERENCED_PARAMETER(HwContext);
	UNREFERENCED_PARAMETER(BusInformation);
	UNREFERENCED_PARAMETER(LowerDevice);
	UNREFERENCED_PARAMETER(ArgumentString);
	UNREFERENCED_PARAMETER(Again);

	/* Dump mode (crash dump, hibernation) runs this callback at HIGH_LEVEL with no thread, no WSK and no allocation to offer: refuse it before
	 * touching anything, without a log line (design 19 F6, risk R16). A system disk behind this driver has no crash dump (D17). */
	if (ConfigInfo->DumpMode != 0) {
		return SP_RETURN_NOT_FOUND;
	}
	WRB_LOG_INFO("HwFindAdapter: start, irql %lu\n", (ULONG)KeGetCurrentIrql()); /* after the dump-mode refusal: that path logs nothing (HIGH_LEVEL) */

	/* HwFindAdapter is called again on the SAME device extension after a PnP stop and start (Storport zeroes the extension only when it is first
	 * allocated). The engine and its session survive a stop (3.6): keep them, only fill in the port configuration again (review finding F7). */
	if (Ext->Engine != NULL) {
		WrbFillPortConfig(ConfigInfo, WrbEngineConfiguredMaxTransfer(Ext->Engine));
		return SP_RETURN_FOUND;
	}
#ifdef WRB_BOOT_EXPERIMENT
	if (Ext->Exp != NULL) {
		WrbFillPortConfig(ConfigInfo, WRB_DEFAULT_MAX_TRANSFER);
		return SP_RETURN_FOUND;
	}
#endif
	Ext->AttachStatus = STATUS_OBJECT_NAME_NOT_FOUND;
#ifdef WRB_BOOT_EXPERIMENT
	KeInitializeSpinLock(&Ext->HeldLock);
#endif

	/* Microsoft: HwFindAdapter runs at DISPATCH_LEVEL for a miniport that does not support ScsiRestartAdapter (this one does). Reading the
	 * registry, allocating 40 MiB and starting a thread are PASSIVE_LEVEL work: at any other level no disk is attached (design R11). */
	if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
		Ext->AttachStatus = STATUS_INVALID_DEVICE_STATE;
		WRB_LOG_ERROR("HwFindAdapter above PASSIVE_LEVEL (irql %u): no disk attached\n", (ULONG)KeGetCurrentIrql());
		WrbFillPortConfig(ConfigInfo, MaxTransfer);
		return SP_RETURN_FOUND;
	}

#ifdef WRB_BOOT_EXPERIMENT
	/* Lab builds: ExpMode 1 or 2 in the Parameters key gives a local disk (RAM, or the ivshmem region of the guest) and no network at all. */
	if (NT_SUCCESS(WrbBootExpAttach(&WrbServiceKey, &Ext->Exp, &MaxTransfer))) {
		Ext->AttachStatus = STATUS_SUCCESS;
		WRB_LOG_INFO("HwFindAdapter: done, local experiment disk attached\n");
		WrbFillPortConfig(ConfigInfo, MaxTransfer);
		return SP_RETURN_FOUND;
	}
#endif
	Cfg = (WRB_CONFIG *)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*Cfg), WRB_TAG_MISC);
	if (Cfg == NULL) {
		return SP_RETURN_ERROR;
	}

	/* Attach by configuration: no configuration means an adapter without a disk, not a failure of the adapter. */
	WrbConfigDefaults(Cfg);
	Status = WrbConfigLoadRegistry(&WrbServiceKey, Cfg, &Why);
	if (Status == STATUS_OBJECT_NAME_NOT_FOUND) {
		Status = WrbAttachConfigFromHandoff(Cfg, &Why);
	}
	if (NT_SUCCESS(Status)) {
		St = WrbConfigValidate(Cfg);
		if (St != WR_OK) {
			Status = STATUS_INVALID_PARAMETER;
			WRB_LOG_ERROR("configuration refused, core status %d\n", St);
		} else if (InterlockedCompareExchange(&WrbAttached, 1, 0) != 0) {
			Status = STATUS_DEVICE_BUSY;
			WRB_LOG_ERROR("a second adapter instance: the configured image is attached by the first one only\n");
		} else {
			MaxTransfer = Cfg->MaxTransfer;
			/* The engine gets the device extension (every StorPortNotification needs it), copies what it keeps, wipes *Cfg itself and keeps no
			 * pointer into it (wrb_engine.h). */
			Status = WrbEngineCreate(DeviceExtension, Cfg, &Eng);
			if (NT_SUCCESS(Status) && Eng != NULL) {
				Status = WrbEngineStart(Eng);
				if (NT_SUCCESS(Status)) {
					Ext->Engine = Eng;
				} else {
					/* A created engine without a thread would accept I/O nobody serves: take it down again. */
					WrbEngineDestroy(Eng);
				}
			} else if (NT_SUCCESS(Status)) {
				Status = STATUS_UNSUCCESSFUL;
			}
			if (Ext->Engine == NULL) {
				InterlockedExchange(&WrbAttached, 0);
			}
		}
	} else if (Why != NULL) {
		WRB_LOG_INFO("no disk attached: %s\n", Why); /* Why is a static literal of the loader, never a value read from the registry */
	}
	Ext->AttachStatus = Status;
	WrbConfigWipe(Cfg); /* the key is wiped here whatever happened (the engine wiped it already, which is harmless twice) */
	ExFreePoolWithTag(Cfg, WRB_TAG_MISC);

	/* The boot disk (Phase 4) holds the PnP start for a bounded time until the image is open: AttachWaitMs, 0 for a data disk (design 3.2). */
	if (Ext->Engine != NULL) {
#ifdef WRB_BOOT_EXPERIMENT
		WrbAttachExpSetEngine(Ext->Engine);
		if (WrbAttachExpMode() == 0) /* mode 1: the wait runs in the boot reinitialization routine (wrb_attachexp.h) */
#endif
		(VOID)WrbEngineWaitAttached(Ext->Engine);
	}

	WRB_LOG_INFO("HwFindAdapter: done, engine %lu, attach status 0x%08x\n", (ULONG)(Ext->Engine != NULL), (ULONG)Ext->AttachStatus);
	WrbFillPortConfig(ConfigInfo, MaxTransfer);
	return SP_RETURN_FOUND;
}

_Use_decl_annotations_ BOOLEAN WrbHwInitialize(PVOID DeviceExtension)
{
	PWRB_EXTENSION Ext = (PWRB_EXTENSION)DeviceExtension;

	/* DIRQL: no allocation, no wait, no event (design 3.1). Its one job is to tell the engine, with one interlocked store, that Storport is ready
	 * to take notifications for this adapter (3.3 P1); the engine thread was started in HwFindAdapter, before this. */
	if (Ext->Engine != NULL) {
		WrbEngineSetPortReady(Ext->Engine, TRUE);
	}
	return TRUE;
}

_Use_decl_annotations_ VOID WrbHwFreeAdapterResources(PVOID DeviceExtension)
{
	PWRB_EXTENSION Ext = (PWRB_EXTENSION)DeviceExtension;

	WRB_ASSERT_PASSIVE();
#ifdef WRB_BOOT_EXPERIMENT
	if (Ext->Exp != NULL) {
		WrbBootExpDetach(Ext->Exp);
		Ext->Exp = NULL;
	}
#endif
	if (Ext->Engine != NULL) {
		WrbEngineDestroy(Ext->Engine);
		Ext->Engine = NULL;
		InterlockedExchange(&WrbAttached, 0);
	}
}

#ifdef WRB_LAB_SERIAL_LOG
static ULONG WrbDiagWall(VOID) /* the system clock as milliseconds of the UTC day: the lines can be put next to an ETW trace of the same guest */
{
	LARGE_INTEGER T;

	KeQuerySystemTime(&T);
	return (ULONG)(((ULONGLONG)T.QuadPart / 10000ull) % 86400000ull);
}
#endif

static VOID WrbSupportedControlTypes(PSCSI_SUPPORTED_CONTROL_TYPE_LIST List)
{
	ULONG i;

	for (i = 0; i < List->MaxControlType; i++) {
		switch (i) {
		case ScsiQuerySupportedControlTypes:
		case ScsiStopAdapter:
		case ScsiRestartAdapter:
			List->SupportedTypeList[i] = TRUE;
			break;
		default:
			break;
		}
	}
}

_Use_decl_annotations_ SCSI_ADAPTER_CONTROL_STATUS WrbHwAdapterControl(PVOID DeviceExtension, SCSI_ADAPTER_CONTROL_TYPE ControlType,
								       PVOID Parameters)
{
	PWRB_EXTENSION Ext = (PWRB_EXTENSION)DeviceExtension;

	switch (ControlType) {
	case ScsiQuerySupportedControlTypes:
		WrbSupportedControlTypes((PSCSI_SUPPORTED_CONTROL_TYPE_LIST)Parameters);
		return ScsiAdapterControlSuccess;
	case ScsiStopAdapter:
	case ScsiRestartAdapter:
#ifdef WRB_LAB_SERIAL_LOG
		/* LAB BUILDS ONLY, and the one place that does what the rule below forbids: it logs at DIRQL with the InterruptLock held (the lab serial sink takes no lock above
		 * DISPATCH_LEVEL and may wait on the port for a few ms; a line of another CPU can be interleaved with it). The time stamps of the line are taken before the
		 * write, so the shutdown timing (seconds) is not affected; design 31.2.1 says so and results/README.md notes that the runs had it. No release build has it. */
		WRB_LOG_INFO("diag: %s, utc ms of day %lu\n", ControlType == ScsiStopAdapter ? "HwAdapterControl ScsiStopAdapter" : "HwAdapterControl ScsiRestartAdapter", WrbDiagWall());
#endif
		/* Both run at DIRQL with the InterruptLock held (Microsoft: HW_ADAPTER_CONTROL): nothing but an interlocked store is possible. The engine
		 * thread notices the flag at its next pass, admits no new request while it is set, and resumes on the restart (design 3.6). A restart also takes the
		 * shutdown marks back (WrbEngineSetPaused FALSE clears the engine's, this the count of shutdown functions): a stop that is not followed by the end of the
		 * system must not leave every later request on the 5 s limit of design 31.2.4. */
		if (Ext->Engine != NULL) {
			if (ControlType == ScsiRestartAdapter) {
				(VOID)InterlockedExchange(&Ext->ShutdownSrbs, 0);
			}
			WrbEngineSetPaused(Ext->Engine, (BOOLEAN)(ControlType == ScsiStopAdapter));
		}
		return ScsiAdapterControlSuccess;
	default:
		return ScsiAdapterControlUnsuccessful;
	}
}

_Use_decl_annotations_ BOOLEAN WrbHwResetBus(PVOID DeviceExtension, ULONG PathId)
{
	PWRB_EXTENSION Ext = (PWRB_EXTENSION)DeviceExtension;

	UNREFERENCED_PARAMETER(PathId);
	/* DISPATCH_LEVEL, StartIo lock held. Every SRB of the bus is completed here (Microsoft: HW_RESET_BUS); the core requests behind
	 * them are cancelled later by the engine, which is why the I/O contexts outlive the SRBs (wrb_io.h). */
	if (Ext->Engine != NULL) {
		WrbEngineOrphanAll(Ext->Engine, SRB_STATUS_BUS_RESET);
	}
	return TRUE;
}

static UCHAR WrbPnpFunction(PVOID Srb)
{
	STOR_PNP_ACTION Action;
	ULONG Flags;
	PSRBEX_DATA_PNP SrbExPnp;
	UCHAR SrbStatus = SRB_STATUS_INVALID_REQUEST;

	SrbExPnp = (PSRBEX_DATA_PNP)SrbGetSrbExDataByType((PSTORAGE_REQUEST_BLOCK)Srb, SrbExDataTypePnP);
	if (SrbExPnp != NULL) {
		Flags = SrbExPnp->SrbPnPFlags;
		Action = SrbExPnp->PnPAction;
	} else {
		PSCSI_PNP_REQUEST_BLOCK SrbPnp = (PSCSI_PNP_REQUEST_BLOCK)Srb;
		Flags = SrbPnp->SrbPnPFlags;
		Action = SrbPnp->PnPAction;
	}

#ifdef WRB_LAB_SERIAL_LOG
	WRB_LOG_INFO("diag: pnp action %lu flags 0x%lx, utc ms of day %lu\n", (ULONG)Action, (ULONG)Flags, WrbDiagWall());
#endif
	if (Action == StorQueryCapabilities && !(Flags & SRB_PNP_FLAGS_ADAPTER_REQUEST) &&
	    SrbGetDataTransferLength(Srb) >= sizeof(STOR_DEVICE_CAPABILITIES_EX) && SrbGetDataBuffer(Srb) != NULL) {
		/* The buffer may be unmapped (NULL) when Storport is short of memory (design 3.3 P3): then the request is refused, not dereferenced. */
		PSTOR_DEVICE_CAPABILITIES_EX Caps = (PSTOR_DEVICE_CAPABILITIES_EX)SrbGetDataBuffer(Srb);

		RtlZeroMemory(Caps, sizeof(*Caps));
		/* The structure is versioned (storport.h: Version, Size lead it). WNBD zeroes it and leaves both at 0, which works only as long as Storport
		 * does not look; with STOR_FEATURE_FULL_PNP_DEVICE_CAPABILITIES the page says the miniport's answer is complete, so it says what it is. */
		Caps->Version = STOR_DEVICE_CAPABILITIES_EX_VERSION_1;
		Caps->Size = (USHORT)sizeof(*Caps);
		Caps->DefaultWriteCacheEnabled = 0; /* a completed write is durable on the cluster: no volatile write cache to advertise */
		Caps->SilentInstall = 1;
		Caps->SurpriseRemovalOK = 0;
		Caps->Removable = 0;     /* WNBD says 1; a system disk must not be removable, and a data disk gains nothing from it */
		Caps->EjectSupported = 0;
		SrbStatus = SRB_STATUS_SUCCESS;
	}
	return SrbStatus;
}

/* The ordering barrier of design 7.4 for the SRB flush and shutdown functions: an I/O context of kind FLUSH, queued to the engine like any request.
 * No disk (or no open image) means nothing can have been written: success. A busy pool is BUSY (Storport retries), as for every I/O. */
static UCHAR WrbAdapterBarrier(PWRB_EXTENSION Ext, PVOID Srb, PBOOLEAN Pending)
{
	WRB_ENGINE_STATE State;
	WRB_IO_POOL *Pool;
	WRB_SRB_EXT *SrbExt;
	WRB_IO *Io;

	if (Ext->Engine == NULL) {
		return SRB_STATUS_SUCCESS;
	}
	State = WrbEngineState(Ext->Engine);
	if (State != WRB_ES_READY && State != WRB_ES_STALLED) {
		return SRB_STATUS_SUCCESS;
	}
	Pool = WrbEnginePool(Ext->Engine);
	SrbExt = (WRB_SRB_EXT *)SrbGetMiniportContext(Srb);
	if (Pool == NULL || SrbExt == NULL) {
		return SRB_STATUS_ERROR;
	}
	Io = WrbIoAcquire(Pool);
	if (Io == NULL) {
		return SRB_STATUS_BUSY;
	}
	if (!WrbIoArm(Io, Srb, NULL, 0, WRB_IOK_FLUSH, 0, 0, SrbExt)) {
		return SRB_STATUS_BUSY; /* the context went back to the pool */
	}
	if (!WrbEngineQueueIo(Ext->Engine, Io)) {
		/* The engine is stopping: the SRB is ours to fail, unless a reset completed it in the meantime. */
		if (WrbIoUnqueue(Io)) {
			return SRB_STATUS_NO_DEVICE;
		}
	}
	*Pending = TRUE;
	return SRB_STATUS_PENDING;
}

#ifdef WRB_BOOT_EXPERIMENT
/* Attach mode 2 (wrb_attachexp.h): held SRBs. Runs at DISPATCH_LEVEL from the 50 ms timer of the miniport. LAB PROBE ONLY (WRB_BOOT_EXPERIMENT): a one-shot
 * measurement of the LUN scan (design 28.5 E10), not a feature. A stop or removal of the adapter while SRBs are held leaves them and the timer pending, and
 * WrbHwFreeAdapterResources does not complete them: do not use mode 2 on a guest that is stopped or removed during the hold. */
static VOID WrbHeldTimer(PVOID DeviceExtension)
{
	PWRB_EXTENSION Ext = (PWRB_EXTENSION)DeviceExtension;
	WRB_ENGINE_STATE St = (Ext->Engine != NULL) ? WrbEngineState(Ext->Engine) : WRB_ES_FAILED;
	PVOID Srbs[8];
	ULONG N, I;
	KIRQL Old;

	Ext->HeldMs += 50;
	if (St == WRB_ES_STARTING && Ext->HeldMs < WrbAttachExpLunWaitMs()) {
		StorPortNotification(RequestTimerCall, DeviceExtension, (PHW_TIMER)WrbHeldTimer, 50000ul);
		return;
	}
	KeAcquireSpinLock(&Ext->HeldLock, &Old);
	N = Ext->HeldCount;
	RtlCopyMemory(Srbs, Ext->Held, sizeof(Srbs));
	Ext->HeldCount = 0;
	Ext->HeldTimerArmed = FALSE;
	Ext->HeldMs = 0; /* a second hold round (a stop and start of the adapter) counts from zero again */
	KeReleaseSpinLock(&Ext->HeldLock, Old);
	WRB_LOG_INFO("attachexp: %lu held SRBs are answered now, engine state %lu, after %lu ms\n", N, (ULONG)St, Ext->HeldMs);
	for (I = 0; I < N; I++) {
		BOOLEAN Pending = FALSE;
		UCHAR S = WrbScsiExecute(Ext->Engine, Srbs[I], &Pending);

		if (!Pending) {
			SrbSetSrbStatus(Srbs[I], S);
			StorPortNotification(RequestComplete, DeviceExtension, Srbs[I]);
		}
	}
}

/* TRUE = the SRB is held (neither answered nor failed). */
static BOOLEAN WrbHoldSrb(PWRB_EXTENSION Ext, PVOID Srb)
{
	KIRQL Old;
	BOOLEAN Held = FALSE;
	BOOLEAN Arm = FALSE;

	if (WrbAttachExpMode() != 2 || Ext->Engine == NULL || WrbEngineState(Ext->Engine) != WRB_ES_STARTING) {
		return FALSE;
	}
	KeAcquireSpinLock(&Ext->HeldLock, &Old);
	if (Ext->HeldCount < RTL_NUMBER_OF(Ext->Held)) {
		Ext->Held[Ext->HeldCount++] = Srb;
		Held = TRUE;
		if (!Ext->HeldTimerArmed) {
			Ext->HeldTimerArmed = TRUE;
			Arm = TRUE;
		}
	}
	KeReleaseSpinLock(&Ext->HeldLock, Old);
	if (Arm) {
		WRB_LOG_INFO("attachexp: the first SRB of the LUN scan is held until the image is open\n");
		StorPortNotification(RequestTimerCall, (PVOID)Ext, (PHW_TIMER)WrbHeldTimer, 50000ul);
	}
	return Held;
}
#endif

#ifdef WRB_LAB_SERIAL_LOG
/* LAB BUILDS ONLY (design 31.1, the shutdown hang): one log line for every SRB that is not a plain read or write, and for every SRB after the first shutdown
 * function, up to a cap, so that the log says which requests are still in flight when the network goes. No key, no data. */
static volatile LONG WrbDiagAfterShutdown;
static volatile LONG WrbDiagLines;
static volatile LONG WrbDiagRwLines;
static volatile LONG WrbDiagRareLines;
static VOID WrbDiagNoteSrb(PVOID Srb)
{
	UCHAR Fn = (UCHAR)SrbGetSrbFunction(Srb);
	UCHAR Op = 0;
	BOOLEAN Rw = FALSE;
	LONG N;

	if (Fn == SRB_FUNCTION_EXECUTE_SCSI) {
		const UCHAR *Cdb = (const UCHAR *)SrbGetCdb(Srb);
		if (Cdb != NULL) {
			Op = Cdb[0];
			Rw = (Op == 0x08 || Op == 0x0A || Op == 0x28 || Op == 0x2A || Op == 0x88 || Op == 0x8A || Op == 0xA8 || Op == 0xAA);
		}
	} else if (Fn == SRB_FUNCTION_SHUTDOWN) {
		(VOID)InterlockedExchange(&WrbDiagAfterShutdown, 1);
	}
	if (Rw && InterlockedCompareExchange(&WrbDiagAfterShutdown, 0, 0) == 0) {
		return;
	}
	if (Rw) {
		N = InterlockedIncrement(&WrbDiagRwLines);
		if (N > 3000) {
			return;
		}
	} else if (Fn == SRB_FUNCTION_SHUTDOWN || Fn == SRB_FUNCTION_PNP || Op == 0x35 || Op == 0x1B || Fn == 0x24) {
		/* the rare ones that matter at the end of a shutdown: their own count, so that the flood of flushes and unmaps of a busy disk cannot use up the cap before the shutdown */
		N = InterlockedIncrement(&WrbDiagRareLines);
		if (N > 1000) {
			return;
		}
	} else {
		N = InterlockedIncrement(&WrbDiagLines);
		if (N > 800) {
			return;
		}
	}
	WRB_LOG_INFO("diag: srb function 0x%02x cdb 0x%02x%s, utc ms of day %lu\n", (ULONG)Fn, (ULONG)Op, Rw ? " (rw, after the shutdown function)" : "", WrbDiagWall());
}
#endif

_Use_decl_annotations_ BOOLEAN WrbHwStartIo(PVOID DeviceExtension, PVOID Srb)
{
	PWRB_EXTENSION Ext = (PWRB_EXTENSION)DeviceExtension;
	UCHAR SrbStatus = SRB_STATUS_INVALID_REQUEST;
	BOOLEAN Pending = FALSE;

#ifdef WRB_LAB_SERIAL_LOG
	WrbDiagNoteSrb(Srb);
#endif
	switch (SrbGetSrbFunction(Srb)) {
	case SRB_FUNCTION_EXECUTE_SCSI:
		if (SrbGetPathId(Srb) != WRB_BUS || SrbGetTargetId(Srb) != WRB_TARGET || SrbGetLun(Srb) != WRB_LUN) {
			SrbStatus = SRB_STATUS_NO_DEVICE;
		} else {
#ifdef WRB_BOOT_EXPERIMENT
			WrbAttachExpNoteSrb(Srb, Ext->Engine); /* before the call: a queued SRB may complete at any moment and is not read again */
			if (WrbHoldSrb(Ext, Srb)) {
				return TRUE; /* held: answered by the timer when the image is open */
			}
			if (Ext->Exp != NULL) {
				SrbStatus = WrbBootExpExecute(Ext->Exp, Srb);
			} else
#endif
			SrbStatus = WrbScsiExecute(Ext->Engine, Srb, &Pending);
		}
		break;

	case SRB_FUNCTION_ABORT_COMMAND:
		/* Abort ONE request: the target is found by its SRB pointer in the engine's tables, never dereferenced (it may be completing).
		 * Every other request stays as it is (design 3.5). Not found = it completed meanwhile: the abort fails, which is the right answer. */
		if (Ext->Engine != NULL && WrbEngineAbort(Ext->Engine, SrbGetNextSrb(Srb))) {
			SrbStatus = SRB_STATUS_SUCCESS;
		} else {
			SrbStatus = SRB_STATUS_ABORT_FAILED;
		}
		break;

	case SRB_FUNCTION_RESET_LOGICAL_UNIT:
	case SRB_FUNCTION_RESET_DEVICE:
		/* The adapter has one LUN, so both resets complete every outstanding request, as HwResetBus does (the status the class driver
		 * retries on is observed in part B, design 10); the core requests behind them are cancelled later by the engine. The reset SRB
		 * itself is completed below, after the others. */
		if (Ext->Engine != NULL) {
			WrbEngineOrphanAll(Ext->Engine, SRB_STATUS_BUS_RESET);
		}
		SrbStatus = SRB_STATUS_SUCCESS;
		break;

	case SRB_FUNCTION_PNP:
		SrbStatus = WrbPnpFunction(Srb);
		break;

	case SRB_FUNCTION_FLUSH:
	case SRB_FUNCTION_SHUTDOWN:
		/* The first shutdown function of a system shutdown or restart is the disk's (the file systems flush behind it); the second is the adapter's own, after which NDIS may
		 * quiesce the NIC at any moment (design 31.2): from then on a request waits at most WRB_ENG_SHUTDOWN_IO_MS, not the whole IoTimeoutMs. */
		if (SrbGetSrbFunction(Srb) == SRB_FUNCTION_SHUTDOWN && InterlockedIncrement(&Ext->ShutdownSrbs) >= 2 && Ext->Engine != NULL) {
			WrbEngineNoteShutdown(Ext->Engine);
		}
		/* A write that completed is durable (7.4), so there is nothing to flush; what Windows may still rely on is the barrier: this completes
		 * when every write accepted before it has completed (WR_IO_FLUSH, review finding F12). */
		SrbStatus = WrbAdapterBarrier(Ext, Srb, &Pending);
		break;

	default:
		break;
	}

	if (!Pending) {
		SrbSetSrbStatus(Srb, SrbStatus);
		StorPortNotification(RequestComplete, DeviceExtension, Srb);
	}
	return TRUE;
}
