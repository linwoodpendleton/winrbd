/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_engine.c - the engine: attach-time construction, the calls storport's callbacks make, and the teardown (see wrb_engine.h and
 * design sections 3.3 to 3.6). The thread and its loop are in wrb_engine_loop.c.
 *
 * Everything the I/O path will ever touch is allocated here, once, at PASSIVE_LEVEL, from non-paged pool (WrbEngineCreate); nothing in
 * this file or in the loop allocates afterwards. A failure on the way unwinds exactly what was built (the teardown tolerates NULLs).
 *
 * Kernel APIs, IRQL and boot-start availability (IRQL from the Microsoft page, learn.microsoft.com/en-us/windows-hardware/drivers/ddi/;
 * pages re-read 2026-11-29 unless marked; every one is an export of ntoskrnl.exe or storport.sys, which every storage miniport links, so
 * all are available to a boot-start driver, design 11):
 *   ExAllocatePool2 / ExFreePoolWithTag      <= DISPATCH_LEVEL [nf-wdm-exallocatepool2]; used at PASSIVE_LEVEL only (Create, Destroy)
 *   KeInitializeEvent                        PASSIVE_LEVEL or DISPATCH_LEVEL [nf-wdm-keinitializeevent, not re-read]
 *   KeSetEvent(.., FALSE)                    <= DISPATCH_LEVEL when Wait is FALSE [nf-wdm-kesetevent]: HwStartIo / HwResetBus / abort wake the engine
 *   KeInitializeSpinLock                     any [nf-wdm-keinitializespinlock, not re-read]
 *   KeAcquireSpinLock / KeReleaseSpinLock    <= DISPATCH_LEVEL [nf-wdm-keacquirespinlock]: the published disk information, the SRB timeout read
 *   KeWaitForSingleObject                    a wait with a timeout needs <= APC_LEVEL [nf-wdm-kewaitforsingleobject]: attach wait, thread join (PASSIVE)
 *   KeDelayExecutionThread                   PASSIVE_LEVEL [nf-wdm-kedelayexecutionthread, not re-read]: Destroy's wait for a StartIo inside QueueIo
 *   InitializeObjectAttributes (OBJ_KERNEL_HANDLE)   any [nf-wdm-initializeobjectattributes, not re-read]: the thread handle is a kernel handle
 *   PsCreateSystemThread                     PASSIVE_LEVEL [nf-wdm-pscreatesystemthread]: the thread runs at PASSIVE_LEVEL in a critical region
 *   ObReferenceObjectByHandle / ObDereferenceObject / ZwClose   PASSIVE_LEVEL / <= DISPATCH_LEVEL / PASSIVE_LEVEL [nf-wdm-obreferenceobjectbyhandle,
 *                                            nf-wdm-obfdereferenceobject, nf-wdm-zwclose, not re-read]: the join
 *   InterlockedExchange / CompareExchange / Increment / Decrement   any [intrinsics]
 *   KeQueryInterruptTime                     any [nf-wdm-kequeryinterrupttime]
 *   RtlCopyMemory, RtlZeroMemory, RtlSecureZeroMemory   any
 *   StorPortNotification(BusChangeDetected) the page names no IRQL; called from the engine thread (PASSIVE_LEVEL), never before HwInitialize (design 3.3 P1, 11)
 *   SrbGetTimeOutValue (srbhelper.h)         <= DISPATCH_LEVEL (an inline over the SRB)
 */
#include "wrb_engine_int.h"
#include "wrb_engine_calc.h"
#include "wrb_driver.h"

/* ---- small helpers ----------------------------------------------------------------------------------------------------------- */

static VOID WrbEngPlainResult(WRB_IO_RESULT *Result, UCHAR SrbStatus)
{
	RtlZeroMemory(Result, sizeof(*Result));
	Result->SrbStatus = SrbStatus;
	Result->ScsiStatus = SCSISTAT_GOOD;
}

static NTSTATUS WrbEngNtFromCore(wr_status St)
{
	switch (St) {
	case WR_E_BUDGET:
	case WR_E_OVERFLOW:
		return STATUS_INSUFFICIENT_RESOURCES;
	default:
		return STATUS_INVALID_PARAMETER;
	}
}

static VOID WrbEngSleepMs(ULONG Ms)
{
	LARGE_INTEGER Interval;

	Interval.QuadPart = -(LONGLONG)Ms * 10000;
	(VOID)KeDelayExecutionThread(KernelMode, FALSE, &Interval);
}

_Use_decl_annotations_ VOID WrbEngSetState(WRB_ENGINE *Eng, WRB_ENGINE_STATE New, wr_status Why)
{
	LONG Old;

	do {
		Old = Eng->State;
		if (Old == (LONG)New || (Old == (LONG)WRB_ES_STOPPING && New != WRB_ES_STOPPING)) {
			return; /* nothing changes; STOPPING is final */
		}
	} while (InterlockedCompareExchange(&Eng->State, (LONG)New, Old) != Old);

	/* One line per change, numbers only (wrb_log.h): the state names are in WRB_ENGINE_STATE, the status name is the core's static text. */
	if (New == WRB_ES_FAILED) {
		WRB_LOG_ERROR("engine state %lu -> %lu, core status %d (%s)\n", (ULONG)Old, (ULONG)New, Why, wr_status_name(Why));
	} else {
		WRB_LOG_INFO("engine state %lu -> %lu, core status %d (%s)\n", (ULONG)Old, (ULONG)New, Why, wr_status_name(Why));
	}
	if (New == WRB_ES_FAILED) {
		/* The core's status name is exact but does not say what to do: for a cephx refusal the log says it in words (literals only, wrb_log.h). */
		switch (WrbStatusAuthClass(Why)) {
		case WRB_AUTH_CREDENTIALS:
			WRB_LOG_ERROR("authentication failed: the cluster rejected the key or the capabilities of the configured user\n");
			break;
		case WRB_AUTH_MODE:
			WRB_LOG_ERROR("authentication failed: the cluster refused the offered connection mode (MsgrMode)\n");
			break;
		case WRB_AUTH_SERVER_PROOF:
			WRB_LOG_ERROR("authentication failed: the server's signature did not verify (the configured key is wrong, or the peer is not the cluster)\n");
			break;
		default:
			break;
		}
	}
	if (New == WRB_ES_READY || New == WRB_ES_FAILED) {
		(VOID)KeSetEvent(&Eng->AttachDone, IO_NO_INCREMENT, FALSE);
	}
}

_Use_decl_annotations_ VOID WrbEngFail(WRB_ENGINE *Eng, wr_status St, NTSTATUS Nt)
{
	LONG Cur = Eng->State;

	if (Cur == (LONG)WRB_ES_FAILED || Cur == (LONG)WRB_ES_STOPPING) {
		return; /* the first failure is the root cause (core wr_errinfo rule) */
	}
	if (St == WR_OK) {
		/* A failure that carries "success" (a core event or image error with an empty status) must not become the status a failed engine completes
		 * every request with: WrbIoResultFromStatus reads WR_OK as success, and a dead disk would then acknowledge writes it never made. */
		St = WR_E_RBD_CLOSED;
	}
	(VOID)InterlockedExchange(&Eng->LastWrStatus, (LONG)St);
	(VOID)InterlockedExchange(&Eng->LastNtStatus, (LONG)Nt);
	WrbEngSetState(Eng, WRB_ES_FAILED, St);
}

_Use_decl_annotations_ VOID WrbEngPublishInfo(WRB_ENGINE *Eng, const WRB_DISK_INFO *Info)
{
	KIRQL Old;

	KeAcquireSpinLock(&Eng->InfoLock, &Old);
	Eng->Info = *Info;
	Eng->InfoValid = TRUE;
	KeReleaseSpinLock(&Eng->InfoLock, Old);
}

/*
 * The one place the engine tells Storport that a LUN appeared (design 3.2, 6.2). Not before HwInitialize (3.3 P1): if the adapter is not
 * ready yet, Storport's first scan (which starts after HwInitialize) finds the LUN by itself, because the caller publishes the disk
 * information and the READY state BEFORE it calls this, and HwInitialize sets PortReady BEFORE that scan can begin: whichever of the two
 * wins the race, the scan sees the disk or this call fires. The page names no IRQL for StorPortNotification; this is called at PASSIVE_LEVEL
 * from the engine thread (risk R2: the Verifier run of part B settles it).
 */
_Use_decl_annotations_ VOID WrbEngNotifyBusChange(WRB_ENGINE *Eng)
{
	if (InterlockedCompareExchange(&Eng->PortReady, 0, 0) == 0) {
		return;
	}
	StorPortNotification(BusChangeDetected, Eng->HwExt, (UCHAR)0);
}

/* ---- teardown ---------------------------------------------------------------------------------------------------------------- */

/*
 * Free what exists, in the order that keeps every reference valid, whatever stage of Create got that far (every member is NULL until built).
 * The thread is already gone (or never ran): this caller is the single owner of the core and the shim now.
 *
 *   1. complete every SRB that is still QUEUED / SUBMITTED (nothing may be left outstanding to storport, design 3.6)
 *   2. abandon the image (the core drops reads and lets unanswered writes continue as zombies, then frees the slot at once)
 *   3. close every socket and wait for every IRP (WrbWskDestroy); a stuck close quarantines a slot: the driver must stay loaded
 *   4. destroy the client (wipes the arena, the key included)
 *   5. give every context back (the core no longer touches a buffer), then free pool, bounce slots, regions, the engine itself
 * Returns TRUE when the driver must pin itself (a quarantined WSK slot: memory its IRPs may still reference was kept).
 */
static BOOLEAN WrbEngTeardown(WRB_ENGINE *Eng)
{
	BOOLEAN Pin = FALSE;
	WRB_IO_RESULT Res;

	if (Eng->IoPool != NULL) {
		WrbEngPlainResult(&Res, SRB_STATUS_NO_DEVICE);
		(VOID)WrbIoOrphanAll(Eng->IoPool, &Res);
	}
	if (Eng->Client != NULL && Eng->Image != NULL) {
		(VOID)wr_image_close(Eng->Image, WR_CLOSE_ABANDON);
		Eng->Image = NULL;
	}
	if (Eng->Wsk != NULL) {
		if (!WrbWskDestroy(Eng->Wsk)) {
			Pin = TRUE;
		}
		Eng->Wsk = NULL;
	}
	if (Eng->Client != NULL) {
		wr_client_destroy(Eng->Client);
		Eng->Client = NULL;
	}
	if (Eng->IoPool != NULL) {
		(VOID)WrbIoReap(Eng->IoPool, TRUE);
		if (WrbIoPoolDestroy(Eng->IoPool)) {
			Eng->IoPool = NULL;
		} else {
			/* A context is neither free nor reapable: the core or storport may still reference it, so the memory stays (bounded, once). */
			WRB_LOG_ERROR("engine: the I/O pool still has a live context at teardown, its memory is kept\n");
			Eng->IoPool = NULL;
		}
	}
	/* The regions held wire bytes and, in the arena, the key until wr_client_destroy: overwrite before freeing (design 9). */
	if (Eng->ArenaMem != NULL) {
		RtlSecureZeroMemory(Eng->ArenaMem, Eng->ArenaBytes);
		ExFreePoolWithTag(Eng->ArenaMem, WRB_TAG_ARENA);
		Eng->ArenaMem = NULL;
	}
	if (Eng->BulkMem != NULL) {
		RtlSecureZeroMemory(Eng->BulkMem, Eng->BulkBytes);
		ExFreePoolWithTag(Eng->BulkMem, WRB_TAG_BULK);
		Eng->BulkMem = NULL;
	}
	WrbRandomStop(&Eng->Rand); /* the client is gone: nothing draws from the reserve any more; joins the refill thread, wipes the ring */
	return Pin;
}

/* ---- create / start / destroy ------------------------------------------------------------------------------------------------ */

_Use_decl_annotations_ NTSTATUS WrbEngineCreate(PVOID HwExtension, WRB_CONFIG *Cfg, WRB_ENGINE **Out)
{
	WRB_ENGINE *Eng;
	WRB_IO_POOL_PARAMS Pp;
	WRB_WSK_PARAMS Wp;
	wr_mem_region Arena;
	wr_mem_region Bulk;
	wr_status St;
	NTSTATUS Status;
	ULONG I;

	WRB_ASSERT_PASSIVE();
	*Out = NULL;

	Eng = (WRB_ENGINE *)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*Eng), WRB_TAG_MISC);
	if (Eng == NULL) {
		WrbConfigWipe(Cfg);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	Eng->HwExt = HwExtension;
	KeInitializeEvent(&Eng->Wake, SynchronizationEvent, FALSE);
	KeInitializeEvent(&Eng->Stop, NotificationEvent, FALSE);
	KeInitializeEvent(&Eng->AttachDone, NotificationEvent, FALSE);
	KeInitializeEvent(&Eng->ThreadExited, NotificationEvent, FALSE);
	KeInitializeSpinLock(&Eng->InfoLock);
	Eng->State = (LONG)WRB_ES_NEW;
	Eng->BacklogDeadlineMs = WR_DEADLINE_NONE;
	Eng->NextDeadlineMs = WR_DEADLINE_NONE;

	/* The profile: validated again (it is pure and cheap), so the engine never builds from a configuration nobody checked. */
	St = WrbProfileBuild(Cfg, &Eng->Prof);
	if (St != WR_OK) {
		WRB_LOG_ERROR("engine: profile refused, core status %d (%s)\n", St, wr_status_name(St));
		Status = WrbEngNtFromCore(St);
		goto fail;
	}

	/* Copy everything the thread needs after the caller has wiped *Cfg. Strings are bounded and NUL-terminated by WrbConfigValidate. */
	RtlCopyMemory(Eng->PoolName, Cfg->Pool, sizeof(Eng->PoolName));
	RtlCopyMemory(Eng->DataPool, Cfg->DataPool, sizeof(Eng->DataPool));
	RtlCopyMemory(Eng->ImageName, Cfg->Image, sizeof(Eng->ImageName));
	RtlCopyMemory(Eng->ImageId, Cfg->ImageId, sizeof(Eng->ImageId));
	Eng->PoolName[sizeof(Eng->PoolName) - 1u] = '\0';
	Eng->DataPool[sizeof(Eng->DataPool) - 1u] = '\0';
	Eng->ImageName[sizeof(Eng->ImageName) - 1u] = '\0';
	Eng->ImageId[sizeof(Eng->ImageId) - 1u] = '\0';
	Eng->WantWrite = Cfg->ReadOnly ? FALSE : TRUE;
	Eng->FsidKnown = Cfg->Cluster.fsid_known ? TRUE : FALSE;
	RtlCopyMemory(Eng->Fsid, Cfg->Cluster.fsid, sizeof(Eng->Fsid));
	Eng->BlockSize = Cfg->BlockSize;
	Eng->MaxTransfer = Cfg->MaxTransfer;
	Eng->OpenTimeoutMs = Cfg->OpenTimeoutMs;
	Eng->IoTimeoutMs = Cfg->IoTimeoutMs;
	Eng->AttachWaitMs = Cfg->AttachWaitMs;
	Eng->HaveLocalIpv4 = FALSE;
	if ((Cfg->Flags & WRB_CF_NIC_KNOWN) != 0 && Cfg->NicFamily == 4 &&
	    (Cfg->NicIp[0] | Cfg->NicIp[1] | Cfg->NicIp[2] | Cfg->NicIp[3]) != 0) {
		Eng->HaveLocalIpv4 = TRUE;
		RtlCopyMemory(Eng->LocalIpv4, Cfg->NicIp, sizeof(Eng->LocalIpv4));
	}
	Eng->AllowCount = 0;
	for (I = 0; I < Cfg->Cluster.n_mons && I < WRB_SLOT_ALLOW_MAX; I++) {
		Eng->Allow[Eng->AllowCount++] = Cfg->Cluster.mons[I];
	}

	/* The random-byte reserve, filled now; the core's creation below still draws from CNG directly (this is the attach thread, nothing pages through this disk yet). */
	Status = WrbRandomInit(&Eng->Rand);
	if (!NT_SUCCESS(Status)) {
		goto fail;
	}
	WrbHostOpsInit(&Eng->Host, &Eng->Rand);

	/* The core's two regions (design 3.4). Zero-filled, page aligned (>= 16 bytes as the core wants). */
	Eng->ArenaBytes = Eng->Prof.CoreMem.arena;
	Eng->BulkBytes = Eng->Prof.CoreMem.bulk;
	Eng->ArenaMem = ExAllocatePool2(POOL_FLAG_NON_PAGED, Eng->ArenaBytes, WRB_TAG_ARENA);
	Eng->BulkMem = ExAllocatePool2(POOL_FLAG_NON_PAGED, Eng->BulkBytes, WRB_TAG_BULK);
	if (Eng->ArenaMem == NULL || Eng->BulkMem == NULL) {
		WRB_LOG_ERROR("engine: the core regions did not fit in non-paged pool\n");
		Status = STATUS_INSUFFICIENT_RESOURCES;
		goto fail;
	}

	/* The I/O contexts and the bounce slots. The pool reaches Storport through the adapter's device extension (3.3 P1). */
	RtlZeroMemory(&Pp, sizeof(Pp));
	Pp.Contexts = Eng->Prof.IoContexts;
	Pp.Bounce.SmallBytes = Eng->Prof.BounceSmallBytes;
	Pp.Bounce.SmallCount = Eng->Prof.BounceSmallCount;
	Pp.Bounce.LargeBytes = Eng->Prof.BounceLargeBytes;
	Pp.Bounce.LargeCount = Eng->Prof.BounceLargeCount;
	Pp.Host.Context = HwExtension;
	Pp.Host.Fill = WrbIoStorportFill;
	Pp.Host.Notify = WrbIoStorportNotify;
	Status = WrbIoPoolCreate(&Pp, &Eng->IoPool);
	if (!NT_SUCCESS(Status)) {
		WRB_LOG_ERROR("engine: the I/O pool was not created, 0x%08x\n", Status);
		goto fail;
	}

	/* The WSK shim: one slot per core connection slot (the shim's contract: Slots == Core.max_conns). Its completions set our wake event. */
	RtlZeroMemory(&Wp, sizeof(Wp));
	Wp.Slots = Eng->Prof.ConnSlots;
	Wp.StageRxBytes = Eng->Prof.StageRxBytes;
	Wp.StageTxBytes = Eng->Prof.StageTxBytes;
	Wp.Wake = &Eng->Wake;
	Wp.Allow = Eng->Allow;
	Wp.AllowCount = Eng->AllowCount;
	Wp.HaveLocalIpv4 = Eng->HaveLocalIpv4;
	RtlCopyMemory(Wp.LocalIpv4, Eng->LocalIpv4, sizeof(Wp.LocalIpv4));
	Status = WrbWskCreate(&Wp, &Eng->Wsk);
	if (!NT_SUCCESS(Status)) {
		WRB_LOG_ERROR("engine: the WSK shim was not created, 0x%08x\n", Status);
		goto fail;
	}

	/* The core client: copies the cluster spec, the key included, into its arena. After this nothing of ours needs the key. */
	Arena.base = Eng->ArenaMem;
	Arena.size = Eng->ArenaBytes;
	Bulk.base = Eng->BulkMem;
	Bulk.size = Eng->BulkBytes;
	/* A boot disk (the table of the loader named it, or the registry asks for an attach wait) reaches a network that comes up while the system starts: the
	 * monitor hunt retries at least every second, not with the data-disk back-off that grows to 15 s (design 28.6). Both values are the core's own config. */
	if ((Cfg->Flags & WRB_CF_FROM_HANDOFF) != 0 || Cfg->AttachWaitMs != 0) {
		Eng->Prof.Core.hunt_backoff_min_ms = 250;
		Eng->Prof.Core.hunt_backoff_max_ms = 1000;
	}
	St = wr_client_create(&Eng->Prof.Core, &Eng->Host, &Cfg->Cluster, Arena, Bulk, &Eng->Client);
	if (St != WR_OK) {
		WRB_LOG_ERROR("engine: the core client was not created, core status %d (%s)\n", St, wr_status_name(St));
		Status = WrbEngNtFromCore(St);
		goto fail;
	}

	WrbConfigWipe(Cfg); /* the one wipe point (design 8.3): the caller wipes again, which is harmless */
	*Out = Eng;
	return STATUS_SUCCESS;

fail:
	WrbConfigWipe(Cfg);
	if (WrbEngTeardown(Eng)) {
		WrbDriverPin();
	}
	ExFreePoolWithTag(Eng, WRB_TAG_MISC);
	return Status;
}

_Use_decl_annotations_ NTSTATUS WrbEngineStart(WRB_ENGINE *Eng)
{
	HANDLE Thread = NULL;
	OBJECT_ATTRIBUTES Attr;
	NTSTATUS Status;

	WRB_ASSERT_PASSIVE();
	if (Eng->ThreadObj != NULL || Eng->State != (LONG)WRB_ES_NEW) {
		return STATUS_INVALID_DEVICE_STATE;
	}
	(VOID)InterlockedExchange(&Eng->Accepting, 1);
	WrbEngSetState(Eng, WRB_ES_STARTING, WR_OK);
	/* From here on the core's random bytes come out of the reserve, not out of CNG (wrb_hostops.h). A refill thread that cannot be made leaves the
	 * old behaviour in place and says so: the paging-path risk it removes is then back, but the disk still works. */
	Status = WrbRandomStart(&Eng->Rand);
	if (!NT_SUCCESS(Status)) {
		WRB_LOG_WARN("engine: the random-byte refill thread was not created, 0x%08x: random numbers come from CNG on the engine thread\n", Status);
	}

	/* A kernel handle: it lives in the system handle table whatever process the PnP start happens to run in, and no user-mode code can reach it. */
	InitializeObjectAttributes(&Attr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
	Status = PsCreateSystemThread(&Thread, THREAD_ALL_ACCESS, &Attr, NULL, NULL, WrbEngineThread, Eng);
	if (!NT_SUCCESS(Status)) {
		(VOID)InterlockedExchange(&Eng->Accepting, 0);
		WrbEngSetState(Eng, WRB_ES_NEW, WR_OK);
		WRB_LOG_ERROR("engine: the thread was not created, 0x%08x\n", Status);
		return Status;
	}
	/* Keep the thread object for the join in Destroy; the handle is not needed. */
	Status = ObReferenceObjectByHandle(Thread, SYNCHRONIZE, *PsThreadType, KernelMode, (PVOID *)&Eng->ThreadObj, NULL);
	if (!NT_SUCCESS(Status)) {
		/* The thread runs and cannot be joined through an object (this cannot happen with a handle we were just given, but the caller frees the
		 * engine next, so it is handled): stop it and wait for the event it sets as its last act, then a moment more for it to leave our code. */
		LARGE_INTEGER Limit;

		(VOID)InterlockedExchange(&Eng->Accepting, 0);
		(VOID)KeSetEvent(&Eng->Stop, IO_NO_INCREMENT, FALSE);
		Limit.QuadPart = -(LONGLONG)10000 * 10000; /* 10 s */
		(VOID)KeWaitForSingleObject(&Eng->ThreadExited, Executive, KernelMode, FALSE, &Limit);
		WrbEngSleepMs(20);
		(VOID)ZwClose(Thread);
		WRB_LOG_ERROR("engine: the thread could not be referenced, 0x%08x\n", Status);
		return Status;
	}
	(VOID)ZwClose(Thread);
	return STATUS_SUCCESS;
}

_Use_decl_annotations_ VOID WrbEngineDestroy(WRB_ENGINE *Eng)
{
	ULONGLONG Until;
	BOOLEAN Pin;

	WRB_ASSERT_PASSIVE();

	/* 1. refuse new work, and let a HwStartIo that is inside QueueIo finish: its push must not land after the contexts were reaped */
	(VOID)InterlockedExchange(&Eng->Accepting, 0);
	WrbEngSetState(Eng, WRB_ES_STOPPING, WR_OK);
	/* Bounded in wall time: a sleep of "1 ms" lasts one timer tick (up to 15.6 ms), so counting sleeps would stretch the bound to half a minute. */
	Until = KeQueryInterruptTime() + (ULONGLONG)WRB_ENG_QUEUE_DRAIN_MS * 10000ull;
	while (InterlockedCompareExchange(&Eng->QueueBusy, 0, 0) != 0 && KeQueryInterruptTime() < Until) {
		WrbEngSleepMs(1);
	}

	/* 2. stop and join the thread: from here on this caller owns the core and the shim */
	(VOID)KeSetEvent(&Eng->Stop, IO_NO_INCREMENT, FALSE);
	if (Eng->ThreadObj != NULL) {
		(VOID)KeWaitForSingleObject(Eng->ThreadObj, Executive, KernelMode, FALSE, NULL);
		ObDereferenceObject(Eng->ThreadObj);
		Eng->ThreadObj = NULL;
	}

	/* 3. complete, abandon, close, destroy, free */
	Pin = WrbEngTeardown(Eng);
	ExFreePoolWithTag(Eng, WRB_TAG_MISC);
	if (Pin) {
		WrbDriverPin(); /* a quarantined WSK slot: its IRPs may still complete into code and memory that must stay (design 5.3, risk R20) */
	}
}

_Use_decl_annotations_ BOOLEAN WrbEngineWaitAttached(WRB_ENGINE *Eng)
{
	LARGE_INTEGER Timeout;

	WRB_ASSERT_PASSIVE();
	if (Eng->AttachWaitMs != 0 && Eng->State == (LONG)WRB_ES_STARTING) {
		ULONGLONG Start = KeQueryInterruptTime();
		NTSTATUS Wait;

		/* An upper bound, not a delay: the wait is on the event WrbEngSetState sets when the engine is READY or FAILED, so it ends the moment the image is open
		 * (design 29.3: the log line below says how long it really took, and why it ended). */
		Timeout.QuadPart = -(LONGLONG)Eng->AttachWaitMs * 10000;
		Wait = KeWaitForSingleObject(&Eng->AttachDone, Executive, KernelMode, FALSE, &Timeout);
		WRB_LOG_INFO("HwFindAdapter: attach wait ended after %lu ms of at most %lu ms (%s), engine state %lu\n",
			     (ULONG)((KeQueryInterruptTime() - Start) / 10000ull), Eng->AttachWaitMs, Wait == STATUS_TIMEOUT ? "limit reached" : "engine settled",
			     (ULONG)Eng->State);
	}
	return (BOOLEAN)(Eng->State == (LONG)WRB_ES_READY);
}

/* ---- what the other callbacks ask ------------------------------------------------------------------------------------------- */

_Use_decl_annotations_ WRB_ENGINE_STATE WrbEngineState(const WRB_ENGINE *Eng)
{
	return (WRB_ENGINE_STATE)Eng->State;
}

_Use_decl_annotations_ BOOLEAN WrbEngineDiskInfo(const WRB_ENGINE *Eng, WRB_DISK_INFO *Info)
{
	WRB_ENGINE *E = (WRB_ENGINE *)Eng; /* the lock is a mutable part of the snapshot, not of the engine's logical state */
	KIRQL Old;
	BOOLEAN Valid;

	KeAcquireSpinLock(&E->InfoLock, &Old);
	Valid = E->InfoValid;
	if (Valid) {
		*Info = E->Info;
	}
	KeReleaseSpinLock(&E->InfoLock, Old);
	if (!Valid) {
		RtlZeroMemory(Info, sizeof(*Info));
	}
	return Valid;
}

_Use_decl_annotations_ VOID WrbEngineLastStatus(const WRB_ENGINE *Eng, wr_status *WrStatus, NTSTATUS *NtStatus)
{
	if (WrStatus != NULL) {
		*WrStatus = (wr_status)Eng->LastWrStatus;
	}
	if (NtStatus != NULL) {
		*NtStatus = (NTSTATUS)Eng->LastNtStatus;
	}
}

_Use_decl_annotations_ ULONG WrbEngineConfiguredMaxTransfer(const WRB_ENGINE *Eng)
{
	return Eng->MaxTransfer;
}

_Use_decl_annotations_ WRB_IO_POOL *WrbEnginePool(WRB_ENGINE *Eng)
{
	return Eng->IoPool;
}

/*
 * The SRB's own timeout (seconds), read while the context is QUEUED and the SRB is therefore still ours to read: the engine thread must
 * never dereference an SRB (an abort or a reset may complete it at any moment), so the one safe read is here, under the context lock, before
 * the push. It is stashed in the core request's `reserved` word: the request is all zero between WrbIoArm and the engine's admit (which
 * rebuilds it), and the core never reads that member. The engine takes it back before it admits (design 3.5, review finding F10).
 */
static VOID WrbEngStashSrbTimeout(WRB_IO *Io)
{
	KIRQL Old;

	KeAcquireSpinLock(&Io->Lock, &Old);
	if (Io->State == WRB_IO_QUEUED && Io->Srb != NULL) {
		Io->Req.reserved = (uint32_t)SrbGetTimeOutValue(Io->Srb);
	}
	KeReleaseSpinLock(&Io->Lock, Old);
}

_Use_decl_annotations_ BOOLEAN WrbEngineQueueIo(WRB_ENGINE *Eng, WRB_IO *Io)
{
	BOOLEAN Taken = FALSE;

	(VOID)InterlockedIncrement(&Eng->QueueBusy);
	/* Accepting is cleared before Destroy starts waiting for QueueBusy, so a call that passes this test is waited for. A FAILED engine that
	 * never had an image has no LUN (the SCSI layer does not call us); one that had keeps failing requests with its status, loudly. */
	if (InterlockedCompareExchange(&Eng->Accepting, 1, 1) == 1 &&
	    (Eng->State != (LONG)WRB_ES_FAILED || Eng->InfoValid)) {
		WrbEngStashSrbTimeout(Io);
		WrbIoPush(Io);
		(VOID)KeSetEvent(&Eng->Wake, IO_NO_INCREMENT, FALSE);
		Taken = TRUE;
	}
	(VOID)InterlockedDecrement(&Eng->QueueBusy);
	return Taken;
}

_Use_decl_annotations_ BOOLEAN WrbEngineAbort(WRB_ENGINE *Eng, PVOID TargetSrb)
{
	WRB_IO_RESULT Res;

	WrbEngPlainResult(&Res, SRB_STATUS_ABORTED);
	if (!WrbIoAbortSrb(Eng->IoPool, TargetSrb, &Res)) {
		return FALSE;
	}
	/* The pool counted the orphaning before this wake (WrbIoOrphanEpoch), so the thread's scan finds it. */
	(VOID)KeSetEvent(&Eng->Wake, IO_NO_INCREMENT, FALSE);
	return TRUE;
}

_Use_decl_annotations_ VOID WrbEngineOrphanAll(WRB_ENGINE *Eng, UCHAR SrbStatus)
{
	WRB_IO_RESULT Res;

	WrbEngPlainResult(&Res, SrbStatus);
	if (WrbIoOrphanAll(Eng->IoPool, &Res) != 0) {
		(VOID)KeSetEvent(&Eng->Wake, IO_NO_INCREMENT, FALSE);
	}
}

_Use_decl_annotations_ VOID WrbEngineSetPaused(WRB_ENGINE *Eng, BOOLEAN Paused)
{
	(VOID)InterlockedExchange(&Eng->Paused, Paused ? 1 : 0);
	if (!Paused) {
		(VOID)InterlockedExchange64(&Eng->ShutdownAtMs, 0); /* a restart: the adapter's shutdown function of an earlier stop no longer limits the requests (design 31.2.4) */
	}
}

_Use_decl_annotations_ VOID WrbEngineNoteShutdown(WRB_ENGINE *Eng)
{
	LONG64 Now = (LONG64)(KeQueryInterruptTime() / 10000ull);

	if (Now == 0) {
		Now = 1; /* 0 means "not seen" */
	}
	if (InterlockedCompareExchange64(&Eng->ShutdownAtMs, Now, 0) == 0) {
		WRB_LOG_INFO("shutdown: the adapter's shutdown function was seen; requests queued from now on live at most %lu ms\n", (ULONG)WRB_ENG_SHUTDOWN_IO_MS);
	}
}

_Use_decl_annotations_ VOID WrbEngineSetPortReady(WRB_ENGINE *Eng, BOOLEAN Ready)
{
	(VOID)InterlockedExchange(&Eng->PortReady, Ready ? 1 : 0);
}
