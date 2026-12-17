/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_hostops.c - wr_host_ops for the Windows kernel (see wrb_hostops.h).
 */
#include "wrb_hostops.h"
#include "wrb_log.h"

#include <bcrypt.h>

#include "winrbd/wr_err.h"

/* CNG, PASSIVE_LEVEL. Used by the reserve's refill thread and, before the refill thread exists, by the attach thread. */
static NTSTATUS WrbCngRandom(PUCHAR Out, ULONG N)
{
	return BCryptGenRandom(NULL, Out, N, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
}

/* The core calls random() only from wr_client_create (the attach thread, before the engine thread exists) and from the engine thread. After
 * WrbRandomStart the engine thread copies bytes out of non-paged memory (wrb_hostops.h: CNG may be paged out, the refill thread takes that fault
 * instead). When the ring holds fewer bytes than asked, the call is answered from CNG on the spot, as before the reserve existed, and counted:
 * the core treats WR_E_HOST_RANDOM from a handshake as the end of the client (check_fatal in wr_client.c), so a ring that is empty for a moment
 * must not be passed on as a failure and cost the boot or system disk. The bytes still come from the system generator, never from something weaker. */
static wr_status WrbRandom(void *Ctx, uint8_t *Out, size_t N)
{
	WRB_RANDOM *R = (WRB_RANDOM *)Ctx;
	KIRQL Old;
	int Ok;
	int Want;

	if (N > MAXULONG) {
		return WR_E_HOST_RANDOM;
	}
	if (InterlockedCompareExchange(&R->Direct, 1, 1) == 1) {
		return NT_SUCCESS(WrbCngRandom((PUCHAR)Out, (ULONG)N)) ? WR_OK : WR_E_HOST_RANDOM;
	}
	KeAcquireSpinLock(&R->Lock, &Old);
	Ok = WrbEntropyTake(&R->Pool, Out, N);
	Want = WrbEntropyWantsRefill(&R->Pool);
	KeReleaseSpinLock(&R->Lock, Old);
	if (Want) {
		(VOID)KeSetEvent(&R->Refill, IO_NO_INCREMENT, FALSE);
	}
	if (Ok) {
		return WR_OK;
	}
	/* The ring ran dry (the refill thread was late). CNG is PASSIVE_LEVEL code: at a higher level there is nothing to fall back to. */
	if (KeGetCurrentIrql() > PASSIVE_LEVEL) {
		return WR_E_HOST_RANDOM;
	}
	return NT_SUCCESS(WrbCngRandom((PUCHAR)Out, (ULONG)N)) ? WR_OK : WR_E_HOST_RANDOM;
}

/* Top the ring up to full: one CNG call of at most 256 bytes at a time, outside the lock. TRUE = the ring is full now. */
static BOOLEAN WrbRandomFill(WRB_RANDOM *R)
{
	UCHAR Chunk[256];
	KIRQL Old;
	ULONG Space;
	NTSTATUS Nt;
	BOOLEAN Full = FALSE;

	for (;;) {
		KeAcquireSpinLock(&R->Lock, &Old);
		Space = WrbEntropySpace(&R->Pool);
		KeReleaseSpinLock(&R->Lock, Old);
		if (Space == 0) {
			Full = TRUE;
			break;
		}
		if (Space > sizeof(Chunk)) {
			Space = sizeof(Chunk);
		}
		Nt = WrbCngRandom(Chunk, Space);
		KeAcquireSpinLock(&R->Lock, &Old);
		if (NT_SUCCESS(Nt)) {
			(VOID)WrbEntropyPut(&R->Pool, Chunk, Space); /* only takes shrink the ring: the room measured above is still there */
			R->Refills++;
		} else {
			R->FillFailures++;
		}
		KeReleaseSpinLock(&R->Lock, Old);
		if (!NT_SUCCESS(Nt)) {
			break;
		}
	}
	RtlSecureZeroMemory(Chunk, sizeof(Chunk));
	return Full;
}

_Use_decl_annotations_ NTSTATUS WrbRandomInit(WRB_RANDOM *R)
{
	WRB_ASSERT_PASSIVE();
	RtlZeroMemory(R, sizeof(*R));
	KeInitializeSpinLock(&R->Lock);
	KeInitializeEvent(&R->Refill, SynchronizationEvent, FALSE);
	KeInitializeEvent(&R->Stop, NotificationEvent, FALSE);
	WrbEntropyInit(&R->Pool);
	R->Direct = 1;
	R->Inited = TRUE;
	if (!WrbRandomFill(R)) {
		WRB_LOG_ERROR("random: the reserve could not be filled from CNG\n");
		return STATUS_UNSUCCESSFUL;
	}
	return STATUS_SUCCESS;
}

#define WRB_RANDOM_POLL_MS 1000u /* the refill thread looks at the ring at least this often (a wake-up cannot be lost, this is a safety net) */

static KSTART_ROUTINE WrbRandomThread;

_Use_decl_annotations_ static VOID WrbRandomThread(PVOID Context)
{
	WRB_RANDOM *R = (WRB_RANDOM *)Context;
	PVOID Objs[2];
	LARGE_INTEGER Timeout;
	NTSTATUS W;
	KIRQL Old;
	int Want;

	/* The engine thread runs at LOW_REALTIME_PRIORITY so that ordinary threads cannot hold the disk; the thread that keeps its reserve full runs at the
	 * same priority, or a busy processor starves the supplier instead of the consumer. It sleeps on its events and works for microseconds each time. */
	(VOID)KeSetPriorityThread(KeGetCurrentThread(), LOW_REALTIME_PRIORITY);
	Objs[0] = &R->Refill;
	Objs[1] = &R->Stop;
	Timeout.QuadPart = -(LONGLONG)WRB_RANDOM_POLL_MS * 10000;
	for (;;) {
		W = KeWaitForMultipleObjects(2, Objs, WaitAny, Executive, KernelMode, FALSE, &Timeout, NULL);
		if (W == STATUS_WAIT_1 || KeReadStateEvent(&R->Stop) != 0) {
			break;
		}
		KeAcquireSpinLock(&R->Lock, &Old);
		Want = WrbEntropyWantsRefill(&R->Pool);
		KeReleaseSpinLock(&R->Lock, Old);
		if (W == STATUS_WAIT_0 || Want) {
			(VOID)WrbRandomFill(R);
		}
	}
	PsTerminateSystemThread(STATUS_SUCCESS);
}

_Use_decl_annotations_ NTSTATUS WrbRandomStart(WRB_RANDOM *R)
{
	HANDLE Thread = NULL;
	OBJECT_ATTRIBUTES Attr;
	NTSTATUS Status;

	WRB_ASSERT_PASSIVE();
	if (R->ThreadObj != NULL) {
		return STATUS_INVALID_DEVICE_STATE;
	}
	InitializeObjectAttributes(&Attr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
	Status = PsCreateSystemThread(&Thread, THREAD_ALL_ACCESS, &Attr, NULL, NULL, WrbRandomThread, R);
	if (!NT_SUCCESS(Status)) {
		return Status; /* the caller keeps answering from CNG: the old behaviour, logged */
	}
	Status = ObReferenceObjectByHandle(Thread, SYNCHRONIZE, *PsThreadType, KernelMode, (PVOID *)&R->ThreadObj, NULL);
	(VOID)ZwClose(Thread);
	if (!NT_SUCCESS(Status)) {
		/* The thread runs and cannot be joined: stop it by its event and let it go; the caller answers from CNG. */
		(VOID)KeSetEvent(&R->Stop, IO_NO_INCREMENT, FALSE);
		return Status;
	}
	(VOID)InterlockedExchange(&R->Direct, 0);
	return STATUS_SUCCESS;
}

_Use_decl_annotations_ VOID WrbRandomStop(WRB_RANDOM *R)
{
	KIRQL Old;

	WRB_ASSERT_PASSIVE();
	if (!R->Inited) {
		return;
	}
	(VOID)InterlockedExchange(&R->Direct, 1); /* nothing refills any more: a late call is answered from CNG on its own thread */
	(VOID)KeSetEvent(&R->Stop, IO_NO_INCREMENT, FALSE);
	if (R->ThreadObj != NULL) {
		(VOID)KeWaitForSingleObject(R->ThreadObj, Executive, KernelMode, FALSE, NULL);
		ObDereferenceObject(R->ThreadObj);
		R->ThreadObj = NULL;
	}
	KeAcquireSpinLock(&R->Lock, &Old);
	WrbEntropyWipe(&R->Pool);
	KeReleaseSpinLock(&R->Lock, Old);
}

_Use_decl_annotations_ VOID WrbRandomGetStats(WRB_RANDOM *R, WRB_RANDOM_STATS *Stats)
{
	KIRQL Old;

	KeAcquireSpinLock(&R->Lock, &Old);
	Stats->Avail = R->Pool.Avail;
	Stats->MinAvail = R->Pool.MinAvail;
	Stats->Taken = R->Pool.Taken;
	Stats->Starved = R->Pool.Starved;
	Stats->Refills = R->Refills;
	Stats->FillFailures = R->FillFailures;
	KeReleaseSpinLock(&R->Lock, Old);
}

/* A log record is a static message and four numbers; the core never puts a key, a ticket or payload in one (a canary test in the
 * harness checks that). The driver adds nothing to it. */
static void WrbCoreLog(void *Ctx, const wr_log_rec *Rec)
{
	ULONG Level;

	UNREFERENCED_PARAMETER(Ctx);
	switch (Rec->level) {
	case WR_LOG_ERR:
		Level = DPFLTR_ERROR_LEVEL;
		break;
	case WR_LOG_WARN:
		Level = DPFLTR_WARNING_LEVEL;
		break;
	default:
		Level = DPFLTR_INFO_LEVEL;
		break;
	}
	DbgPrintEx(DPFLTR_SCSIMINIPORT_ID, Level, "winrbd core: %s mod=%u conn=%u st=%d a=%llx %llx %llx %llx\n", Rec->msg,
		   (ULONG)Rec->module, Rec->conn, Rec->status, Rec->a0, Rec->a1, Rec->a2, Rec->a3);
#ifdef WRB_LAB_SERIAL_LOG
	/* Lab builds: the core's records of level INFO and above also go to the lab serial port (design 30.9 H2: a lost session and its reconnect are in the core's own
	 * lines). The message is the core's static literal, the rest are numbers; the lab sink takes 512 bytes a line (it took 192 until design 31.6), so only two numbers are written. */
	if (Rec->level <= WR_LOG_INFO) {
		WrbLabSerialLog("winrbd core: %s mod=%u conn=%u st=%d a=%llx %llx\n", Rec->msg, (ULONG)Rec->module, (ULONG)Rec->conn, (int)Rec->status, Rec->a0, Rec->a1);
	}
#endif
}

_Use_decl_annotations_ VOID WrbHostOpsInit(wr_host_ops *Ops, WRB_RANDOM *R)
{
	RtlZeroMemory(Ops, sizeof(*Ops));
	Ops->size = sizeof(*Ops);
	Ops->ctx = R;
	Ops->random = WrbRandom;
	Ops->log = WrbCoreLog;
	Ops->prim = NULL;
}
