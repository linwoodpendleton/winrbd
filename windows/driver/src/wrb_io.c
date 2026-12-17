/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_io.c - the I/O context pool and its state machine (see wrb_io.h and design sections 3.3 and 3.5).
 *
 * Everything the I/O path needs is allocated here once, at attach, from non-paged pool: the contexts (one block) and, through
 * wrb_bounce.c, the bounce slots. After that no function of this file allocates.
 *
 * The rules, in the order the code applies them:
 *   - A context is changed only under its own spin lock, and only by the functions of this file.
 *   - Whoever moves a context out of QUEUED / SUBMITTED fills the SRB under the lock, takes the SRB pointer into a local, clears
 *     Srb under the lock, drops the lock, and only then notifies storport. The SRB is never read after the notification.
 *   - A context goes back to the free list only from ORPHAN or DONE with InCore == FALSE (wrb_io.h), through WrbIoRecycle, which
 *     bumps the generation and gives the bounce slot back. FREE is reached once per life: a second recycle finds FREE and is refused.
 *   - A copy between an SRB buffer and a bounce slot is made under the lock, only while the SRB is still attached, and only after
 *     the SRB buffer's length was checked against the request again.
 *
 * Kernel APIs, with IRQL and boot-start availability. IRQL is from the Microsoft page (learn.microsoft.com/en-us/windows-hardware/drivers/ddi/
 * wdm/, page name in brackets; pages re-read 2026-11-29 unless marked). Every one is an export of ntoskrnl.exe / hal that every storage
 * miniport links, so all are available to a boot-start driver (design 11; checked by name against ntoskrnl.lib of the NuGet WDK).
 *   ExAllocatePool2 / ExFreePoolWithTag   <= DISPATCH_LEVEL [nf-wdm-exallocatepool2]; used at PASSIVE (create / destroy) only. Zero-filled
 *                                         unless POOL_FLAG_UNINITIALIZED; a block under PAGE_SIZE is 16-byte aligned on x64 (the lists need it).
 *   ExInitializeSListHead                 any [nf-wdm-initializeslisthead, not re-read]
 *   InterlockedPushEntrySList / PopEntrySList / FlushSList   (x64 macros of the ExInterlocked*SList routines) any level, list head and entries
 *                                         resident [nf-wdm-exinterlockedpushentryslist, nf-wdm-exinterlockedflushslist]; Pop: same family, not re-read
 *   ExQueryDepthSList                     <= DISPATCH_LEVEL [nf-wdm-exquerydepthslist]; statistics only
 *   KeInitializeSpinLock                  any [nf-wdm-keinitializespinlock, not re-read]
 *   KeAcquireSpinLock / KeReleaseSpinLock <= DISPATCH_LEVEL [nf-wdm-keacquirespinlock]. The page lists HwStorPortProhibitedDDIs among the rules
 *                                         that name it: that rule is for physical miniports (design 11); the code under the lock touches only
 *                                         non-paged memory (the context, the SRB the caller owns, the bounce slot).
 *   KeQueryInterruptTime                  any level [nf-wdm-kequeryinterrupttime]
 *   InterlockedIncrement / Increment64 / Exchange   any [intrinsics]
 *   RtlCopyMemory, RtlZeroMemory, RtlSecureZeroMemory   any
 *   StorPortNotification(RequestComplete) WrbIoStorportNotify only; the page names no IRQL: the engine calls it at PASSIVE_LEVEL and HwResetBus
 *                                         at DISPATCH_LEVEL (design 11: unverified from a system thread, Verifier in part B)
 */
#include "wrb_io.h"
#include "wrb_log.h"

#ifndef WRB_IO_HOST_TEST
#include "wrb_sense.h"
#endif

struct WRB_IO_POOL {
	DECLSPEC_ALIGN(MEMORY_ALLOCATION_ALIGNMENT) SLIST_HEADER FreeList;
	DECLSPEC_ALIGN(MEMORY_ALLOCATION_ALIGNMENT) SLIST_HEADER SubmitList;
	WRB_IO *Ios;             /* the contexts, directly behind this header in the same allocation */
	ULONG Count;
	ULONG MaxBounce;         /* the largest request a bounce slot holds */
	SIZE_T Bytes;            /* size of the whole allocation */
	WRB_BOUNCE *Bounce;
	WRB_IO_HOST Host;
	volatile LONG OrphanEpoch;
	volatile LONG64 Acquired;
	volatile LONG64 PoolEmpty;
	volatile LONG64 Backpressure;
	volatile LONG64 Orphaned;
	volatile LONG64 Completed;
	volatile LONG64 Refused;
};

C_ASSERT((sizeof(WRB_IO_POOL) % MEMORY_ALLOCATION_ALIGNMENT) == 0);
C_ASSERT((sizeof(WRB_IO) % MEMORY_ALLOCATION_ALIGNMENT) == 0);

/* ---- the result of an engine-side failure (a context that cannot be served) --------------------------------------- */

static VOID WrbIoErrorResult(WRB_IO_RESULT *Result)
{
	RtlZeroMemory(Result, sizeof(*Result));
	Result->SrbStatus = SRB_STATUS_ERROR;
	Result->ScsiStatus = 0; /* SCSISTAT_GOOD: a plain SRB error without sense data */
}

static BOOLEAN WrbIoIsDataKind(ULONG Kind)
{
	return Kind == WRB_IOK_READ || Kind == WRB_IOK_WRITE;
}

/* Why a call was refused. A number, never text: the log shows "io pool refused a call: reason N" (wrb_log.h allows numbers only). */
#define WRB_REFUSE_RECYCLE 1u       /* recycle of a context that was not ORPHAN / DONE, or the core still had it */
#define WRB_REFUSE_BOUNCE 2u        /* the bounce allocator refused a release (a slot not in use, or numbers that name none) */
#define WRB_REFUSE_ARM 3u           /* arm of a context that was not FREE */
#define WRB_REFUSE_UNQUEUE 4u       /* unqueue of a context that was neither QUEUED nor ORPHAN */
#define WRB_REFUSE_EXT_RANGE 5u     /* SRB extension names no context of this pool */
#define WRB_REFUSE_EXT_STALE 6u     /* SRB extension generation is not the context's */
#define WRB_REFUSE_ADMIT_STATE 7u   /* admit of a context that was not QUEUED */
#define WRB_REFUSE_ADMIT_RACE 8u    /* the context left QUEUED in a way other than an orphaning while the engine admitted it */
#define WRB_REFUSE_COMPLETE 9u      /* completion of a context that is FREE or DONE: the double completion that cannot happen */

static VOID WrbIoRefuse(WRB_IO_POOL *Pool, ULONG Reason)
{
	LONG64 N = InterlockedIncrement64(&Pool->Refused);

	/* A broken caller refuses at I/O rate: log the first few and then only every 1024th (the counter in the statistics has the rest), so
	 * the debugger channel is not flooded from DISPATCH_LEVEL. */
	if (N <= 8 || (N & 1023) == 0) {
		WRB_LOG_WARN("io pool refused a call: reason %lu (total %lu)\n", Reason, (ULONG)N);
	}
}

/* ---- create / destroy -------------------------------------------------------------------------------------------- */

_Use_decl_annotations_ NTSTATUS WrbIoPoolCreate(const WRB_IO_POOL_PARAMS *Params, WRB_IO_POOL **Out)
{
	WRB_IO_POOL *Pool;
	SIZE_T Bytes;
	SIZE_T Array;
	NTSTATUS Status;
	ULONG I;

	WRB_ASSERT_PASSIVE();
	if (Out == NULL) {
		return STATUS_INVALID_PARAMETER;
	}
	*Out = NULL;
	if (Params == NULL || Params->Contexts == 0u || Params->Host.Fill == NULL || Params->Host.Notify == NULL) {
		return STATUS_INVALID_PARAMETER;
	}
	if (!NT_SUCCESS(RtlSIZETMult(sizeof(WRB_IO), Params->Contexts, &Array)) || !NT_SUCCESS(RtlSIZETAdd(sizeof(WRB_IO_POOL), Array, &Bytes))) {
		return STATUS_INTEGER_OVERFLOW;
	}

	Pool = (WRB_IO_POOL *)ExAllocatePool2(POOL_FLAG_NON_PAGED, Bytes, WRB_TAG_IO);
	if (Pool == NULL) {
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	/* The lists need 16-byte alignment (SLIST_HEADER, SLIST_ENTRY); a pool block of this size is, and so is every WRB_IO (its size is a multiple of 16). */
	if (((ULONG_PTR)Pool & (MEMORY_ALLOCATION_ALIGNMENT - 1u)) != 0u) {
		ExFreePoolWithTag(Pool, WRB_TAG_IO);
		return STATUS_DATATYPE_MISALIGNMENT;
	}
	Pool->Bytes = Bytes;
	Pool->Count = Params->Contexts;
	Pool->Host = Params->Host;
	Pool->Ios = (WRB_IO *)(Pool + 1);

	Status = WrbBounceCreate(&Params->Bounce, &Pool->Bounce);
	if (!NT_SUCCESS(Status)) {
		ExFreePoolWithTag(Pool, WRB_TAG_IO);
		return Status;
	}
	Pool->MaxBounce = WrbBounceMaxBytes(Pool->Bounce);

	ExInitializeSListHead(&Pool->FreeList);
	ExInitializeSListHead(&Pool->SubmitList);
	for (I = 0; I < Pool->Count; I++) {
		WRB_IO *Io = &Pool->Ios[I];

		KeInitializeSpinLock(&Io->Lock);
		Io->State = WRB_IO_FREE;
		Io->Pool = Pool;
	}
	/* Reverse order: the first acquire returns context 0 (readable dumps; nothing depends on it). */
	for (I = Pool->Count; I > 0u; I--) {
		(void)InterlockedPushEntrySList(&Pool->FreeList, &Pool->Ios[I - 1u].Link);
	}
	*Out = Pool;
	return STATUS_SUCCESS;
}

_Use_decl_annotations_ BOOLEAN WrbIoPoolDestroy(WRB_IO_POOL *Pool)
{
	ULONG I;
	KIRQL Old;

	WRB_ASSERT_PASSIVE();
	for (I = 0; I < Pool->Count; I++) {
		WRB_IO *Io = &Pool->Ios[I];
		LONG St;

		KeAcquireSpinLock(&Io->Lock, &Old);
		St = Io->State;
		KeReleaseSpinLock(&Io->Lock, Old);
		if (St != WRB_IO_FREE) {
			/* Something may still reference the context or its bounce slot (the core, an SRB): freeing now would be a use-after-free. */
			WRB_LOG_ERROR("io pool destroy refused: context %lu is not free (state %ld)\n", I, St);
			return FALSE;
		}
	}
	if (!WrbBounceDestroy(Pool->Bounce)) {
		return FALSE;
	}
	Pool->Bounce = NULL;
	(void)InterlockedFlushSList(&Pool->FreeList);
	(void)InterlockedFlushSList(&Pool->SubmitList);
	RtlSecureZeroMemory(Pool, Pool->Bytes);
	ExFreePoolWithTag(Pool, WRB_TAG_IO);
	return TRUE;
}

#ifdef WRB_LAB_SERIAL_LOG
_Use_decl_annotations_ VOID WrbIoPoolLabDumpBusy(const WRB_IO_POOL *Pool, ULONG Max)
{
	ULONG I;
	ULONG Shown = 0;
	ULONGLONG Now = (ULONGLONG)KeQueryInterruptTime();

	for (I = 0; I < Pool->Count && Shown < Max; I++) {
		const WRB_IO *Io = &Pool->Ios[I];
		LONG St = Io->State;

		if (St == (LONG)WRB_IO_FREE) {
			continue;
		}
		Shown++;
		WRB_LOG_INFO("diag: busy io kind %lu state %ld incore %lu offset %I64u length %I64u age %I64u ms\n", Io->Kind, St, (ULONG)Io->InCore, Io->Offset, Io->Length,
			     Now >= Io->QueuedAt ? (Now - Io->QueuedAt) / 10000ull : 0ull);
	}
	WRB_LOG_INFO("diag: %lu busy contexts shown (limit %lu)\n", Shown, Max);
}
#endif

_Use_decl_annotations_ VOID WrbIoPoolGetStats(const WRB_IO_POOL *Pool, WRB_IO_STATS *Stats)
{
	RtlZeroMemory(Stats, sizeof(*Stats));
	Stats->Contexts = Pool->Count;
	Stats->Free = (ULONG)ExQueryDepthSList((PSLIST_HEADER)&Pool->FreeList);
	Stats->Acquired = (ULONGLONG)Pool->Acquired;
	Stats->PoolEmpty = (ULONGLONG)Pool->PoolEmpty;
	Stats->BounceBackpressure = (ULONGLONG)Pool->Backpressure;
	Stats->Orphaned = (ULONGLONG)Pool->Orphaned;
	Stats->Completed = (ULONGLONG)Pool->Completed;
	Stats->Refused = (ULONGLONG)Pool->Refused;
	WrbBounceGetStats(Pool->Bounce, &Stats->Bounce);
}

_Use_decl_annotations_ ULONG WrbIoPoolMaxTransfer(const WRB_IO_POOL *Pool)
{
	return Pool->MaxBounce;
}

/* ---- recycling ---------------------------------------------------------------------------------------------------- */

/* ORPHAN or DONE, and the core does not know it (InCore FALSE) -> FREE, bounce slot back, generation bumped, on the free list.
 * Refuses anything else (and a second recycle of the same life: the state is FREE by then). */
static BOOLEAN WrbIoRecycle(WRB_IO *Io)
{
	WRB_IO_POOL *Pool = Io->Pool;
	KIRQL Old;
	LONG St;
	ULONG Class;
	ULONG Index;
	BOOLEAN HadBounce;

	KeAcquireSpinLock(&Io->Lock, &Old);
	St = Io->State;
	if ((St != WRB_IO_ORPHAN && St != WRB_IO_DONE) || Io->InCore) {
		KeReleaseSpinLock(&Io->Lock, Old);
		WrbIoRefuse(Pool, WRB_REFUSE_RECYCLE);
		return FALSE;
	}
	HadBounce = (BOOLEAN)(Io->Bounce != NULL);
	Class = Io->BounceClass;
	Index = Io->BounceIndex;

	Io->Srb = NULL;
	Io->SrbBuffer = NULL;
	Io->SrbLength = 0u;
	Io->Kind = WRB_IOK_NONE;
	Io->CancelSent = FALSE;
	Io->Taken = FALSE;
	Io->BounceClass = WRB_BOUNCE_CLASS_NONE;
	Io->BounceIndex = 0u;
	Io->Bounce = NULL;
	Io->Offset = 0u;
	Io->Length = 0u;
	Io->QueuedAt = 0u;
	RtlZeroMemory(&Io->Req, sizeof(Io->Req));
	Io->Generation++;
	Io->State = WRB_IO_FREE;
	KeReleaseSpinLock(&Io->Lock, Old);

	if (HadBounce && !WrbBounceRelease(Pool->Bounce, Class, Index)) {
		/* The slot was not in use: the context's slot numbers were wrong. The context itself is clean and goes back; the slot (if it is
		 * really lost) shows in the bounce statistics. */
		WrbIoRefuse(Pool, WRB_REFUSE_BOUNCE);
	}
	(void)InterlockedPushEntrySList(&Pool->FreeList, &Io->Link);
	return TRUE;
}

/* ---- StartIo side ------------------------------------------------------------------------------------------------- */

_Use_decl_annotations_ WRB_IO *WrbIoAcquire(WRB_IO_POOL *Pool)
{
	PSLIST_ENTRY Entry = InterlockedPopEntrySList(&Pool->FreeList);
	WRB_IO *Io;

	if (Entry == NULL) {
		(void)InterlockedIncrement64(&Pool->PoolEmpty);
		return NULL;
	}
	(void)InterlockedIncrement64(&Pool->Acquired);
	Io = CONTAINING_RECORD(Entry, WRB_IO, Link);
	Io->Link.Next = NULL;
	return Io;
}

/* Hand an acquired, unarmed context back (it is FREE and nobody else knows it). */
static VOID WrbIoGiveBack(WRB_IO *Io)
{
	(void)InterlockedPushEntrySList(&Io->Pool->FreeList, &Io->Link);
}

_Use_decl_annotations_ BOOLEAN WrbIoArm(WRB_IO *Io, PVOID Srb, PUCHAR SrbBuffer, ULONG SrbLength, WRB_IO_KIND Kind, ULONGLONG Offset,
					ULONGLONG Length, WRB_SRB_EXT *Ext)
{
	WRB_IO_POOL *Pool = Io->Pool;
	KIRQL Old;

	Ext->Io = NULL;
	Ext->Generation = 0u;
	Ext->Reserved = 0u;

	KeAcquireSpinLock(&Io->Lock, &Old);
	if (Io->State != WRB_IO_FREE) {
		KeReleaseSpinLock(&Io->Lock, Old);
		WrbIoRefuse(Pool, WRB_REFUSE_ARM);
		return FALSE; /* not ours to return */
	}
	if (Srb == NULL || (ULONG)Kind < WRB_IOK_READ || (ULONG)Kind > WRB_IOK_WRITE_SAME ||
	    (WrbIoIsDataKind((ULONG)Kind) && (Length == 0u || Length > Pool->MaxBounce || SrbBuffer == NULL || (ULONGLONG)SrbLength < Length))) {
		KeReleaseSpinLock(&Io->Lock, Old);
		WrbIoGiveBack(Io);
		return FALSE;
	}
	Io->Srb = Srb;
	Io->SrbBuffer = WrbIoIsDataKind((ULONG)Kind) ? SrbBuffer : NULL;
	Io->SrbLength = WrbIoIsDataKind((ULONG)Kind) ? SrbLength : 0u;
	Io->Kind = (ULONG)Kind;
	Io->InCore = FALSE;
	Io->CancelSent = FALSE;
	Io->Taken = FALSE;
	Io->Offset = Offset;
	Io->Length = Length;
	Io->QueuedAt = KeQueryInterruptTime();
	Io->State = WRB_IO_QUEUED;
	Ext->Io = Io;
	Ext->Generation = Io->Generation;
	KeReleaseSpinLock(&Io->Lock, Old);
	return TRUE;
}

_Use_decl_annotations_ VOID WrbIoPush(WRB_IO *Io)
{
	(void)InterlockedPushEntrySList(&Io->Pool->SubmitList, &Io->Link);
}

_Use_decl_annotations_ BOOLEAN WrbIoUnqueue(WRB_IO *Io)
{
	KIRQL Old;
	LONG St;
	BOOLEAN SrbIsOurs;

	KeAcquireSpinLock(&Io->Lock, &Old);
	St = Io->State;
	if (St != WRB_IO_QUEUED && St != WRB_IO_ORPHAN) {
		KeReleaseSpinLock(&Io->Lock, Old);
		WrbIoRefuse(Io->Pool, WRB_REFUSE_UNQUEUE);
		return FALSE;
	}
	/* QUEUED: nobody completed the SRB, the caller does. ORPHAN: a reset completed it already (before the engine refused it). */
	SrbIsOurs = (BOOLEAN)(St == WRB_IO_QUEUED);
	Io->Srb = NULL;
	Io->SrbBuffer = NULL;
	Io->State = WRB_IO_DONE; /* the recycle below demands ORPHAN or DONE; this context was never pushed and the core never saw it */
	KeReleaseSpinLock(&Io->Lock, Old);
	(void)WrbIoRecycle(Io);
	return SrbIsOurs;
}

_Use_decl_annotations_ WRB_IO *WrbIoFromExt(WRB_IO_POOL *Pool, const WRB_SRB_EXT *Ext)
{
	ULONG_PTR Base = (ULONG_PTR)Pool->Ios;
	ULONG_PTR At = (ULONG_PTR)Ext->Io;
	WRB_IO *Io;

	if (Ext->Io == NULL || At < Base || At - Base >= (ULONG_PTR)Pool->Count * sizeof(WRB_IO) || ((At - Base) % sizeof(WRB_IO)) != 0u) {
		WrbIoRefuse(Pool, WRB_REFUSE_EXT_RANGE);
		return NULL;
	}
	Io = Ext->Io;
	if (Io->Generation != Ext->Generation) {
		WrbIoRefuse(Pool, WRB_REFUSE_EXT_STALE);
		return NULL;
	}
	return Io;
}

/* ---- abort and reset ---------------------------------------------------------------------------------------------- */

/* QUEUED or SUBMITTED (and, when Target is not NULL, holding exactly that SRB pointer) -> ORPHAN, the SRB completed with Result.
 * Target is only compared. The state test before the lock is a hint that skips FREE / ORPHAN / DONE contexts cheaply; the real test is
 * under the lock. */
static BOOLEAN WrbIoOrphanMatching(WRB_IO *Io, PVOID Target, const WRB_IO_RESULT *Result)
{
	WRB_IO_POOL *Pool = Io->Pool;
	KIRQL Old;
	LONG St = Io->State;
	PVOID Srb;

	if (St != WRB_IO_QUEUED && St != WRB_IO_SUBMITTED) {
		return FALSE;
	}
	KeAcquireSpinLock(&Io->Lock, &Old);
	St = Io->State;
	if ((St != WRB_IO_QUEUED && St != WRB_IO_SUBMITTED) || Io->Srb == NULL || (Target != NULL && Io->Srb != Target)) {
		KeReleaseSpinLock(&Io->Lock, Old);
		return FALSE;
	}
	Srb = Io->Srb;
	Pool->Host.Fill(Pool->Host.Context, Srb, Result, 0u);
	Io->Srb = NULL;
	Io->SrbBuffer = NULL;
	Io->State = WRB_IO_ORPHAN;
	KeReleaseSpinLock(&Io->Lock, Old);

	(void)InterlockedIncrement64(&Pool->Orphaned);
	(void)InterlockedIncrement(&Pool->OrphanEpoch); /* before the caller wakes the engine */
	Pool->Host.Notify(Pool->Host.Context, Srb);     /* no lock held; the SRB is not read again */
	return TRUE;
}

_Use_decl_annotations_ BOOLEAN WrbIoOrphan(WRB_IO *Io, const WRB_IO_RESULT *Result)
{
	return WrbIoOrphanMatching(Io, NULL, Result);
}

_Use_decl_annotations_ BOOLEAN WrbIoAbortSrb(WRB_IO_POOL *Pool, PVOID TargetSrb, const WRB_IO_RESULT *Result)
{
	ULONG I;

	if (TargetSrb == NULL) {
		return FALSE;
	}
	for (I = 0; I < Pool->Count; I++) {
		if (WrbIoOrphanMatching(&Pool->Ios[I], TargetSrb, Result)) {
			return TRUE;
		}
	}
	return FALSE;
}

_Use_decl_annotations_ ULONG WrbIoOrphanAll(WRB_IO_POOL *Pool, const WRB_IO_RESULT *Result)
{
	ULONG I;
	ULONG N = 0u;

	for (I = 0; I < Pool->Count; I++) {
		if (WrbIoOrphanMatching(&Pool->Ios[I], NULL, Result)) {
			N++;
		}
	}
	return N;
}

_Use_decl_annotations_ LONG WrbIoOrphanEpoch(const WRB_IO_POOL *Pool)
{
	return Pool->OrphanEpoch;
}

/* ---- engine side -------------------------------------------------------------------------------------------------- */

_Use_decl_annotations_ WRB_IO *WrbIoTakeSubmitted(WRB_IO_POOL *Pool)
{
	PSLIST_ENTRY Entry = InterlockedFlushSList(&Pool->SubmitList);
	WRB_IO *Head = NULL;

	/* The list is LIFO: reverse it so that requests are admitted in the order StartIo saw them. */
	while (Entry != NULL) {
		PSLIST_ENTRY Next = Entry->Next;
		WRB_IO *Io = CONTAINING_RECORD(Entry, WRB_IO, Link);

		Io->Taken = TRUE; /* off the submit list from here on (WrbIoReap) */
		WrbIoSetNext(Io, Head);
		Head = Io;
		Entry = Next;
	}
	return Head;
}

static VOID WrbIoBuildReq(WRB_IO *Io, ULONG TimeoutMs)
{
	RtlZeroMemory(&Io->Req, sizeof(Io->Req));
	switch (Io->Kind) {
	case WRB_IOK_READ:
		Io->Req.kind = WR_IO_READ;
		break;
	case WRB_IOK_WRITE:
		Io->Req.kind = WR_IO_WRITE;
		break;
	case WRB_IOK_FLUSH:
		Io->Req.kind = WR_IO_FLUSH;
		break;
	case WRB_IOK_UNMAP:
		Io->Req.kind = WR_IO_DISCARD;
		break;
	case WRB_IOK_WRITE_SAME:
		Io->Req.kind = WR_IO_WRITE_ZEROES;
		break;
	default:
		Io->Req.kind = (wr_io_kind)0; /* not a kind: the core refuses it with WR_E_INVAL */
		break;
	}
	Io->Req.timeout_ms = TimeoutMs;
	if (Io->Req.kind != WR_IO_FLUSH) {
		Io->Req.offset = Io->Offset;
		Io->Req.length = Io->Length;
	}
	Io->Req.buf = Io->Bounce;
	Io->Req.user = Io;
}

_Use_decl_annotations_ VOID WrbIoPrepareReq(WRB_IO *Io, ULONG TimeoutMs)
{
	WrbIoBuildReq(Io, TimeoutMs);
}

_Use_decl_annotations_ WRB_ADMIT WrbIoAdmit(WRB_IO *Io, ULONG TimeoutMs)
{
	WRB_IO_POOL *Pool = Io->Pool;
	KIRQL Old;
	LONG St = Io->State; /* a hint: QUEUED is only left by the engine itself or by an orphaning, and ORPHAN is final */
	WRB_BOUNCE_RESULT Br;
	WRB_IO_RESULT Err;
	WRB_COMPLETE Done;
	ULONG Class = WRB_BOUNCE_CLASS_NONE;
	ULONG Index = 0u;
	PUCHAR Data = NULL;
	BOOLEAN Need = WrbIoIsDataKind(Io->Kind);
	BOOLEAN Bad = FALSE;

	if (St == WRB_IO_ORPHAN) {
		(void)WrbIoRecycle(Io); /* aborted while it waited; never admitted, so the core does not know it */
		return WRB_ADMIT_DEAD;
	}
	if (St != WRB_IO_QUEUED) {
		WrbIoRefuse(Pool, WRB_REFUSE_ADMIT_STATE);
		return WRB_ADMIT_BAD;
	}

	if (Need && Io->Bounce == NULL) {
		Br = WrbBounceAcquire(Pool->Bounce, (ULONG)Io->Length, &Class, &Index, &Data);
		if (Br == WRB_BOUNCE_EMPTY) {
			(void)InterlockedIncrement64(&Pool->Backpressure); /* back-pressure: not a failure, the request just waits */
			return WRB_ADMIT_BACKPRESSURE;
		}
		if (Br != WRB_BOUNCE_OK) {
			WrbIoErrorResult(&Err); /* no slot can ever hold this length: the SCSI layer's range check should have caught it */
			Done = WrbIoComplete(Io, &Err);
			return Done == WRB_COMPLETE_DONE ? WRB_ADMIT_FAILED : (Done == WRB_COMPLETE_ORPHAN ? WRB_ADMIT_DEAD : WRB_ADMIT_BAD);
		}
	}

	KeAcquireSpinLock(&Io->Lock, &Old);
	St = Io->State;
	if (St != WRB_IO_QUEUED) {
		/* Orphaned between the hint and the lock. The slot taken above goes back; the context is recycled. */
		KeReleaseSpinLock(&Io->Lock, Old);
		if (Data != NULL && !WrbBounceRelease(Pool->Bounce, Class, Index)) {
			WrbIoRefuse(Pool, WRB_REFUSE_BOUNCE);
		}
		if (St == WRB_IO_ORPHAN) {
			(void)WrbIoRecycle(Io);
			return WRB_ADMIT_DEAD;
		}
		WrbIoRefuse(Pool, WRB_REFUSE_ADMIT_RACE);
		return WRB_ADMIT_BAD;
	}
	if (Data != NULL) {
		Io->Bounce = Data;
		Io->BounceClass = Class;
		Io->BounceIndex = Index;
	}
	if (Io->Kind == WRB_IOK_WRITE) {
		/* The copy: under the lock, the SRB still attached (State is QUEUED, so Srb is valid), its buffer as long as the request. */
		if (Io->SrbBuffer == NULL || (ULONGLONG)Io->SrbLength < Io->Length || Io->Bounce == NULL) {
			Bad = TRUE;
		} else {
			RtlCopyMemory(Io->Bounce, Io->SrbBuffer, (SIZE_T)Io->Length);
		}
	}
	if (!Bad) {
		WrbIoBuildReq(Io, TimeoutMs);
		Io->State = WRB_IO_SUBMITTED;
	}
	KeReleaseSpinLock(&Io->Lock, Old);

	if (Bad) {
		WrbIoErrorResult(&Err);
		Done = WrbIoComplete(Io, &Err); /* releases the bounce slot attached above */
		return Done == WRB_COMPLETE_DONE ? WRB_ADMIT_FAILED : (Done == WRB_COMPLETE_ORPHAN ? WRB_ADMIT_DEAD : WRB_ADMIT_BAD);
	}
	return WRB_ADMIT_OK;
}

_Use_decl_annotations_ BOOLEAN WrbIoMarkInCore(WRB_IO *Io)
{
	Io->InCore = TRUE;
	return (BOOLEAN)(Io->State == WRB_IO_ORPHAN);
}

_Use_decl_annotations_ WRB_COMPLETE WrbIoComplete(WRB_IO *Io, const WRB_IO_RESULT *Result)
{
	WRB_IO_POOL *Pool = Io->Pool;
	WRB_IO_RESULT Local = *Result;
	KIRQL Old;
	LONG St;
	PVOID Srb = NULL;
	ULONG Transferred = 0u;

	KeAcquireSpinLock(&Io->Lock, &Old);
	St = Io->State;
	if (St == WRB_IO_QUEUED || St == WRB_IO_SUBMITTED) {
		Io->InCore = FALSE; /* the core returned it, or never had it */
		if (Local.SrbStatus == SRB_STATUS_SUCCESS && WrbIoIsDataKind(Io->Kind)) {
			if (Io->Bounce == NULL) {
				WrbIoErrorResult(&Local); /* a data request cannot succeed without ever having had its buffer */
			} else if (Io->Kind == WRB_IOK_READ) {
				if (Io->SrbBuffer != NULL && (ULONGLONG)Io->SrbLength >= Io->Length) {
					RtlCopyMemory(Io->SrbBuffer, Io->Bounce, (SIZE_T)Io->Length);
					Transferred = (ULONG)Io->Length;
				} else {
					WrbIoErrorResult(&Local);
				}
			} else {
				Transferred = (ULONG)Io->Length;
			}
		}
		Srb = Io->Srb;
		Pool->Host.Fill(Pool->Host.Context, Srb, &Local, Transferred);
		Io->Srb = NULL;
		Io->SrbBuffer = NULL;
		Io->State = WRB_IO_DONE;
	} else if (St == WRB_IO_ORPHAN) {
		Io->InCore = FALSE;
	}
	KeReleaseSpinLock(&Io->Lock, Old);

	if (Srb != NULL) {
		(void)InterlockedIncrement64(&Pool->Completed);
		Pool->Host.Notify(Pool->Host.Context, Srb); /* no lock held; the SRB is not read again */
		(void)WrbIoRecycle(Io);
		return WRB_COMPLETE_DONE;
	}
	if (St == WRB_IO_ORPHAN) {
		(void)WrbIoRecycle(Io);
		return WRB_COMPLETE_ORPHAN;
	}
	WrbIoRefuse(Pool, WRB_REFUSE_COMPLETE);
	return WRB_COMPLETE_REFUSED;
}

_Use_decl_annotations_ WRB_IO *WrbIoNextToCancel(WRB_IO_POOL *Pool, ULONG *Cursor)
{
	while (*Cursor < Pool->Count) {
		WRB_IO *Io = &Pool->Ios[*Cursor];

		(*Cursor)++;
		/* ORPHAN is final until the engine itself recycles the context, so reading it without the lock is sound; InCore and CancelSent are the engine's own. */
		if (Io->State == WRB_IO_ORPHAN && Io->InCore && !Io->CancelSent) {
			return Io;
		}
	}
	return NULL;
}

_Use_decl_annotations_ ULONG WrbIoReap(WRB_IO_POOL *Pool, BOOLEAN IncludingInCore)
{
	ULONG I;
	ULONG N = 0u;

	if (IncludingInCore) {
		/* Destroy path, StartIo is stopped: take what is still on the submit list off it (their links are about to go on the free list; a QUEUED
		 * one that was not orphaned stays QUEUED and WrbIoPoolDestroy refuses, as it must). */
		(void)WrbIoTakeSubmitted(Pool);
	}
	for (I = 0; I < Pool->Count; I++) {
		WRB_IO *Io = &Pool->Ios[I];

		if (Io->State != WRB_IO_ORPHAN || (!IncludingInCore && !Io->Taken)) {
			continue;
		}
		if (Io->InCore) {
			if (!IncludingInCore) {
				continue;
			}
			Io->InCore = FALSE;
		}
		if (WrbIoRecycle(Io)) {
			N++;
		}
	}
	return N;
}

/* ---- the real callbacks ------------------------------------------------------------------------------------------- */

#ifndef WRB_IO_HOST_TEST

_Use_decl_annotations_ VOID WrbIoStorportFill(PVOID Context, PVOID Srb, const WRB_IO_RESULT *Result, ULONG Transferred)
{
	UNREFERENCED_PARAMETER(Context);
	if (Result->ScsiStatus != SCSISTAT_GOOD) {
		/* CHECK CONDITION with sense data (the SRB status comes out of WrbSetSense: ERROR, plus AUTOSENSE_VALID when it was written). */
		WrbSetSense(Srb, Result->ScsiStatus, Result->SenseKey, Result->Asc, Result->Ascq, Result->InfoValid, Result->Information);
	} else {
		SrbSetScsiStatus(Srb, SCSISTAT_GOOD); /* not left to whatever the SRB carried from an earlier life */
		SrbSetSrbStatus(Srb, Result->SrbStatus);
	}
	/* A success that moved no data bytes of its own (flush, UNMAP, WRITE SAME) leaves the length as the SRB carries it: a data-out command that
	 * succeeded consumed its parameter list (UNMAP) or its one block (WRITE SAME), and reporting 0 would tell Storport the transfer fell short.
	 * Every other outcome (a failure, an abort, a reset) transferred nothing: 0. */
	if (Result->SrbStatus != SRB_STATUS_SUCCESS || Result->ScsiStatus != SCSISTAT_GOOD || Transferred != 0) {
		SrbSetDataTransferLength(Srb, Transferred);
	}
}

_Use_decl_annotations_ VOID WrbIoStorportNotify(PVOID Context, PVOID Srb)
{
	StorPortNotification(RequestComplete, Context, Srb);
}

#endif /* WRB_IO_HOST_TEST */
