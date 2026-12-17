/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_engine_loop.c - the engine thread and its loop (design 6.1; contract in wrb_engine.h, shared structure in wrb_engine_int.h).
 *
 * The thread is a system thread at PASSIVE_LEVEL and the ONLY code that calls wr_*, the WSK shim, or the pool's engine-side functions.
 * Per pass: take the new requests (copy write data into a bounce slot, wr_image_submit), cancel what an abort or a reset orphaned,
 * wr_client_run, carry out the core's connect / close actions, pump the sockets, pull the events, pull the finished requests and complete
 * their SRBs. Nothing here allocates; nothing here blocks except the one wait at the top of the loop and the WSK startup retry.
 *
 * The rules this file keeps (design 3.3):
 *   - a context's state is changed only by the pool's functions; whoever completes an SRB does so through WrbIoComplete, which takes the
 *     SRB pointer under the context lock and notifies storport after the lock is dropped (P2);
 *   - the engine thread never reads an SRB: the one SRB field it needs (the timeout) was stashed by WrbEngineQueueIo under the lock;
 *   - the thread never calls StorPortNotification before HwInitialize ran (P1): the only notification it makes outside the pool is
 *     BusChangeDetected, gated by PortReady in WrbEngNotifyBusChange;
 *   - a context that cannot be admitted stays in the engine's own backlog (never failed for lack of a bounce slot: back-pressure), each one
 *     bounded by IoTimeoutMs from the moment StartIo saw it (design 3.4);
 *   - the engine never reopens the image on a reset (3.5): a hung image shows as STALLED and the core owns the reconnects.
 *
 * Kernel APIs, IRQL and boot-start availability: those of wrb_engine.c, plus (all PASSIVE_LEVEL here, all ntoskrnl exports):
 *   KeWaitForMultipleObjects  PASSIVE_LEVEL for a non-zero timeout [nf-wdm-kewaitformultipleobjects]; two objects need no wait-block array
 *   KeReadStateEvent          <= DISPATCH_LEVEL [nf-wdm-kereadstateevent, not re-read]
 *   KeQuerySystemTime         any [nf-wdm-kequerysystemtime, not re-read]
 *   PsTerminateSystemThread   PASSIVE_LEVEL [nf-wdm-psterminatesystemthread]: the thread ends itself; the joiner (Destroy) waits on the thread object
 *   StorPortNotification(RequestComplete) is made by WrbIoStorportNotify (wrb_io.c), from this thread at PASSIVE_LEVEL (risk R2, design 11)
 * The core's clock is KeQueryInterruptTime() in milliseconds, the wall clock KeQuerySystemTime() converted to the Unix epoch (design 4.4).
 */
#include "wrb_engine_int.h"
#include "wrb_engine_calc.h"

#define WRB_ENG_UNIX_EPOCH_100NS 116444736000000000ull /* 1601-01-01 to 1970-01-01 in 100 ns units */
#define WRB_ENG_SPIN_PASSES 8u                         /* see WrbEngPass: wants-to-run-again passes before the thread insists on a short sleep */
#define WRB_ENG_SPIN_SLEEP_MS 5u

typedef struct WRB_ENG_DRAIN {
	LONG State;                  /* the engine state at the start of the drain */
	BOOLEAN CanSubmit;           /* READY or STALLED, image present, not paused */
	BOOLEAN Blocked;             /* the core's request table is full, or the per-pass cap was reached: admit nothing more */
	BOOLEAN More;                /* stopped early (cap): another pass is due at once */
	WRB_ENG_ORDER Order;         /* the flush barrier of this drain: an earlier request stays in the backlog, so a FLUSH must not overtake it (wrb_engine_calc.h) */
	ULONG Admitted;
	ULONGLONG NowMs;
	ULONGLONG KeepDeadlineMs;    /* set by WrbEngHandleIo when it asks to keep the context: when its IoTimeoutMs ends */
} WRB_ENG_DRAIN;

static ULONGLONG WrbEngNowMs(VOID)
{
	return KeQueryInterruptTime() / 10000ull; /* 100 ns units */
}

static VOID WrbEngClock(wr_clock *Clk)
{
	LARGE_INTEGER Sys;

	Clk->mono_ms = WrbEngNowMs();
	KeQuerySystemTime(&Sys);
	Clk->wall_ms = ((ULONGLONG)Sys.QuadPart > WRB_ENG_UNIX_EPOCH_100NS) ? (((ULONGLONG)Sys.QuadPart - WRB_ENG_UNIX_EPOCH_100NS) / 10000ull) : 0ull;
}

/* ---- the image --------------------------------------------------------------------------------------------------------------- */

static wr_status WrbEngOpenImage(WRB_ENGINE *Eng)
{
	wr_image_params P;

	RtlZeroMemory(&P, sizeof(P));
	P.size = sizeof(P);
	P.pool = Eng->PoolName;
	P.name = (Eng->ImageName[0] != '\0') ? Eng->ImageName : NULL;
	P.id = (Eng->ImageId[0] != '\0') ? Eng->ImageId : NULL;
	P.data_pool = (Eng->DataPool[0] != '\0') ? Eng->DataPool : NULL;
	P.snap_id = WR_SNAP_HEAD;
	P.open_timeout_ms = Eng->OpenTimeoutMs;
	P.want_write = Eng->WantWrite ? 1u : 0u;
	return wr_image_open(Eng->Client, &P, &Eng->Image);
}

/* The disk the image becomes: the numbers come from WrbEngCalcGeometry (wrb_engine_calc.h: size, object size, transfer limit clipped to the
 * bounce slots and the core), the names and the cluster identity from the engine's own copies of the configuration. */
static wr_status WrbEngBuildInfo(const WRB_ENGINE *Eng, const wr_image_info *I, WRB_DISK_INFO *D)
{
	wr_status St = WrbEngCalcGeometry(Eng->BlockSize, Eng->MaxTransfer, WrbIoPoolMaxTransfer(Eng->IoPool), I, D);

	if (St != WR_OK) {
		return St;
	}
	RtlCopyMemory(D->ImageId, I->image_id, sizeof(D->ImageId) - 1u);
	D->ImageId[sizeof(D->ImageId) - 1u] = '\0';
	RtlCopyMemory(D->Pool, Eng->PoolName, sizeof(D->Pool));
	RtlCopyMemory(D->Image, Eng->ImageName, sizeof(D->Image));
	D->Pool[sizeof(D->Pool) - 1u] = '\0';
	D->Image[sizeof(D->Image) - 1u] = '\0';
	D->FsidKnown = Eng->FsidKnown;
	RtlCopyMemory(D->Fsid, Eng->Fsid, sizeof(D->Fsid));
	return WR_OK;
}

static VOID WrbEngDropImage(WRB_ENGINE *Eng)
{
	if (Eng->Image != NULL) {
		(VOID)wr_image_close(Eng->Image, WR_CLOSE_ABANDON);
		Eng->Image = NULL;
	}
}

/* The image became WR_IMG_OPEN for the first time: validate, publish, READY, then tell storport the LUN exists (3.2). */
static VOID WrbEngOpened(WRB_ENGINE *Eng)
{
	wr_status St;

	St = wr_image_get_info(Eng->Image, &Eng->ImgInfo);
	if (St == WR_OK) {
		St = WrbEngBuildInfo(Eng, &Eng->ImgInfo, &Eng->NewInfo);
	}
	if (St != WR_OK) {
		WrbEngDropImage(Eng); /* a refused image is not kept open: no LUN, no I/O */
		WrbEngFail(Eng, St, STATUS_SUCCESS);
		return;
	}
	WrbEngPublishInfo(Eng, &Eng->NewInfo);
	WrbEngSetState(Eng, WRB_ES_READY, WR_OK); /* published first, so a scan that races with HwInitialize sees the disk (WrbEngNotifyBusChange) */
	WrbEngNotifyBusChange(Eng);
}

/* An open image changed (WR_EV_IMAGE): a new size is published and storport is told; anything the table of 7.3 refuses is kept out (the old values stay). */
static VOID WrbEngResized(WRB_ENGINE *Eng)
{
	if (wr_image_get_info(Eng->Image, &Eng->ImgInfo) != WR_OK) {
		return;
	}
	if (WrbEngBuildInfo(Eng, &Eng->ImgInfo, &Eng->NewInfo) != WR_OK) {
		WRB_LOG_WARN("engine: the image changed to a size the disk cannot present, the old size stays\n");
		return;
	}
	if (Eng->NewInfo.SizeBytes == Eng->Info.SizeBytes) { /* only this thread writes Info: the read needs no lock */
		return;
	}
	WrbEngPublishInfo(Eng, &Eng->NewInfo);
	WrbEngNotifyBusChange(Eng);
}

static VOID WrbEngCheckImage(WRB_ENGINE *Eng)
{
	const wr_errinfo *Err;
	wr_status St;
	LONG State = Eng->State;

	if (Eng->Image == NULL || State == (LONG)WRB_ES_FAILED || State == (LONG)WRB_ES_STOPPING) {
		return;
	}
	Eng->ImageDirty = FALSE;
	switch (wr_image_get_state(Eng->Image)) {
	case WR_IMG_OPEN:
		if (State == (LONG)WRB_ES_STARTING) {
			WrbEngOpened(Eng);
		} else {
			WrbEngResized(Eng);
		}
		return;
	case WR_IMG_OPENING:
		return;
	default:
		break;
	}

	/* Failed, closing or gone: say why, once. An open that timed out while the cluster refused us or was not there says what the cluster did,
	 * not that time ran out (the same rule as the iPXE session). */
	Err = wr_image_error(Eng->Image);
	St = Err->status;
	if (St == WR_OK) {
		St = WR_E_RBD_CLOSED;
	}
	if (St == WR_E_TIMEOUT && Eng->TroubleStatus != WR_OK && State == (LONG)WRB_ES_STARTING) {
		St = Eng->TroubleStatus;
	}
	if (State == (LONG)WRB_ES_STARTING) {
		WrbEngDropImage(Eng); /* it never was a disk: nothing to keep */
	}
	WrbEngFail(Eng, St, STATUS_SUCCESS);
}

/* ---- events ------------------------------------------------------------------------------------------------------------------ */

static VOID WrbEngEvents(WRB_ENGINE *Eng)
{
	while (wr_client_next_event(Eng->Client, &Eng->Ev) != 0) {
#ifdef WRB_LAB_SERIAL_LOG
		/* LAB BUILDS ONLY: one line per event that says the cluster changed under the disk (design 30.9 H2: the recovery time is read from these lines); numbers
		 * and the core's static status name only. A release build writes none of them: a large or flapping cluster adopts many map epochs, and each line would be a
		 * debugger-print call on the engine thread with no limit. */
		switch (Eng->Ev.kind) {
		case WR_EV_MON_SESSION_UP:
			WRB_LOG_INFO("event: monitor session up\n");
			break;
		case WR_EV_MON_SESSION_DOWN:
			WRB_LOG_INFO("event: monitor session down, core status %d (%s)\n", Eng->Ev.err.status, wr_status_name(Eng->Ev.err.status));
			break;
		case WR_EV_AUTH_FAILED:
		case WR_EV_CLUSTER_UNREACHABLE:
			WRB_LOG_WARN("event: %s, core status %d (%s)\n", Eng->Ev.kind == WR_EV_AUTH_FAILED ? "authentication failed" : "cluster unreachable",
				     Eng->Ev.err.status, wr_status_name(Eng->Ev.err.status));
			break;
		case WR_EV_TICKETS_RENEWED:
			WRB_LOG_INFO("event: cephx tickets renewed\n");
			break;
		case WR_EV_MAP:
			WRB_LOG_INFO("event: OSD map epoch %lu adopted\n", (ULONG)Eng->Ev.epoch);
			break;
		case WR_EV_MAP_RESYNC:
			WRB_LOG_INFO("event: OSD map resync, core status %d (%s)\n", Eng->Ev.err.status, wr_status_name(Eng->Ev.err.status));
			break;
		case WR_EV_IO_STALL:
			WRB_LOG_INFO("event: I/O stall, core status %d (%s)\n", Eng->Ev.err.status, wr_status_name(Eng->Ev.err.status));
#ifdef WRB_LAB_SERIAL_LOG
			WrbIoPoolLabDumpBusy(Eng->IoPool, 6); /* design 31.2: which requests are unanswered */
#endif
			break;
		case WR_EV_IO_RESUME:
			WRB_LOG_INFO("event: I/O resume\n");
			break;
		default:
			break;
		}
#endif
		switch (Eng->Ev.kind) {
		case WR_EV_MON_SESSION_UP:
			Eng->TroubleStatus = WR_OK;
			break;
		case WR_EV_AUTH_FAILED:
		case WR_EV_CLUSTER_UNREACHABLE:
			Eng->TroubleStatus = Eng->Ev.err.status;
			break;
		case WR_EV_IO_STALL:
			if (Eng->State == (LONG)WRB_ES_READY) {
				WrbEngSetState(Eng, WRB_ES_STALLED, Eng->Ev.err.status); /* requests are held, not failed; each ends at its own IoTimeoutMs */
			}
			break;
		case WR_EV_IO_RESUME:
			if (Eng->State == (LONG)WRB_ES_STALLED) {
				WrbEngSetState(Eng, WRB_ES_READY, WR_OK);
			}
			break;
		case WR_EV_IMAGE:
			Eng->ImageDirty = TRUE;
			break;
		case WR_EV_FATAL:
			WrbEngFail(Eng, Eng->Ev.err.status, STATUS_SUCCESS);
			break;
		default:
			break;
		}
	}
}

/* ---- finished requests ------------------------------------------------------------------------------------------------------- */

/* Pull what the core finished and complete the SRBs (design 3.5). TRUE = the per-pass cap was reached: more may be waiting. */
static BOOLEAN WrbEngComplete(WRB_ENGINE *Eng, ULONG *Count)
{
	wr_io_req *Req;
	WRB_IO *Io;
	WRB_IO_RESULT Res;
	ULONG N = 0;

	while (N < WRB_ENG_DONE_PER_PASS) {
		Req = wr_client_next_done(Eng->Client);
		if (Req == NULL) {
			break;
		}
		N++;
		Io = (WRB_IO *)Req->user;
		if (Io == NULL || Io->Pool != Eng->IoPool) {
			WRB_LOG_ERROR("engine: the core returned a request that is not one of ours\n");
			continue;
		}
		WrbIoResultFromStatus(Req->status, (BOOLEAN)(Io->Kind != (ULONG)WRB_IOK_READ), Io->Offset / Eng->BlockSize, &Res);
		(VOID)WrbIoComplete(Io, &Res); /* an ORPHAN is only recycled: its SRB was completed by the abort or the reset */
	}
	*Count += N;
	return (BOOLEAN)(N >= WRB_ENG_DONE_PER_PASS);
}

/* ---- aborts and resets: cancel what was orphaned ---------------------------------------------------------------------------- */

/*
 * The orphan epoch is read BEFORE the scan and whoever orphans increments it BEFORE it wakes the thread (wrb_io.h), so no orphan is missed.
 * wr_image_cancel answers WR_OK (finished with WR_E_CANCELLED, returned by next_done), WR_E_BUSY (the core is resetting the session that
 * references the buffer and returns the request itself, bounded by that reset) or WR_E_STATE (already finished, waiting to be pulled): in
 * all three the request comes back through wr_client_next_done and the context is recycled there, so the answer needs no handling here.
 */
static VOID WrbEngCancelOne(WRB_ENGINE *Eng, WRB_IO *Io)
{
	Io->CancelSent = TRUE;
	if (Eng->Image != NULL) {
		(VOID)wr_image_cancel(Eng->Image, &Io->Req);
	}
}

static VOID WrbEngCancelOrphans(WRB_ENGINE *Eng)
{
	LONG Epoch = WrbIoOrphanEpoch(Eng->IoPool);
	ULONG Cursor = 0;
	WRB_IO *Io;

	if (Epoch == Eng->LastEpoch) {
		return;
	}
	Eng->LastEpoch = Epoch;
	while ((Io = WrbIoNextToCancel(Eng->IoPool, &Cursor)) != NULL) {
		WrbEngCancelOne(Eng, Io);
	}
}

/* ---- the submit side --------------------------------------------------------------------------------------------------------- */

static VOID WrbEngFailIo(WRB_ENGINE *Eng, WRB_IO *Io, wr_status St)
{
	WRB_IO_RESULT Res;

	if (St == WR_OK) {
		St = WR_E_RBD_CLOSED; /* this function only ever FAILS a request: "success" is never the answer of a dead or refusing disk */
	}
	WrbIoResultFromStatus(St, (BOOLEAN)(Io->Kind != (ULONG)WRB_IOK_READ), Io->Offset / Eng->BlockSize, &Res);
	(VOID)WrbIoComplete(Io, &Res);
}

/*
 * One context from the submit list or the backlog. Returns TRUE to keep it in the backlog (D->KeepDeadlineMs says when its time is up), FALSE
 * when it is finished with here: submitted to the core, failed, or recycled (an abort got it first). Never touches an SRB.
 *
 * The SRB's own timeout (seconds, stashed in Req.reserved by WrbEngineQueueIo) must survive everything that rebuilds Req: WrbIoAdmit and
 * WrbIoPrepareReq zero the whole request, so it is read first and put back whenever the context stays with us (WR_E_BUSY: the next pass
 * clamps the retry the same way as the first try; before this a retried request fell back to IoTimeoutMs and could outlive the SRB's
 * own timer, which Storport answers with a LUN reset). The core always sees reserved == 0: it is cleared right before the submit.
 */
static BOOLEAN WrbEngHandleIo(WRB_ENGINE *Eng, WRB_IO *Io, WRB_ENG_DRAIN *D)
{
	LONG IoState = Io->State;
	BOOLEAN Retry = (BOOLEAN)(IoState == (LONG)WRB_IO_SUBMITTED); /* admitted earlier, the core's request table was full */
	ULONG SrbSec = Io->Req.reserved; /* 0 = unknown (an orphan that was never stashed): no clamp */
	ULONG Total;
	ULONGLONG QueuedMs;
	ULONGLONG Elapsed;
	ULONG Remaining;
	wr_status Rc;

	if (IoState == (LONG)WRB_IO_ORPHAN) {
		(VOID)WrbIoAdmit(Io, 0); /* an abort or a reset completed its SRB while it waited: the pool recycles it (WRB_ADMIT_DEAD) */
		return FALSE;
	}
	if (D->State == (LONG)WRB_ES_FAILED) {
		WrbEngFailIo(Eng, Io, (wr_status)Eng->LastWrStatus); /* a failed engine fails every request, with the reason, instead of holding it */
		return FALSE;
	}

	QueuedMs = Io->QueuedAt / 10000ull;
	Elapsed = (D->NowMs > QueuedMs) ? (D->NowMs - QueuedMs) : 0ull;
	Total = WrbEngCalcTotalMs(Eng->IoTimeoutMs, SrbSec);
	if (Io->Kind != (ULONG)WRB_IOK_FLUSH) {
		/* Not the barrier: the adapter's own shutdown function queues one, and it must keep its ordinary lifetime. It completes when the writes accepted before it have
		 * completed (WrbEngOrderMustWait), so cutting it to 5 s would let the shutdown go on while those writes are still in flight (design 31.2.4). */
		Total = WrbEngCalcShutdownTotalMs(Total, QueuedMs, (ULONGLONG)InterlockedCompareExchange64(&Eng->ShutdownAtMs, 0, 0));
	}
	if (Elapsed >= Total) {
		WrbEngFailIo(Eng, Io, WR_E_TIMEOUT); /* its time ran out waiting (not admitted, a full op table, a pause): the retryable status of 10 */
		return FALSE;
	}
	D->KeepDeadlineMs = QueuedMs + Total;

	if (D->Admitted >= WRB_ENG_ADMIT_PER_PASS) {
		D->Blocked = TRUE; /* fairness: come back at once, after the thread looked at the events and the finished requests */
		D->More = TRUE;
	}
	if (!D->CanSubmit || D->Blocked || WrbEngOrderMustWait(&D->Order, Io->Kind)) {
		return TRUE;
	}

	Remaining = (ULONG)(Total - Elapsed); /* > 0 here: the core reads 0 as "no timeout" */
	if (Retry) {
		if (Io->State == (LONG)WRB_IO_ORPHAN) { /* aborted since the test above: do not send an abandoned write to the cluster */
			(VOID)WrbIoAdmit(Io, 0);
			return FALSE;
		}
		WrbIoPrepareReq(Io, Remaining);
	} else {
		switch (WrbIoAdmit(Io, Remaining)) {
		case WRB_ADMIT_OK:
			break;
		case WRB_ADMIT_BACKPRESSURE:
			return TRUE; /* no bounce slot of its class: it waits, it does not fail (3.4) */
		default:
			return FALSE; /* DEAD (aborted meanwhile), FAILED (its SRB was completed with an error) or BAD: the pool handled it */
		}
	}
	D->Admitted++;

	Io->Req.reserved = 0; /* the core's structure is all zero but what the pool filled in */
	Rc = wr_image_submit(Eng->Image, &Io->Req);
	if (Rc == WR_OK) {
		if (WrbIoMarkInCore(Io)) {
			WrbEngCancelOne(Eng, Io); /* orphaned in the window between Admit and the submit: cancel at once (3.3) */
		}
		return FALSE;
	}
	if (Rc == WR_E_BUSY) {
		Io->Req.reserved = SrbSec; /* not in the core: the request is ours again, and the clamp has to be there at the retry */
		D->Blocked = TRUE; /* max_reqs requests are in flight: retry after a completion (the context stays SUBMITTED, not in the core) */
		return TRUE;
	}
	if (Rc == WR_E_STATE) {
		Rc = WR_E_RBD_CLOSED; /* the image is not open (any more): the table of 10 reads that as "the administrator must act" */
	}
	WrbEngFailIo(Eng, Io, Rc);
	return FALSE;
}

static VOID WrbEngKeep(WRB_ENGINE *Eng, WRB_IO *Io, const WRB_ENG_DRAIN *D)
{
	WrbIoSetNext(Io, NULL);
	if (Eng->BacklogTail != NULL) {
		WrbIoSetNext(Eng->BacklogTail, Io);
	} else {
		Eng->BacklogHead = Io;
	}
	Eng->BacklogTail = Io;
	if (D->KeepDeadlineMs < Eng->BacklogDeadlineMs) {
		Eng->BacklogDeadlineMs = D->KeepDeadlineMs;
	}
}

static VOID WrbEngDrainChain(WRB_ENGINE *Eng, WRB_IO *Chain, WRB_ENG_DRAIN *D)
{
	WRB_IO *Io;
	WRB_IO *Next;

	for (Io = Chain; Io != NULL; Io = Next) {
		Next = WrbIoNext(Io); /* before anything below can recycle Io: the free list reuses its link */
		if (WrbEngHandleIo(Eng, Io, D)) {
			WrbEngKeep(Eng, Io, D);
			WrbEngOrderKept(&D->Order); /* everything after this one in arrival order: a FLUSH waits behind it (design 7.4) */
		}
	}
}

/* Take the backlog and the new arrivals, oldest first, and serve what can be served. TRUE = another pass is due at once. */
static BOOLEAN WrbEngDrain(WRB_ENGINE *Eng, ULONGLONG NowMs)
{
	WRB_ENG_DRAIN D;
	WRB_IO *Old = Eng->BacklogHead;
	WRB_IO *Fresh = WrbIoTakeSubmitted(Eng->IoPool);

	if (Old == NULL && Fresh == NULL) {
		return FALSE;
	}
	RtlZeroMemory(&D, sizeof(D));
	WrbEngOrderInit(&D.Order);
	D.State = Eng->State;
	D.NowMs = NowMs;
	D.CanSubmit = (BOOLEAN)((D.State == (LONG)WRB_ES_READY || D.State == (LONG)WRB_ES_STALLED) && Eng->Image != NULL &&
				InterlockedCompareExchange(&Eng->Paused, 0, 0) == 0);
	D.KeepDeadlineMs = WR_DEADLINE_NONE;

	Eng->BacklogHead = NULL;
	Eng->BacklogTail = NULL;
	Eng->BacklogDeadlineMs = WR_DEADLINE_NONE;
	WrbEngDrainChain(Eng, Old, &D);   /* the older ones first: arrival order is kept */
	WrbEngDrainChain(Eng, Fresh, &D);
	Eng->Admitted = D.Admitted;
	return D.More;
}

/* ---- one pass and the loop --------------------------------------------------------------------------------------------------- */

static BOOLEAN WrbEngPass(WRB_ENGINE *Eng)
{
	BOOLEAN Again;
	BOOLEAN Capped = TRUE;
	BOOLEAN DoneCap = FALSE;
	BOOLEAN Progress = FALSE;
	ULONG Runs;
	ULONG Completed = 0;
	LONG State0 = Eng->State;
	ULONGLONG Now = WrbEngNowMs();
	wr_clock Clk;
	wr_run_result Res;
	ULONGLONG Pump;
	NTSTATUS Nt;

	Eng->Admitted = 0;
	Again = WrbEngDrain(Eng, Now);   /* step 2: submit */
	WrbEngCancelOrphans(Eng);        /* step 3: aborts and resets */

	/* Steps 4 to 6, repeated while the core or the shim has more to do, up to a cap so that a busy pass cannot starve the wake-up of an abort. */
	for (Runs = 0; Runs < WRB_ENG_MAX_RUNS; Runs++) {
		WrbEngClock(&Clk);
		Res = wr_client_run(Eng->Client, &Clk, 0);
		while (wr_client_next_action(Eng->Client, &Eng->Act) != 0) {
			WrbWskAction(Eng->Wsk, &Eng->Act, Clk.mono_ms);
			Progress = TRUE;
		}
		Pump = WrbWskPump(Eng->Wsk, Eng->Client, Clk.mono_ms);
		if (WrbWskFaulted(Eng->Wsk, &Nt)) {
			WrbEngFail(Eng, WR_E_NET_CLOSED, Nt); /* a close that never finished: the session is lost (design 5.3) */
		}
		WrbEngEvents(Eng);
		if (Eng->ImageDirty || Eng->State == (LONG)WRB_ES_STARTING) {
			WrbEngCheckImage(Eng);
		}
		DoneCap = WrbEngComplete(Eng, &Completed);
		Eng->NextDeadlineMs = (Res.next_deadline_ms < Pump) ? Res.next_deadline_ms : Pump;
		if (Res.more_work || Pump <= Clk.mono_ms) {
			Progress = TRUE; /* the core ran out of budget, or the shim moved bytes / reported a connect or close */
		}
		if (!Res.more_work && Pump > Clk.mono_ms && !DoneCap) {
			Capped = FALSE;
			break;
		}
	}

	/* The state changed (READY, FAILED, ...) or something finished while requests wait: the backlog gets another look at once. */
	if (Eng->State != State0 || (Completed != 0 && Eng->BacklogHead != NULL) || DoneCap || Capped) {
		Again = TRUE;
	}

	/* A pass that sees nothing happen (no completion, no admission, no byte moved, no state change) but is told by a deadline that lies in the
	 * past that it must run again at once would be a hot loop, whatever the cause: after a few of them in a row the thread sleeps a moment
	 * instead (the next wake event still ends the sleep at once). Real work never counts: it resets the guard. */
	if (Progress || Completed != 0 || Eng->Admitted != 0 || Eng->State != State0) {
		Eng->SpinGuard = 0;
	} else if ((Again || Eng->NextDeadlineMs <= WrbEngNowMs()) && ++Eng->SpinGuard >= WRB_ENG_SPIN_PASSES) {
		Again = FALSE;
		Eng->NextDeadlineMs = WrbEngNowMs() + WRB_ENG_SPIN_SLEEP_MS;
	}
	return Again;
}

/* How long the thread may sleep: until the earliest of the core's and the shim's deadline, the oldest waiting request's expiry, and the
 * safety cap; at most 50 ms while the adapter is paused (the flag is set at DIRQL and cannot wake us, design 3.6). */
static ULONG WrbEngWaitMs(const WRB_ENGINE *Eng, ULONGLONG Now)
{
	ULONGLONG Due = Now + WRB_ENG_MAX_WAIT_MS;

	if (Eng->NextDeadlineMs < Due) {
		Due = Eng->NextDeadlineMs;
	}
	if (Eng->BacklogDeadlineMs < Due) {
		Due = Eng->BacklogDeadlineMs;
	}
	if (InterlockedCompareExchange((volatile LONG *)&Eng->Paused, 0, 0) != 0 && Now + WRB_ENG_PAUSED_POLL_MS < Due) {
		Due = Now + WRB_ENG_PAUSED_POLL_MS;
	}
	return (Due > Now) ? (ULONG)(Due - Now) : 0u;
}

#ifdef WRB_LAB_SERIAL_LOG
/* LAB BUILDS ONLY (design 30.9 H1): the driver's counters, one block of lines every WRB_ENG_STATS_MS, numbers only. The I/O pool, the bounce slots, the core's pools
 * and the random-byte reserve; with the engine state these are what a run of the paging-path or fault tests puts next to the guest's own counters. */
#define WRB_ENG_STATS_MS 10000u

static VOID WrbEngLabStats(WRB_ENGINE *Eng, ULONGLONG NowMs)
{
	WRB_IO_STATS Io;
	WRB_RANDOM_STATS Rs;
	wr_stats Cs;

	if (NowMs < Eng->NextStatsMs) {
		return;
	}
	Eng->NextStatsMs = NowMs + WRB_ENG_STATS_MS;
	WrbIoPoolGetStats(Eng->IoPool, &Io);
	WrbRandomGetStats(&Eng->Rand, &Rs);
	wr_client_get_stats(Eng->Client, &Cs);
	WRB_LOG_INFO("stats io: state %ld acquired %I64u poolempty %I64u backpressure %I64u orphaned %I64u completed %I64u refused %I64u free %lu of %lu\n",
		     Eng->State, Io.Acquired, Io.PoolEmpty, Io.BounceBackpressure, Io.Orphaned, Io.Completed, Io.Refused, Io.Free, Io.Contexts);
	WRB_LOG_INFO("stats bounce: small %lu of %lu (high %lu), large %lu of %lu (high %lu), acquired %I64u, empty %I64u\n", Io.Bounce.SlotsInUse[1], Io.Bounce.SlotsTotal[1],
		     Io.Bounce.HighWater[1], Io.Bounce.SlotsInUse[2], Io.Bounce.SlotsTotal[2], Io.Bounce.HighWater[2], Io.Bounce.Acquired, Io.Bounce.Empty);
	WRB_LOG_INFO("stats core: conns %lu (high %lu), handshakes %lu (high %lu), arena used %lu, bulk used %lu, secure %lu, crc %lu, secure failures %lu\n", (ULONG)Cs.conns_in_use,
		     (ULONG)Cs.conns_hiwater, (ULONG)Cs.handshakes_in_use, (ULONG)Cs.handshakes_hiwater, (ULONG)Cs.arena_used, (ULONG)Cs.bulk_used, (ULONG)Cs.conns_secure,
		     (ULONG)Cs.conns_crc, (ULONG)Cs.sec_failures);
	WRB_LOG_INFO("stats random: reserve %lu bytes (lowest %lu), taken %I64u, answered from CNG while the reserve was short %I64u, refills %lu, cng failures %lu\n", Rs.Avail, Rs.MinAvail, Rs.Taken, Rs.Starved,
		     Rs.Refills, Rs.FillFailures);
}
#endif

static VOID WrbEngLoop(WRB_ENGINE *Eng)
{
	PVOID Objs[2];
	LARGE_INTEGER Timeout;
	BOOLEAN Again = TRUE;
	NTSTATUS W;

	Objs[0] = &Eng->Wake;
	Objs[1] = &Eng->Stop;
	for (;;) {
		if (KeReadStateEvent(&Eng->Stop) != 0) {
			break;
		}
		Timeout.QuadPart = -(LONGLONG)(Again ? 0u : WrbEngWaitMs(Eng, WrbEngNowMs())) * 10000;
		W = KeWaitForMultipleObjects(2, Objs, WaitAny, Executive, KernelMode, FALSE, &Timeout, NULL);
		if (W == STATUS_WAIT_1) {
			break;
		}
		Again = WrbEngPass(Eng);
#ifdef WRB_LAB_SERIAL_LOG
		WrbEngLabStats(Eng, WrbEngNowMs());
#endif
	}
}

/* The thread that has no network to offer (WSK never came up for a reason waiting does not cure): keep failing what arrives, with the reason. */
static VOID WrbEngIdleFailed(WRB_ENGINE *Eng)
{
	PVOID Objs[2];
	LARGE_INTEGER Timeout;
	NTSTATUS W;

	Objs[0] = &Eng->Wake;
	Objs[1] = &Eng->Stop;
	Timeout.QuadPart = -(LONGLONG)WRB_ENG_MAX_WAIT_MS * 10000;
	for (;;) {
		W = KeWaitForMultipleObjects(2, Objs, WaitAny, Executive, KernelMode, FALSE, &Timeout, NULL);
		if (W == STATUS_WAIT_1 || KeReadStateEvent(&Eng->Stop) != 0) {
			break;
		}
		(VOID)WrbEngDrain(Eng, WrbEngNowMs());
	}
}

_Use_decl_annotations_ VOID WrbEngineThread(PVOID Context)
{
	WRB_ENGINE *Eng = (WRB_ENGINE *)Context;
	NTSTATUS Nt;
	wr_status St;
	KPRIORITY Old;

	/* The thread that serves every page-in and page-out of a network system disk must not wait behind ordinary threads (they run at 8 to 15, a
	 * compute-bound one on every processor would hold the disk, and with it the memory manager's own writes, for as long as it likes): the
	 * lowest real-time priority, as the memory manager's own writer threads run (design 30.9 H1). The loop sleeps on its events and never spins (SpinGuard). */
	Old = KeSetPriorityThread(KeGetCurrentThread(), LOW_REALTIME_PRIORITY);
	WRB_LOG_INFO("engine thread: priority %ld -> %ld\n", (LONG)Old, (LONG)LOW_REALTIME_PRIORITY);
	if (KeReadStateEvent(&Eng->Stop) == 0) {
		/* The first job (design 5.1): wait for WSK, a bounded slice at a time, for as long as it takes; never in DriverEntry. A stop ends it. */
		Nt = WrbWskStartupWait(0, WRB_ENG_WSK_SLICE_MS, &Eng->Stop);
		if (Nt == STATUS_CANCELLED) {
			/* Destroy asked us to stop: nothing was started */
		} else if (!NT_SUCCESS(Nt)) {
			WrbEngFail(Eng, WR_E_NET_CONNECT, Nt);
			WrbEngIdleFailed(Eng);
		} else {
			St = WrbEngOpenImage(Eng); /* returns at once, the open completes later (WR_EV_IMAGE) */
			if (St != WR_OK) {
				WrbEngFail(Eng, St, STATUS_SUCCESS);
			}
			WrbEngLoop(Eng);
		}
	}
	(VOID)KeSetEvent(&Eng->ThreadExited, IO_NO_INCREMENT, FALSE);
	PsTerminateSystemThread(STATUS_SUCCESS);
}
