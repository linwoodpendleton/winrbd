/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_io.h - the per-request context (WRB_IO), its pool, and the state machine that lets storport complete an SRB while the
 * core still owns the request.
 *
 * Why an own pool and not the SRB extension (design section 3.3): HwStartIo hands us an SRB; a bus reset or an abort must complete
 * that SRB at once (HW_RESET_BUS: "a miniport driver is responsible for completing SRBs ... during this routine"), but a request
 * already inside the core cannot be torn out of it synchronously (the core is single-owner; a write may be half sent). So the
 * request context must outlive the SRB, and storport recycles the SRB extension when the SRB completes. The SRB extension holds
 * only {pointer, generation}; the context, the core request and the bounce buffer live in this pool, all preallocated.
 *
 *   QUEUED     StartIo took a context and pushed it on the engine's submit list; the SRB is attached.
 *   SUBMITTED  the engine copied the data (writes) and called wr_image_submit; the core owns Req and the bounce buffer.
 *   ORPHAN     an abort or reset completed the SRB toward storport; the engine finishes the core request (cancel) and frees it.
 *   DONE       the engine pulled the request from the core and completed the SRB itself.
 *   FREE       in the pool.
 *
 * All transitions of a context happen under its Lock (a spin lock, held for a state test and at most one memcpy of
 * MaxTransfer bytes, at DISPATCH_LEVEL). An aborter and the engine therefore never both complete one SRB. Whoever moves a
 * context out of QUEUED or SUBMITTED copies the SRB pointer to a local and clears Srb UNDER the Lock, releases the Lock, and only
 * then calls StorPortNotification(RequestComplete) with the local copy (never a notification with a spin lock held, never a read
 * of the SRB after it was completed: storport recycles it and its extension at once).
 *
 * State says who may complete the SRB; InCore says whether the core knows the request. They are different: the engine takes the
 * Lock, sees QUEUED, copies and sets SUBMITTED, releases the Lock, and only then calls wr_image_submit; an abort can orphan the
 * context in that window. The engine therefore tests the state again after wr_image_submit (and cancels at once), and a context is
 * returned to the pool only when it is ORPHAN or DONE and InCore is FALSE.
 *
 * Module "io-pool" of the first wave implements the pool and the transitions (wrb_io.c) and the bounce allocator (wrb_bounce.c);
 * this header is the contract. The functions below are the ONLY code that changes State, Srb, SrbBuffer, Bounce* or InCore's
 * meaning: the engine, the SCSI layer and the adapter call them and never write those members.
 *
 * Who calls what (the engine module wires this; the numbers refer to the loop of design 6.1):
 *
 *   HwStartIo / WrbEngineQueueIo (<= DISPATCH_LEVEL)   WrbIoAcquire -> WrbIoArm -> WrbIoPush   (WrbIoUnqueue when the engine refuses it)
 *   HwStartIo abort / HwResetBus (DISPATCH_LEVEL)      WrbIoAbortSrb, WrbIoOrphanAll
 *   engine, step 2   WrbIoTakeSubmitted -> per context WrbIoAdmit -> wr_image_submit -> WrbIoMarkInCore (or WrbIoComplete on a refusal)
 *   engine, step 3   WrbIoNextToCancel (cursor) -> wr_image_cancel -> Io->CancelSent = TRUE
 *   engine, step 6   wr_client_next_done -> WrbIoComplete(req->user)
 *   engine, destroy  WrbIoOrphanAll, wr_image_close(ABANDON) / wr_client_destroy, WrbIoReap(TRUE), WrbIoPoolDestroy
 */
#ifndef WRB_IO_H
#define WRB_IO_H

#include "wrb_common.h"
#include "wrb_bounce.h"

#include "winrbd/wr_image.h"

typedef enum WRB_IO_STATE {
	WRB_IO_FREE = 0,
	WRB_IO_QUEUED = 1,
	WRB_IO_SUBMITTED = 2,
	WRB_IO_ORPHAN = 3,
	WRB_IO_DONE = 4
} WRB_IO_STATE;

typedef enum WRB_IO_KIND {
	WRB_IOK_NONE = 0,
	WRB_IOK_READ = 1,
	WRB_IOK_WRITE = 2,
	WRB_IOK_FLUSH = 3,
	WRB_IOK_UNMAP = 4,       /* discard: one descriptor at a time (the VPD limits say so) */
	WRB_IOK_WRITE_SAME = 5   /* write zeroes */
} WRB_IO_KIND;

typedef struct WRB_IO_POOL WRB_IO_POOL;

typedef struct DECLSPEC_ALIGN(MEMORY_ALLOCATION_ALIGNMENT) WRB_IO {
	SLIST_ENTRY Link;        /* free list, then the engine's submit list. MUST stay the first member; the struct is 16-byte aligned (SLIST entries must be) */
	KSPIN_LOCK Lock;         /* protects State, Srb, SrbBuffer and every copy between SrbBuffer and Bounce */
	volatile LONG State;     /* WRB_IO_STATE; written under Lock, read without it only as a hint (ORPHAN is the one value that is stable once seen) */
	ULONG Generation;        /* bumped at every release: a stale pointer in an SRB extension is detected, not followed */
	PVOID Srb;               /* the SRB, valid in QUEUED and SUBMITTED only; NULL after the SRB was completed */
	PUCHAR SrbBuffer;        /* the SRB's mapped system address of its data (MapBuffers = all), valid while Srb is */
	ULONG SrbLength;         /* bytes at SrbBuffer */
	ULONG Kind;              /* WRB_IO_KIND */
	BOOLEAN InCore;          /* engine thread only (no lock): wr_image_submit succeeded and the request has not been pulled by wr_client_next_done */
	BOOLEAN CancelSent;      /* engine thread only: wr_image_cancel was called for this request (an ORPHAN is cancelled once) */
	BOOLEAN Taken;           /* engine thread only (set by WrbIoTakeSubmitted): the context left the submit list, so it is on no list but the engine's own.
				  * WrbIoReap(FALSE) recycles only such contexts: one that was Armed and is not pushed yet, or still sits on the submit list, would
				  * otherwise be on the free list and on the submit list at once (one SLIST_ENTRY, two lists: corruption). */
	ULONG BounceClass;       /* 0 = none, 1 = small slot, 2 = large slot */
	ULONG BounceIndex;
	PUCHAR Bounce;           /* the bounce buffer: what Req.buf points at; NULL for FLUSH/UNMAP/WRITE_SAME and until the request is admitted */
	ULONGLONG Offset;        /* byte range of the request, kept apart from Req so that Req can be rebuilt (zeroed) before every submit */
	ULONGLONG Length;
	ULONGLONG QueuedAt;      /* KeQueryInterruptTime() at StartIo, for the stall diagnostics and the engine's own deadline of a waiting request */
	WRB_IO_POOL *Pool;       /* the pool the context belongs to (set once at attach) */
	wr_io_req Req;           /* the core request; zeroed before every wr_image_submit */
} WRB_IO;

/* Largest WRB_IO the budget of wrb_profile.c assumes. */
C_ASSERT(sizeof(WRB_IO) <= 320);

/* What HwStartIo stores in the SRB extension (SrbExtensionSize = sizeof(WRB_SRB_EXT)). */
typedef struct WRB_SRB_EXT {
	WRB_IO *Io;
	ULONG Generation;
	ULONG Reserved;
} WRB_SRB_EXT;

/* ---- how a request ends ------------------------------------------------------------------------------------------ */

/* The outcome the engine or an aborter hands to the pool. The pool writes it into the SRB UNDER the context lock (so that an
 * orphaned context's SRB is never written after it was completed), and notifies storport after the lock is dropped. */
typedef struct WRB_IO_RESULT {
	UCHAR SrbStatus;         /* SRB_STATUS_*; SRB_STATUS_SUCCESS also makes a READ copy its data to the SRB */
	UCHAR ScsiStatus;        /* SCSISTAT_GOOD, or SCSISTAT_CHECK_CONDITION with the sense below */
	UCHAR SenseKey;
	UCHAR Asc;
	UCHAR Ascq;
	BOOLEAN InfoValid;       /* the sense INFORMATION field carries Information (the first LBA of a medium error) */
	ULONG Information;
} WRB_IO_RESULT;

/*
 * How the pool reaches storport. Two small callbacks instead of a direct call, so that the state machine can be tested without
 * a kernel (harness/test/test_winrbd_io_pool.c) and the lock discipline is stated in one place:
 *
 *   Fill    Called UNDER the context lock, at DISPATCH_LEVEL, with the SRB the context still owns. Writes the outcome into the SRB
 *           (SRB status, SCSI status, sense data, data transfer length) and does nothing else: no StorPort call, no wait, no
 *           allocation, no logging. Transferred is the byte count for a successful READ / WRITE, else 0; a SUCCESS with Transferred 0
 *           (flush, UNMAP, WRITE SAME) leaves the transfer length the SRB carries (the command consumed its parameter data), every other
 *           outcome reports 0.
 *   Notify  Called after the lock is dropped, with the pointer Fill was given. Completes the SRB toward storport
 *           (StorPortNotification(RequestComplete)). The pointer is never read again by the pool.
 *
 * WrbIoStorportFill / WrbIoStorportNotify are the real ones (Context = the HwDeviceExtension, which the engine owns since 3.3 P1);
 * they are absent from the host-test build (WRB_IO_HOST_TEST).
 */
typedef struct WRB_IO_HOST {
	PVOID Context;
	VOID (*Fill)(_In_opt_ PVOID Context, _Inout_ PVOID Srb, _In_ const WRB_IO_RESULT *Result, _In_ ULONG Transferred);
	VOID (*Notify)(_In_ PVOID Context, _In_ PVOID Srb);
} WRB_IO_HOST;

#ifndef WRB_IO_HOST_TEST
/* Fill: WrbSetSense when ScsiStatus is not GOOD, else SrbSetSrbStatus; then SrbSetDataTransferLength (not for a SUCCESS that moved no bytes). Notify: RequestComplete. */
VOID WrbIoStorportFill(_In_opt_ PVOID Context, _Inout_ PVOID Srb, _In_ const WRB_IO_RESULT *Result, _In_ ULONG Transferred);
VOID WrbIoStorportNotify(_In_ PVOID Context, _In_ PVOID Srb);
#endif

/* ---- the pool ---------------------------------------------------------------------------------------------------- */

typedef struct WRB_IO_POOL_PARAMS {
	ULONG Contexts;          /* WRB_PROFILE.IoContexts: MaxNumberOfIO + Core.max_reqs */
	WRB_BOUNCE_PARAMS Bounce;/* WRB_PROFILE: BounceSmallBytes/Count, BounceLargeBytes/Count */
	WRB_IO_HOST Host;
} WRB_IO_POOL_PARAMS;

typedef struct WRB_IO_STATS {
	ULONG Contexts;
	ULONG Free;                  /* contexts on the free list right now */
	ULONGLONG Acquired;          /* WrbIoAcquire successes */
	ULONGLONG PoolEmpty;         /* WrbIoAcquire answered NULL (the SRB is answered BUSY) */
	ULONGLONG BounceBackpressure;/* WrbIoAdmit answered BACKPRESSURE (counts every attempt, not every request) */
	ULONGLONG Orphaned;          /* contexts whose SRB an abort or a reset completed */
	ULONGLONG Completed;         /* contexts whose SRB WrbIoComplete completed */
	ULONGLONG Refused;           /* calls refused because the state said no (double completion, stale pointer, bad release) */
	WRB_BOUNCE_STATS Bounce;
} WRB_IO_STATS;

/* Allocate the contexts and the bounce slots, build both lists. PASSIVE_LEVEL, once, at attach; nothing is allocated afterwards.
 * Params->Host.Fill and .Notify must be set. */
_IRQL_requires_(PASSIVE_LEVEL) WR_MUST_CHECK NTSTATUS WrbIoPoolCreate(_In_ const WRB_IO_POOL_PARAMS *Params, _Outptr_ WRB_IO_POOL **Out);
/* Overwrite and free. PASSIVE_LEVEL. Returns FALSE and frees NOTHING when a context is not FREE (the core or storport may still
 * reference it): drain first (WrbIoOrphanAll, abandon the image, WrbIoReap(TRUE)). */
_IRQL_requires_(PASSIVE_LEVEL) WR_MUST_CHECK BOOLEAN WrbIoPoolDestroy(_In_ WRB_IO_POOL *Pool);

VOID WrbIoPoolGetStats(_In_ const WRB_IO_POOL *Pool, _Out_ WRB_IO_STATS *Stats);
#ifdef WRB_LAB_SERIAL_LOG
/* LAB BUILDS ONLY (design 31.2): one log line for each of the (at most `Max`) contexts that are not free, with its kind, state, offset, length and age: the requests that are in flight
 * when the engine reports an I/O stall. Reads the contexts without their locks (a hint, not a snapshot). */
VOID WrbIoPoolLabDumpBusy(_In_ const WRB_IO_POOL *Pool, _In_ ULONG Max);
#endif
/* The largest request a bounce slot holds (what Arm accepts as the length of a READ or WRITE). */
ULONG WrbIoPoolMaxTransfer(_In_ const WRB_IO_POOL *Pool);

/* ---- StartIo side (<= DISPATCH_LEVEL, never blocks, never allocates) --------------------------------------------- */

/* Take a context from the free list: state FREE, every field cleared. NULL = the pool is empty (answer SRB_STATUS_BUSY: storport
 * retries, design 3.3). */
_IRQL_requires_max_(DISPATCH_LEVEL) _Ret_maybenull_ WRB_IO *WrbIoAcquire(_In_ WRB_IO_POOL *Pool);

/* Attach an SRB to an acquired context and make it QUEUED. Ext receives {Io, Generation} for the SRB extension. FALSE = the request
 * cannot be served as stated and **the context was returned to the pool** (do not touch it; answer the SRB yourself): Kind not a
 * request kind; READ / WRITE with Length == 0, Length above WrbIoPoolMaxTransfer, a NULL SrbBuffer or SrbLength < Length (the SRB's
 * mapped buffer is missing: design 3.3 P3, the caller answers BUSY); a context that was not FREE (then it is NOT returned: it is
 * not ours). Offset / Length are the byte range (Length of UNMAP / WRITE_SAME is not bounded by the bounce size). */
_IRQL_requires_max_(DISPATCH_LEVEL) WR_MUST_CHECK BOOLEAN WrbIoArm(_Inout_ WRB_IO *Io, _In_ PVOID Srb, _In_opt_ PUCHAR SrbBuffer,
	_In_ ULONG SrbLength, _In_ WRB_IO_KIND Kind, _In_ ULONGLONG Offset, _In_ ULONGLONG Length, _Out_ WRB_SRB_EXT *Ext);

/* Put a QUEUED context on the engine's submit list (one interlocked push). The caller wakes the engine afterwards. From this call
 * on the context belongs to the pool and the engine: the StartIo thread must not touch it again. */
_IRQL_requires_max_(DISPATCH_LEVEL) VOID WrbIoPush(_Inout_ WRB_IO *Io);

/* The engine refused a context that was Armed but never pushed (WrbEngineQueueIo answered FALSE). TRUE = the SRB is still ours: the
 * caller completes it itself (the context is FREE again). FALSE = a reset orphaned the context in the meantime and ITS completion
 * already completed the SRB: the caller must not touch the SRB (the context is FREE again in both cases). */
_IRQL_requires_max_(DISPATCH_LEVEL) WR_MUST_CHECK BOOLEAN WrbIoUnqueue(_Inout_ WRB_IO *Io);

/* Validate a pointer that came out of an SRB extension: the pointer is inside this pool, on a context boundary, and the generation
 * is the one the context has now. NULL (and the Refused counter) for anything else; the SRB is then failed loudly, never followed.
 * Review of waves 1 and 2: the driver writes the extension (WrbIoArm) but no driver path reads it back (an abort finds its target by the
 * SRB pointer kept in the context, never through the target's extension, which may be completing); this function is exercised by the host
 * tests and is the hook for a Verifier-build assertion, not a defence the shipped paths rely on. */
_IRQL_requires_max_(DISPATCH_LEVEL) _Ret_maybenull_ WRB_IO *WrbIoFromExt(_In_ WRB_IO_POOL *Pool, _In_ const WRB_SRB_EXT *Ext);

/* ---- abort and reset (<= DISPATCH_LEVEL; HwResetBus runs at DISPATCH_LEVEL with the StartIo lock held) --------------------- */

/* Complete-or-orphan, exactly once. If the context is QUEUED or SUBMITTED: Fill the SRB with Result, state -> ORPHAN, Srb cleared
 * (under the lock), then Notify (after the lock). The engine finishes the core request later and the context goes back to the pool
 * when the core has returned it. Returns TRUE if THIS call completed the SRB; FALSE when the context was not live (FREE, ORPHAN or
 * DONE: someone else completed it or it never had an SRB). */
_IRQL_requires_max_(DISPATCH_LEVEL) WR_MUST_CHECK BOOLEAN WrbIoOrphan(_Inout_ WRB_IO *Io, _In_ const WRB_IO_RESULT *Result);
/* SRB_FUNCTION_ABORT_COMMAND: the one live context whose SRB pointer equals TargetSrb (compared, never dereferenced). TRUE = found
 * and orphaned. FALSE = not ours (completed already, or its address was never one of ours): the abort SRB fails with ABORT_FAILED. */
_IRQL_requires_max_(DISPATCH_LEVEL) WR_MUST_CHECK BOOLEAN WrbIoAbortSrb(_In_ WRB_IO_POOL *Pool, _In_ PVOID TargetSrb, _In_ const WRB_IO_RESULT *Result);
/* HwResetBus and the reset SRB functions: orphan every live context (the all-contexts iteration), completing each SRB with Result
 * one by one. Returns how many SRBs this call completed. The caller wakes the engine when the result is not 0. */
_IRQL_requires_max_(DISPATCH_LEVEL) ULONG WrbIoOrphanAll(_In_ WRB_IO_POOL *Pool, _In_ const WRB_IO_RESULT *Result);
/* Counts every orphaning. The engine compares it with the value of its last scan to know whether WrbIoNextToCancel can find
 * anything new; it reads it BEFORE it scans, and whoever orphaned increments it BEFORE it wakes the engine, so no orphan is missed. */
LONG WrbIoOrphanEpoch(_In_ const WRB_IO_POOL *Pool);

/* ---- engine side (the engine thread, PASSIVE_LEVEL; nothing here blocks) ----------------------------------------------- */

/* Take everything on the submit list, oldest first (the list is LIFO; this reverses it). The returned chain is linked through
 * Link.Next (WrbIoNext); from here on the chain belongs to the engine, which may keep contexts it cannot admit yet in its own list
 * (same link). NULL = nothing queued. */
_Ret_maybenull_ WRB_IO *WrbIoTakeSubmitted(_In_ WRB_IO_POOL *Pool);
FORCEINLINE WRB_IO *WrbIoNext(_In_ const WRB_IO *Io) { return (WRB_IO *)Io->Link.Next; }
FORCEINLINE VOID WrbIoSetNext(_Inout_ WRB_IO *Io, _In_opt_ WRB_IO *Next) { Io->Link.Next = Next == NULL ? NULL : &Next->Link; }

typedef enum WRB_ADMIT {
	WRB_ADMIT_OK = 0,           /* SUBMITTED: Req is built (zeroed, kind, range, buf = bounce, user = Io), write data is in the bounce buffer.
				     * The engine calls wr_image_submit(&Io->Req) and then WrbIoMarkInCore. */
	WRB_ADMIT_BACKPRESSURE = 1, /* no bounce slot of the class is free: the context stays QUEUED, nothing changed; try again after a completion */
	WRB_ADMIT_DEAD = 2,         /* an abort or reset orphaned it while it waited: it was returned to the pool, do not touch it */
	WRB_ADMIT_FAILED = 3,       /* it can never be served (no class fits, the SRB buffer is gone): its SRB was completed with SRB_STATUS_ERROR and
				     * the context was returned to the pool, do not touch it */
	WRB_ADMIT_BAD = 4           /* the context was not QUEUED (a caller bug): nothing was done */
} WRB_ADMIT;

/* QUEUED -> SUBMITTED. TimeoutMs is the request's own deadline for the core (wr_io_req.timeout_ms, already clamped by the engine).
 * A READ / WRITE takes a bounce slot of its size; a write's data is copied SRB -> bounce under the context lock and only if the SRB
 * pointer is still attached and its buffer is as long as the request (one memcpy of at most the largest bounce slot). */
WR_MUST_CHECK WRB_ADMIT WrbIoAdmit(_Inout_ WRB_IO *Io, _In_ ULONG TimeoutMs);
/* Rebuild Req of a SUBMITTED context (zero it, fill it again). wr_image_submit answering WR_E_BUSY leaves the context SUBMITTED and
 * not in the core; the engine keeps it and calls this before it submits again ("the host zeroes the whole structure before every
 * wr_image_submit"). WrbIoAdmit already does it once. */
VOID WrbIoPrepareReq(_Inout_ WRB_IO *Io, _In_ ULONG TimeoutMs);
/* wr_image_submit returned WR_OK: the core knows the request now (InCore = TRUE). Returns TRUE if the context was orphaned in the
 * window since Admit: the engine must cancel it at once (the next WrbIoNextToCancel scan finds it as well). */
WR_MUST_CHECK BOOLEAN WrbIoMarkInCore(_Inout_ WRB_IO *Io);

typedef enum WRB_COMPLETE {
	WRB_COMPLETE_DONE = 0,      /* THIS call completed the SRB and returned the context to the pool */
	WRB_COMPLETE_ORPHAN = 1,    /* the context was an ORPHAN: its SRB was completed earlier by an abort or reset; it was returned to the pool, no SRB was touched */
	WRB_COMPLETE_REFUSED = 2    /* not live (FREE or DONE, or a bad release): nothing was done: a double completion is impossible */
} WRB_COMPLETE;

/* The ONE way a request ends from the engine's side: the core returned it (wr_client_next_done), wr_image_submit refused it, or the
 * engine fails it itself (its own deadline in the submit list, an engine that stopped). The call sets InCore = FALSE.
 *   QUEUED / SUBMITTED  under the lock: a successful READ copies bounce -> SRB buffer (only if the SRB buffer is still as long as
 *                       the request, else the result becomes SRB_STATUS_ERROR; a failed READ copies NOTHING, so stale bytes of an
 *                       earlier request never reach another requester), then Fill; state DONE; the lock is dropped; Notify.
 *   ORPHAN              no SRB is touched; the context is released.
 * Either way the bounce slot goes back, the generation is bumped and the context returns to the free list. Never call it for a
 * context still on the engine's list or still in the core (cancelled but not yet pulled). */
WRB_COMPLETE WrbIoComplete(_Inout_ WRB_IO *Io, _In_ const WRB_IO_RESULT *Result);

/* Cursor scan for step 3: the next context that is ORPHAN, InCore and not yet CancelSent, from *Cursor on (start with 0; *Cursor
 * advances). The engine calls wr_image_cancel and sets Io->CancelSent. NULL when the scan is complete. */
_Ret_maybenull_ WRB_IO *WrbIoNextToCancel(_In_ WRB_IO_POOL *Pool, _Inout_ ULONG *Cursor);

/* Return orphaned contexts to the pool without a core completion. Without IncludingInCore: every ORPHAN context that the engine has taken
 * off the submit list (Taken) and that the core does not know (not InCore: never admitted, or never submitted). The pool CANNOT see the
 * engine's own backlog (contexts linked through Link.Next that the engine keeps for later): the CALLER must hold none that is ORPHAN, or
 * recycling here puts one list entry on the free list and on the backlog at once. (Review of waves 1 and 2: nothing in the driver calls this
 * mode; the engine finishes its own orphans through WrbIoAdmit -> WRB_ADMIT_DEAD, which is why it is safe. It stays for the host tests.)
 * An orphan that was Armed but not pushed yet, or still sits on the submit list, is NOT reaped: whoever pushed it
 * made the engine admit it (WRB_ADMIT_DEAD), and recycling it here would put one list entry on two lists. With IncludingInCore (only
 * after wr_client_destroy / the image was abandoned: the core no longer touches any buffer, StartIo is stopped): the submit list is
 * emptied first, then every ORPHAN context goes back, those the core may still reference included. Returns how many. */
ULONG WrbIoReap(_In_ WRB_IO_POOL *Pool, _In_ BOOLEAN IncludingInCore);

#endif /* WRB_IO_H */
