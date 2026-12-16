/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_hostops.h - the core's host table (wr_host_ops) for the kernel: random, log, and the optional primitive overrides.
 */
#ifndef WRB_HOSTOPS_H
#define WRB_HOSTOPS_H

#include "wrb_common.h"

#include "wrb_entropy.h"
#include "winrbd/wr_port.h"

#include "winrbd/wr_host.h"

/*
 * The random-byte reserve (design 30.9 H1, wrb_entropy.h). The core asks for random bytes on the engine thread, which also serves the paging
 * I/O of the network system disk; CNG is code that may be paged out, and a page fault on the engine thread would wait for the engine thread. So
 * the engine thread takes its bytes from a non-paged ring and a thread of its own fills the ring from CNG.
 *   WrbRandomInit    PASSIVE_LEVEL, attach time: the ring is filled from CNG at once; until WrbRandomStart the core's calls (the client's creation,
 *                    on the attach thread, before any paging I/O of this disk exists) are answered from CNG directly
 *   WrbRandomStart   PASSIVE_LEVEL, before the engine thread: starts the refill thread; from then on the core's calls take from the ring (a ring that
 *                    holds fewer bytes than asked: the call is answered from CNG directly and counted as "starved"; never a weak number, and never
 *                    WR_E_HOST_RANDOM for a ring that is merely empty, because the core ends the client on that status)
 *   WrbRandomStop    PASSIVE_LEVEL: stops and joins the refill thread, wipes the ring; safe when nothing was started
 */
typedef struct WRB_RANDOM {
	KSPIN_LOCK Lock;          /* the ring and the counters below */
	WRB_ENTROPY Pool;
	ULONG FillFailures;       /* CNG refused a refill (under Lock) */
	ULONG Refills;            /* refill rounds of the thread (under Lock) */
	volatile LONG Direct;     /* 1 = no refill thread: answer from CNG (attach time) */
	BOOLEAN Inited;           /* WrbRandomInit ran: the events and the lock exist (an engine whose creation failed early never made them) */
	KEVENT Refill;            /* SynchronizationEvent: the ring is below the low-water mark */
	KEVENT Stop;              /* NotificationEvent: WrbRandomStop */
	PKTHREAD ThreadObj;       /* referenced refill thread (joined in Stop); NULL if none */
} WRB_RANDOM;

typedef struct WRB_RANDOM_STATS {
	ULONG Avail;
	ULONG MinAvail;
	ULONGLONG Taken;
	ULONGLONG Starved;
	ULONG Refills;
	ULONG FillFailures;
} WRB_RANDOM_STATS;

_IRQL_requires_(PASSIVE_LEVEL) WR_MUST_CHECK NTSTATUS WrbRandomInit(_Out_ WRB_RANDOM *R);
_IRQL_requires_(PASSIVE_LEVEL) WR_MUST_CHECK NTSTATUS WrbRandomStart(_Inout_ WRB_RANDOM *R);
_IRQL_requires_(PASSIVE_LEVEL) VOID WrbRandomStop(_Inout_ WRB_RANDOM *R);
_IRQL_requires_max_(DISPATCH_LEVEL) VOID WrbRandomGetStats(_In_ WRB_RANDOM *R, _Out_ WRB_RANDOM_STATS *Stats);

/* Fill *Ops: random from the reserve R (the table's ctx; there is no weak fallback: WR_E_HOST_RANDOM only when CNG itself fails),
 * log to DbgPrintEx with the record's static message and numbers (and, in a lab build, to the lab serial port), no primitive overrides in part A. */
VOID WrbHostOpsInit(_Out_ wr_host_ops *Ops, _In_ WRB_RANDOM *R);

#endif /* WRB_HOSTOPS_H */
