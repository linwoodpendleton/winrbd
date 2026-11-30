/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_bounce.h - the bounce-buffer allocator: two size classes of fixed slots, built once at attach.
 *
 * Why bounce buffers (design section 3.4): the core addresses a request buffer flat and keeps using it until the request is
 * pulled with wr_client_next_done, while the SRB's own data buffer may be gone as soon as an abort or a reset completes the SRB.
 * Data therefore goes SRB -> bounce slot -> core on a write and core -> bounce slot -> SRB on a read, and the slot belongs to the
 * request (one slot per request, never two, never shared) until the core is finished with it.
 *
 * Size classes, because a request needs ONE contiguous buffer:
 *   class 1 (small)  SmallCount slots of SmallBytes  (64 KiB x 128 by default): every request up to SmallBytes
 *   class 2 (large)  LargeCount slots of LargeBytes  (MaxTransfer x 8 by default): every request above SmallBytes
 * A request takes a slot of its own class only: a full small class is back-pressure for small requests, not a reason to burn a
 * large slot (and the other way round). Each class is ONE non-paged allocation, so every slot is a flat, virtually contiguous
 * run of bytes; slots start 64-byte aligned.
 *
 * Exhaustion is back-pressure, not failure: WrbBounceAcquire answers WRB_BOUNCE_EMPTY, the request stays queued and tries again
 * after some other request gave its slot back. Nothing here allocates after WrbBounceCreate: acquire and release are one
 * interlocked list operation each (any IRQL <= DISPATCH_LEVEL, no lock, no wait), and a double release is detected and refused.
 *
 * Secrets: a slot carries wire bytes of the image (what the core sends and what a read returns). WrbBounceDestroy overwrites
 * every byte before it frees the memory.
 */
#ifndef WRB_BOUNCE_H
#define WRB_BOUNCE_H

#include "wrb_common.h"

#include "winrbd/wr_port.h"

typedef struct WRB_BOUNCE WRB_BOUNCE;

#define WRB_BOUNCE_CLASS_NONE 0u
#define WRB_BOUNCE_CLASS_SMALL 1u
#define WRB_BOUNCE_CLASS_LARGE 2u

typedef struct WRB_BOUNCE_PARAMS {
	ULONG SmallBytes;        /* size of a small slot; 0 with SmallCount 0 = no small class */
	ULONG SmallCount;
	ULONG LargeBytes;        /* size of a large slot (MaxTransfer); not below SmallBytes when both classes exist (equal: the large class is never used) */
	ULONG LargeCount;
} WRB_BOUNCE_PARAMS;

typedef enum WRB_BOUNCE_RESULT {
	WRB_BOUNCE_OK = 0,       /* a slot was taken */
	WRB_BOUNCE_EMPTY = 1,    /* every slot of the class is in use: back-pressure, try again after a release */
	WRB_BOUNCE_TOO_BIG = 2,  /* the length is above the largest slot (or the class it needs does not exist): never fits */
	WRB_BOUNCE_INVALID = 3   /* length zero or a NULL output: a caller error (a request without data needs no slot) */
} WRB_BOUNCE_RESULT;

typedef struct WRB_BOUNCE_STATS {
	ULONG SlotsTotal[3];     /* [WRB_BOUNCE_CLASS_*] (index 0 unused) */
	ULONG SlotsInUse[3];
	ULONG HighWater[3];      /* the most slots of the class that were in use at once */
	ULONGLONG Acquired;      /* successful acquires */
	ULONGLONG Empty;         /* acquires refused with WRB_BOUNCE_EMPTY (back-pressure events) */
	ULONGLONG BadRelease;    /* releases refused (double release, unknown slot) */
} WRB_BOUNCE_STATS;

/* Allocate every slot (two non-paged blocks and one small descriptor block). PASSIVE_LEVEL. Fails with
 * STATUS_INVALID_PARAMETER for an inconsistent parameter set and STATUS_INSUFFICIENT_RESOURCES when the pool cannot supply it;
 * nothing is left allocated on failure. */
_IRQL_requires_(PASSIVE_LEVEL) WR_MUST_CHECK NTSTATUS WrbBounceCreate(_In_ const WRB_BOUNCE_PARAMS *Params, _Outptr_ WRB_BOUNCE **Out);

/* Overwrite and free. PASSIVE_LEVEL. Returns FALSE and frees NOTHING when a slot is still in use (the core or an SRB may still
 * reference it: the caller must have drained the requests first; freeing under them would be a use-after-free). */
_IRQL_requires_(PASSIVE_LEVEL) WR_MUST_CHECK BOOLEAN WrbBounceDestroy(_In_ WRB_BOUNCE *Bounce);

/* Take one slot big enough for Length bytes. <= DISPATCH_LEVEL, never blocks. On WRB_BOUNCE_OK, *Class and *Index name the slot
 * (what WrbBounceRelease takes) and *Data points at SlotBytes(Class) writable bytes. The slot's old content is unspecified. */
_IRQL_requires_max_(DISPATCH_LEVEL) WR_MUST_CHECK WRB_BOUNCE_RESULT WrbBounceAcquire(_In_ WRB_BOUNCE *Bounce, _In_ ULONG Length,
	_Out_ ULONG *Class, _Out_ ULONG *Index, _Outptr_result_maybenull_ PUCHAR *Data);

/* Give a slot back. <= DISPATCH_LEVEL. Returns FALSE (and changes nothing) for a slot that is not in use or does not exist. */
_IRQL_requires_max_(DISPATCH_LEVEL) WR_MUST_CHECK BOOLEAN WrbBounceRelease(_In_ WRB_BOUNCE *Bounce, _In_ ULONG Class, _In_ ULONG Index);

/* Usable bytes of a slot of the class (0 for an absent class). */
ULONG WrbBounceSlotBytes(_In_ const WRB_BOUNCE *Bounce, _In_ ULONG Class);
/* The largest request a slot can hold (the larger of the two classes). */
ULONG WrbBounceMaxBytes(_In_ const WRB_BOUNCE *Bounce);

VOID WrbBounceGetStats(_In_ const WRB_BOUNCE *Bounce, _Out_ WRB_BOUNCE_STATS *Stats);

#endif /* WRB_BOUNCE_H */
