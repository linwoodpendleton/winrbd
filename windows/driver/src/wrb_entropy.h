/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_entropy.h - the pure part of the driver's random-byte reserve: a small ring of random bytes that the engine thread takes from and a
 * separate refill thread fills (design 30.9 H1).
 *
 * Why: the core asks the host for random bytes on its own thread (the engine thread, which also serves every page-in and page-out of the
 * network system disk) for every new cephx handshake, authorizer, confounder and back-off jitter. The system CNG generator is code in
 * `cng.sys` that Windows may have paged out; a page fault in it needs the disk, the disk needs this very thread, and the thread waits for the
 * fault: a deadlock in the paging path of the disk. With the reserve the engine thread only copies bytes out of non-paged memory, and the
 * thread that calls CNG (and may block on a page fault) is another one.
 *
 * Nothing here touches a Windows header, a lock, an event or CNG: the caller serialises the calls (a spin lock in wrb_hostops.c) and
 * does the filling. That keeps the accounting in a host test (windows/driver/tests/wrb_entropy_test.c).
 */
#ifndef WRB_ENTROPY_H
#define WRB_ENTROPY_H

#include "winrbd/wr_types.h"

#define WRB_ENTROPY_CAP 2048u /* bytes the reserve holds: a request is at most a few dozen bytes, a reconnect storm of every session needs about 1 KiB */
#define WRB_ENTROPY_LOW 1024u /* below this the refill thread is woken */

typedef struct WRB_ENTROPY {
	uint8_t Buf[WRB_ENTROPY_CAP];
	uint32_t Head;      /* index of the oldest byte */
	uint32_t Avail;     /* bytes in the ring */
	uint32_t MinAvail;  /* the lowest Avail seen after a take */
	uint64_t Taken;     /* bytes handed out */
	uint64_t Starved;   /* takes refused because the ring held less than asked */
	uint64_t Filled;    /* bytes put in */
} WRB_ENTROPY;

/* Empty ring, counters at zero. */
void WrbEntropyInit(WRB_ENTROPY *E);
/* Overwrite everything (the bytes are key-quality random numbers) and empty the ring. */
void WrbEntropyWipe(WRB_ENTROPY *E);
/* Free room in bytes. */
uint32_t WrbEntropySpace(const WRB_ENTROPY *E);
/* Append N bytes (N must not exceed WrbEntropySpace: 0 is returned and nothing is stored otherwise). 1 = stored. */
int WrbEntropyPut(WRB_ENTROPY *E, const uint8_t *Data, uint32_t N);
/* Copy N bytes out, oldest first, and erase them from the ring. All or nothing: when fewer than N are there nothing is taken, Starved counts and 0 is returned. */
int WrbEntropyTake(WRB_ENTROPY *E, uint8_t *Out, size_t N);
/* 1 when the ring holds less than WRB_ENTROPY_LOW. */
int WrbEntropyWantsRefill(const WRB_ENTROPY *E);

#endif /* WRB_ENTROPY_H */
