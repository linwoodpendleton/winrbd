/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_entropy.c - the pure ring of the random-byte reserve (see wrb_entropy.h). No Windows header, no allocation, no global, no lock.
 */
#include "wrb_entropy.h"

void WrbEntropyInit(WRB_ENTROPY *E)
{
	uint32_t i;

	for (i = 0; i < WRB_ENTROPY_CAP; i++) {
		E->Buf[i] = 0;
	}
	E->Head = 0;
	E->Avail = 0;
	E->MinAvail = WRB_ENTROPY_CAP;
	E->Taken = 0;
	E->Starved = 0;
	E->Filled = 0;
}

void WrbEntropyWipe(WRB_ENTROPY *E)
{
	volatile uint8_t *p = E->Buf; /* volatile: the compiler may not drop the stores of a buffer that is not read again */
	uint32_t i;

	for (i = 0; i < WRB_ENTROPY_CAP; i++) {
		p[i] = 0;
	}
	E->Head = 0;
	E->Avail = 0;
}

uint32_t WrbEntropySpace(const WRB_ENTROPY *E)
{
	return WRB_ENTROPY_CAP - E->Avail;
}

int WrbEntropyPut(WRB_ENTROPY *E, const uint8_t *Data, uint32_t N)
{
	uint32_t tail;
	uint32_t i;

	if (N > WrbEntropySpace(E)) {
		return 0;
	}
	tail = (E->Head + E->Avail) % WRB_ENTROPY_CAP;
	for (i = 0; i < N; i++) {
		E->Buf[tail] = Data[i];
		tail = (tail + 1u) % WRB_ENTROPY_CAP;
	}
	E->Avail += N;
	E->Filled += N;
	return 1;
}

int WrbEntropyTake(WRB_ENTROPY *E, uint8_t *Out, size_t N)
{
	size_t i;

	if (N > E->Avail) {
		E->Starved++;
		return 0;
	}
	for (i = 0; i < N; i++) {
		Out[i] = E->Buf[E->Head];
		E->Buf[E->Head] = 0; /* a byte is used once: it does not stay behind in the ring */
		E->Head = (E->Head + 1u) % WRB_ENTROPY_CAP;
	}
	E->Avail -= (uint32_t)N;
	E->Taken += N;
	if (E->Avail < E->MinAvail) {
		E->MinAvail = E->Avail;
	}
	return 1;
}

int WrbEntropyWantsRefill(const WRB_ENTROPY *E)
{
	return E->Avail < WRB_ENTROPY_LOW;
}
