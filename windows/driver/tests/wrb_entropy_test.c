/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_entropy_test.c - host test of the random-byte reserve's ring (wrb_entropy.c): order, wrap-around, all-or-nothing takes, the low-water
 * mark, the counters, and that a taken byte does not stay in the ring. No Windows header, no driver. Build and run: tests/run_entropy_test.sh
 * (or ctest -R win.entropy).
 */
#include <stdio.h>
#include <string.h>

#include "wrb_entropy.h"

static unsigned g_checks;
static unsigned g_failed;

#define CHECK(cond)                                                                                                    \
	do {                                                                                                           \
		g_checks++;                                                                                            \
		if (!(cond)) {                                                                                         \
			g_failed++;                                                                                    \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                         \
		}                                                                                                      \
	} while (0)

static uint32_t g_rng = 0xC0FFEEu;
static uint32_t rnd(void)
{
	g_rng ^= g_rng << 13;
	g_rng ^= g_rng >> 17;
	g_rng ^= g_rng << 5;
	return g_rng;
}

static void test_basic(void)
{
	WRB_ENTROPY e;
	uint8_t in[16];
	uint8_t out[16];
	uint32_t i;

	WrbEntropyInit(&e);
	CHECK(e.Avail == 0);
	CHECK(WrbEntropySpace(&e) == WRB_ENTROPY_CAP);
	CHECK(WrbEntropyWantsRefill(&e) == 1);
	for (i = 0; i < 16; i++) {
		in[i] = (uint8_t)(i + 1);
	}
	CHECK(WrbEntropyTake(&e, out, 1) == 0); /* empty: refused, counted */
	CHECK(e.Starved == 1);
	CHECK(e.Taken == 0);
	CHECK(WrbEntropyPut(&e, in, 16) == 1);
	CHECK(e.Avail == 16 && e.Filled == 16);
	CHECK(WrbEntropyTake(&e, out, 17) == 0); /* all or nothing: 17 > 16 */
	CHECK(e.Avail == 16 && e.Starved == 2);
	CHECK(WrbEntropyTake(&e, out, 8) == 1);
	CHECK(memcmp(out, in, 8) == 0);
	CHECK(WrbEntropyTake(&e, out, 8) == 1);
	CHECK(memcmp(out, in + 8, 8) == 0);
	CHECK(e.Avail == 0 && e.Taken == 16 && e.MinAvail == 0);
	CHECK(WrbEntropyTake(&e, out, 0) == 1); /* zero bytes: nothing to do, not a starvation */
	CHECK(e.Starved == 2);
}

static void test_wrap_and_order(void)
{
	WRB_ENTROPY e;
	uint8_t in[300];
	uint8_t out[300];
	uint32_t round;
	uint32_t i;
	uint8_t next_in = 0;
	uint8_t next_out = 0;

	WrbEntropyInit(&e);
	for (round = 0; round < 5000; round++) {
		uint32_t put = rnd() % 300u;
		uint32_t take = rnd() % 300u;

		for (i = 0; i < put; i++) {
			in[i] = (uint8_t)(next_in + i);
		}
		if (put <= WrbEntropySpace(&e)) {
			CHECK(WrbEntropyPut(&e, in, put) == 1);
			next_in = (uint8_t)(next_in + put);
		} else {
			uint32_t before = e.Avail;

			CHECK(WrbEntropyPut(&e, in, put) == 0); /* too much: nothing stored */
			CHECK(e.Avail == before);
		}
		if (take <= e.Avail) {
			CHECK(WrbEntropyTake(&e, out, take) == 1);
			for (i = 0; i < take; i++) {
				CHECK(out[i] == (uint8_t)(next_out + i)); /* oldest first, across the wrap */
			}
			next_out = (uint8_t)(next_out + take);
		} else {
			CHECK(WrbEntropyTake(&e, out, take) == 0);
		}
		CHECK(e.Avail <= WRB_ENTROPY_CAP);
		CHECK(e.Avail == (uint32_t)(e.Filled - e.Taken));
	}
}

static void test_low_water_and_leftovers(void)
{
	WRB_ENTROPY e;
	uint8_t blk[WRB_ENTROPY_CAP];
	uint8_t out[WRB_ENTROPY_CAP];
	uint32_t i;
	uint32_t nz = 0;

	WrbEntropyInit(&e);
	memset(blk, 0xA5, sizeof(blk));
	CHECK(WrbEntropyPut(&e, blk, WRB_ENTROPY_CAP) == 1);
	CHECK(WrbEntropySpace(&e) == 0);
	CHECK(WrbEntropyPut(&e, blk, 1) == 0); /* full */
	CHECK(WrbEntropyWantsRefill(&e) == 0);
	CHECK(WrbEntropyTake(&e, out, WRB_ENTROPY_CAP - WRB_ENTROPY_LOW) == 1);
	CHECK(WrbEntropyWantsRefill(&e) == 0); /* exactly the low mark: not below it */
	CHECK(WrbEntropyTake(&e, out, 1) == 1);
	CHECK(WrbEntropyWantsRefill(&e) == 1);
	CHECK(e.MinAvail == WRB_ENTROPY_LOW - 1u);
	/* a byte that was taken is gone from the ring's memory */
	for (i = 0; i < WRB_ENTROPY_CAP; i++) {
		if (e.Buf[i] != 0) {
			nz++;
		}
	}
	CHECK(nz == e.Avail);
	WrbEntropyWipe(&e);
	CHECK(e.Avail == 0);
	for (i = 0; i < WRB_ENTROPY_CAP; i++) {
		CHECK(e.Buf[i] == 0);
	}
}

int main(void)
{
	test_basic();
	test_wrap_and_order();
	test_low_water_and_leftovers();
	printf("wrb_entropy_test: %u checks, %u failed\n", g_checks, g_failed);
	return g_failed == 0 ? 0 : 1;
}
