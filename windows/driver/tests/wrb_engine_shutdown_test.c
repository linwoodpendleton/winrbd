/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_engine_shutdown_test.c - the lifetime of a request after the adapter's own shutdown function (design 31.2): WrbEngCalcShutdownTotalMs of
 * windows/driver/src/wrb_engine_calc.h, built on Linux against the kernel shim of the harness (harness/test/win_kshim.h) by run_engine_shutdown_test.sh.
 * The same checks are in harness/test/test_win_engine_calc.c (the ctest build); this one runs without CMake.
 */
#include <stdio.h>

#include "wrb_engine_calc.h"

static unsigned g_checks, g_failed;

#define CHECK(c)                                                                  \
	do {                                                                      \
		g_checks++;                                                       \
		if (!(c)) {                                                       \
			g_failed++;                                               \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
		}                                                                 \
	} while (0)

int main(void)
{
	ULONG total;
	ULONGLONG q;

	CHECK(WRB_ENG_SHUTDOWN_IO_MS == 5000u);
	CHECK(WrbEngCalcShutdownTotalMs(45000u, 0ull, 0ull) == 45000u);              /* not seen: nothing changes */
	CHECK(WrbEngCalcShutdownTotalMs(45000u, 123456789ull, 0ull) == 45000u);
	CHECK(WrbEngCalcShutdownTotalMs(500u, 7ull, 0ull) == 500u);
	CHECK(WrbEngCalcShutdownTotalMs(45000u, 999999ull, 1000000ull) == 45000u);   /* queued before the mark: the ordinary lifetime */
	CHECK(WrbEngCalcShutdownTotalMs(45000u, 0ull, 1000000ull) == 45000u);
	CHECK(WrbEngCalcShutdownTotalMs(45000u, 1000000ull, 1000000ull) == 5000u);   /* at or after the mark: at most 5 s */
	CHECK(WrbEngCalcShutdownTotalMs(45000u, 1000022ull, 1000000ull) == 5000u);
	CHECK(WrbEngCalcShutdownTotalMs(5000u, 2000000ull, 1000000ull) == 5000u);
	CHECK(WrbEngCalcShutdownTotalMs(4999u, 2000000ull, 1000000ull) == 4999u);    /* never more than the ordinary lifetime */
	CHECK(WrbEngCalcShutdownTotalMs(500u, 2000000ull, 1000000ull) == 500u);
	CHECK(WrbEngCalcShutdownTotalMs(1u, 2000000ull, 1000000ull) == 1u);          /* never 0 for a non-zero lifetime */
	for (total = 1u; total < 2000000u; total += 3u) {
		for (q = 999000ull; q <= 1001000ull; q += 250ull) {
			ULONG r = WrbEngCalcShutdownTotalMs(total, q, 1000000ull);

			CHECK(r >= 1u && r <= total);
			if (q >= 1000000ull) {
				CHECK(r <= WRB_ENG_SHUTDOWN_IO_MS);
			} else {
				CHECK(r == total);
			}
		}
	}
	/* the existing lifetime function is untouched: IoTimeoutMs clamped by the SRB's own timeout minus 5 s */
	CHECK(WrbEngCalcTotalMs(45000u, 0u) == 45000u);
	CHECK(WrbEngCalcTotalMs(45000u, 60u) == 45000u);
	CHECK(WrbEngCalcTotalMs(45000u, 30u) == 25000u);
	printf("wrb_engine_shutdown_test: %u checks, %u failed\n", g_checks, g_failed);
	return g_failed == 0u ? 0 : 1;
}
