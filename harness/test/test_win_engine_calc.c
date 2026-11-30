/* SPDX-License-Identifier: MIT */
/*
 * test_win_engine_calc.c - the engine's pure arithmetic (windows/driver/src/wrb_engine_calc.h), built on Linux against win_kshim.h.
 *
 * What is checked:
 *   1. WrbEngCalcTotalMs: how long a request may live from StartIo on. IoTimeoutMs, clamped to the SRB's own TimeOutValue minus 5 s when that is
 *      smaller (design 3.5: Storport's timer must never fire first); the corner where the margin would eat the timeout; no overflow for a
 *      TimeOutValue of 0xFFFFFFFF seconds; over a sweep: never 0, never above IoTimeoutMs, always strictly under the SRB's own timer.
 *   2. WrbEngCalcGeometry: what an image header may turn into as a disk (design 7.3): zero or ragged size refused (the backup GPT must not be cut
 *      off, READ CAPACITY must not wrap), the object size a power of two, the transfer limit clipped to the configuration, the bounce slot and the
 *      core's limit and rounded down to whole blocks, a block size that is neither 512 nor 4096 refused, and nothing written on a refusal.
 */
#include "wrt.h"

#include "wrb_engine_calc.h"

#define KIB 1024u
#define MIB (1024u * 1024u)
#define GIB (1024ull * 1024ull * 1024ull)

/* ---- 1. the request's lifetime ----------------------------------------------------------------------------------------- */

static void test_total_ms(void)
{
	ULONG sec;
	ULONG io;

	/* no SRB timeout known: the configured one */
	WRT_CHECK_U64(WrbEngCalcTotalMs(45000u, 0u), 45000u);
	/* the common disk timeout (60 s) is longer than the default 45 s: no clamp */
	WRT_CHECK_U64(WrbEngCalcTotalMs(45000u, 60u), 45000u);
	/* a 10 s SRB timer: 5 s margin */
	WRT_CHECK_U64(WrbEngCalcTotalMs(45000u, 10u), 5000u);
	/* the clamp never lengthens a short configured timeout */
	WRT_CHECK_U64(WrbEngCalcTotalMs(1000u, 10u), 1000u);
	WRT_CHECK_U64(WrbEngCalcTotalMs(5000u, 10u), 5000u);
	WRT_CHECK_U64(WrbEngCalcTotalMs(5001u, 10u), 5000u);
	/* the corner: 6 s is margin + 1 s, which is not "more than", so half of it; 7 s is */
	WRT_CHECK_U64(WrbEngCalcTotalMs(45000u, 6u), 3000u);
	WRT_CHECK_U64(WrbEngCalcTotalMs(45000u, 7u), 2000u);
	WRT_CHECK_U64(WrbEngCalcTotalMs(45000u, 5u), 2500u);
	WRT_CHECK_U64(WrbEngCalcTotalMs(45000u, 2u), 1000u);
	/* floor of 500 ms */
	WRT_CHECK_U64(WrbEngCalcTotalMs(45000u, 1u), 500u);
	/* the largest TimeOutValue does not overflow */
	WRT_CHECK_U64(WrbEngCalcTotalMs(45000u, 0xffffffffu), 45000u);
	WRT_CHECK_U64(WrbEngCalcTotalMs(0xffffffffu, 0xffffffffu), 0xffffffffu);

	/* sweep */
	for (io = 1; io <= 120000u; io = io < 20000u ? io * 3u + 1u : io + 29999u) {
		for (sec = 1; sec <= 300u; sec++) {
			ULONG t = WrbEngCalcTotalMs(io, sec);

			WRT_CHECK(t != 0u);
			WRT_CHECK(t <= io);
			WRT_CHECK((ULONGLONG)t < (ULONGLONG)sec * 1000ull); /* always under the SRB's own timer */
		}
	}
}

/* ---- 2. the disk an image becomes -------------------------------------------------------------------------------------- */

static wr_image_info info(uint64_t size, uint32_t object, uint32_t max_io, int writable)
{
	wr_image_info i;

	memset(&i, 0, sizeof(i));
	i.size_bytes = size;
	i.object_size = object;
	i.order = 22;
	i.writable = writable ? 1u : 0u;
	i.pool_id = 7;
	i.max_io_bytes = max_io;
	return i;
}

static void fill_poison(WRB_DISK_INFO *d)
{
	memset(d, 0xaa, sizeof(*d));
}

static BOOLEAN untouched(const WRB_DISK_INFO *d)
{
	const uint8_t *p = (const uint8_t *)d;
	size_t k;

	for (k = 0; k < sizeof(*d); k++) {
		if (p[k] != 0xaa) {
			return FALSE;
		}
	}
	return TRUE;
}

static void test_geometry(void)
{
	WRB_DISK_INFO d;
	wr_image_info i;

	/* the ordinary case: 1 GiB, 4 MiB objects, a 1 MiB request limit everywhere */
	i = info(GIB, 4u * MIB, GIB, 1);
	fill_poison(&d);
	WRT_CHECK_STATUS(WR_OK, WrbEngCalcGeometry(512u, MIB, MIB, &i, &d));
	WRT_CHECK_U64(d.SizeBytes, GIB);
	WRT_CHECK_U64(d.BlockSize, 512u);
	WRT_CHECK_U64(d.BlockCount, GIB / 512u);
	WRT_CHECK_U64(d.ObjectSize, 4u * MIB);
	WRT_CHECK_U64(d.MaxTransfer, MIB);
	WRT_CHECK(!d.ReadOnly && d.UnmapSupported);
	WRT_CHECK_U64(d.PoolId, 7);
	WRT_CHECK(d.ImageId[0] == '\0' && d.Pool[0] == '\0' && d.Image[0] == '\0' && !d.FsidKnown); /* the names are the caller's, the rest is zero */

	/* read-only image */
	i = info(GIB, 4u * MIB, 0, 0);
	WRT_CHECK_STATUS(WR_OK, WrbEngCalcGeometry(512u, MIB, MIB, &i, &d));
	WRT_CHECK(d.ReadOnly);
	WRT_CHECK_U64(d.MaxTransfer, MIB); /* max_io_bytes 0 = no limit from the core */

	/* the limit is the smallest of the four, rounded down to whole blocks */
	i = info(GIB, 4u * MIB, GIB, 1);
	WRT_CHECK_STATUS(WR_OK, WrbEngCalcGeometry(512u, 2u * MIB, 64u * KIB, &i, &d)); /* bounce slot */
	WRT_CHECK_U64(d.MaxTransfer, 64u * KIB);
	WRT_CHECK_STATUS(WR_OK, WrbEngCalcGeometry(512u, 64u * KIB, 2u * MIB, &i, &d)); /* configuration */
	WRT_CHECK_U64(d.MaxTransfer, 64u * KIB);
	i = info(GIB, 4u * MIB, 100000u, 1);
	WRT_CHECK_STATUS(WR_OK, WrbEngCalcGeometry(512u, MIB, MIB, &i, &d)); /* the core */
	WRT_CHECK_U64(d.MaxTransfer, 99840u); /* 195 * 512 */
	WRT_CHECK_STATUS(WR_OK, WrbEngCalcGeometry(4096u, MIB, MIB, &i, &d));
	WRT_CHECK_U64(d.MaxTransfer, 98304u); /* 24 * 4096 */
	WRT_CHECK_U64(d.BlockSize, 4096u);
	WRT_CHECK_U64(d.BlockCount, GIB / 4096u);

	/* a limit smaller than one block leaves nothing to promise */
	i = info(GIB, 4u * MIB, 100u, 1);
	fill_poison(&d);
	WRT_CHECK_STATUS(WR_E_RANGE, WrbEngCalcGeometry(512u, MIB, MIB, &i, &d));
	WRT_CHECK(untouched(&d));
	i = info(GIB, 4u * MIB, 4000u, 1);
	WRT_CHECK_STATUS(WR_E_RANGE, WrbEngCalcGeometry(4096u, MIB, MIB, &i, &d));
	i = info(GIB, 4u * MIB, GIB, 1);
	WRT_CHECK_STATUS(WR_E_RANGE, WrbEngCalcGeometry(512u, 100u, MIB, &i, &d));
	WRT_CHECK_STATUS(WR_E_RANGE, WrbEngCalcGeometry(512u, MIB, 0u, &i, &d));
	WRT_CHECK_STATUS(WR_E_RANGE, WrbEngCalcGeometry(512u, 0u, MIB, &i, &d));

	/* size: at least one block, a whole number of blocks (never rounded) */
	i = info(0, 4u * MIB, 0, 1);
	fill_poison(&d);
	WRT_CHECK_STATUS(WR_E_RANGE, WrbEngCalcGeometry(512u, MIB, MIB, &i, &d));
	WRT_CHECK(untouched(&d));
	i = info(512, 4u * MIB, 0, 1);
	WRT_CHECK_STATUS(WR_OK, WrbEngCalcGeometry(512u, MIB, MIB, &i, &d));
	WRT_CHECK_U64(d.BlockCount, 1);
	WRT_CHECK_STATUS(WR_E_RANGE, WrbEngCalcGeometry(4096u, MIB, MIB, &i, &d)); /* half a 4K block */
	i = info(4096, 4u * MIB, 0, 1);
	WRT_CHECK_STATUS(WR_OK, WrbEngCalcGeometry(4096u, MIB, MIB, &i, &d));
	WRT_CHECK_U64(d.BlockCount, 1);
	i = info(GIB + 1, 4u * MIB, 0, 1);
	WRT_CHECK_STATUS(WR_E_RANGE, WrbEngCalcGeometry(512u, MIB, MIB, &i, &d));
	i = info(GIB + 512, 4u * MIB, 0, 1);
	WRT_CHECK_STATUS(WR_OK, WrbEngCalcGeometry(512u, MIB, MIB, &i, &d));
	WRT_CHECK_STATUS(WR_E_RANGE, WrbEngCalcGeometry(4096u, MIB, MIB, &i, &d));
	/* a 63-bit image: the block count is exact */
	i = info(0x4000000000000000ull, 4u * MIB, 0, 1);
	WRT_CHECK_STATUS(WR_OK, WrbEngCalcGeometry(4096u, MIB, MIB, &i, &d));
	WRT_CHECK_U64(d.BlockCount, 0x4000000000000000ull / 4096u);
	i = info(0xfffffffffffffe00ull, 4u * MIB, 0, 1);
	WRT_CHECK_STATUS(WR_OK, WrbEngCalcGeometry(512u, MIB, MIB, &i, &d));
	WRT_CHECK_U64(d.BlockCount, 0xfffffffffffffe00ull / 512u);

	/* object size: a power of two */
	i = info(GIB, 0, 0, 1);
	fill_poison(&d);
	WRT_CHECK_STATUS(WR_E_RBD_ORDER, WrbEngCalcGeometry(512u, MIB, MIB, &i, &d));
	WRT_CHECK(untouched(&d));
	i = info(GIB, 3u * MIB, 0, 1);
	WRT_CHECK_STATUS(WR_E_RBD_ORDER, WrbEngCalcGeometry(512u, MIB, MIB, &i, &d));
	i = info(GIB, 4097u, 0, 1);
	WRT_CHECK_STATUS(WR_E_RBD_ORDER, WrbEngCalcGeometry(512u, MIB, MIB, &i, &d));
	i = info(GIB, 4096u, 0, 1);
	WRT_CHECK_STATUS(WR_OK, WrbEngCalcGeometry(512u, MIB, MIB, &i, &d));
	i = info(GIB, 0x80000000u, 0, 1);
	WRT_CHECK_STATUS(WR_OK, WrbEngCalcGeometry(512u, MIB, MIB, &i, &d));
	WRT_CHECK_U64(d.ObjectSize, 0x80000000u);

	/* a block size the driver does not present */
	i = info(GIB, 4u * MIB, 0, 1);
	fill_poison(&d);
	WRT_CHECK_STATUS(WR_E_INVAL, WrbEngCalcGeometry(0u, MIB, MIB, &i, &d)); /* once a division by zero */
	WRT_CHECK_STATUS(WR_E_INVAL, WrbEngCalcGeometry(1024u, MIB, MIB, &i, &d));
	WRT_CHECK_STATUS(WR_E_INVAL, WrbEngCalcGeometry(520u, MIB, MIB, &i, &d));
	WRT_CHECK(untouched(&d));
}

int main(void)
{
	test_total_ms();
	test_geometry();
	return wrt_finish();
}
