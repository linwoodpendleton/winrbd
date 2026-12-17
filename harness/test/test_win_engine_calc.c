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
 *   3. WrbEngFlushMustWait and the WRB_ENG_ORDER state of one drain: the flush barrier of design 7.4 is the one request kind the engine keeps behind
 *      earlier held-back requests. The drain loop of the engine (wrb_engine_loop.c) is kernel code and does not run here, so what is tested is (a) the
 *      three calls the loop makes (Init, MustWait, Kept) driven through the same walk, backlog first and then the new arrivals, over fixed sequences
 *      such as [WRITE held, FLUSH, READ] and over a random walk that checks the barrier itself (a FLUSH is never submitted ahead of an earlier
 *      request), and (b) a pin on the loop's text: the three call sites must be there, in the places that make them work. What stays for the guest:
 *      that the loop really runs that walk under a tiny bounce pool (design 26.2).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

/* ---- 1b. the request's lifetime after the adapter's shutdown function (design 31.2) ------------------------------------------- */

static void test_shutdown_total_ms(void)
{
	ULONG total;
	ULONGLONG q;

	WRT_CHECK_U64(WRB_ENG_SHUTDOWN_IO_MS, 5000u);
	/* the shutdown function was not seen: nothing changes, for any request */
	WRT_CHECK_U64(WrbEngCalcShutdownTotalMs(45000u, 0ull, 0ull), 45000u);
	WRT_CHECK_U64(WrbEngCalcShutdownTotalMs(45000u, 123456789ull, 0ull), 45000u);
	WRT_CHECK_U64(WrbEngCalcShutdownTotalMs(500u, 7ull, 0ull), 500u);
	/* seen at 1,000,000 ms: a request that was queued before it keeps its lifetime (the flush of the file systems, writes in flight) */
	WRT_CHECK_U64(WrbEngCalcShutdownTotalMs(45000u, 999999ull, 1000000ull), 45000u);
	WRT_CHECK_U64(WrbEngCalcShutdownTotalMs(45000u, 0ull, 1000000ull), 45000u);
	/* queued at or after it: at most 5 s, never more than the ordinary lifetime, never 0 */
	WRT_CHECK_U64(WrbEngCalcShutdownTotalMs(45000u, 1000000ull, 1000000ull), 5000u);
	WRT_CHECK_U64(WrbEngCalcShutdownTotalMs(45000u, 1000022ull, 1000000ull), 5000u);
	WRT_CHECK_U64(WrbEngCalcShutdownTotalMs(5000u, 2000000ull, 1000000ull), 5000u);
	WRT_CHECK_U64(WrbEngCalcShutdownTotalMs(4999u, 2000000ull, 1000000ull), 4999u);
	WRT_CHECK_U64(WrbEngCalcShutdownTotalMs(500u, 2000000ull, 1000000ull), 500u);
	WRT_CHECK_U64(WrbEngCalcShutdownTotalMs(1u, 2000000ull, 1000000ull), 1u);
	/* a sweep: the result is never 0 for a non-zero lifetime, never above the ordinary one, and at most 5 s from the mark on */
	for (total = 1u; total < 200000u; total += 997u) {
		for (q = 999000ull; q <= 1001000ull; q += 250ull) {
			ULONG r = WrbEngCalcShutdownTotalMs(total, q, 1000000ull);

			WRT_CHECK(r >= 1u && r <= total);
			if (q >= 1000000ull) {
				WRT_CHECK(r <= WRB_ENG_SHUTDOWN_IO_MS);
			} else {
				WRT_CHECK(r == total);
			}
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

/* ---- 3. the flush barrier ---------------------------------------------------------------------------------------------- */

static void test_flush_order(void)
{
	ULONG k;

	/* a FLUSH waits behind an earlier request that is held back; with nothing held it goes at once */
	WRT_CHECK(WrbEngFlushMustWait((ULONG)WRB_IOK_FLUSH, TRUE));
	WRT_CHECK(!WrbEngFlushMustWait((ULONG)WRB_IOK_FLUSH, FALSE));
	/* nothing else is ordered: a read, a write, an UNMAP and a WRITE SAME may overtake a held request (design 7.4) */
	for (k = 0; k < 16u; k++) {
		if (k != (ULONG)WRB_IOK_FLUSH) {
			WRT_CHECK(!WrbEngFlushMustWait(k, TRUE));
			WRT_CHECK(!WrbEngFlushMustWait(k, FALSE));
		}
	}
}

/* ---- 3b. the same calls the loop makes, driven through a drain ------------------------------------------------------------ */

#define SIM_MAX 64u

typedef struct sim_req {
	ULONG Kind;
	BOOLEAN NoSlot; /* it would be kept at the gate for want of a bounce slot (back-pressure); a FLUSH needs none */
	int Submitted;  /* the position in the submit order, 0 = not yet */
} sim_req;

/*
 * One drain as WrbEngDrain does it: Old (the backlog) first, then Fresh, in order; a request that passes the barrier gate is either kept (no slot)
 * or submitted; every kept request calls WrbEngOrderKept. Returns how many requests were submitted in this drain; the kept ones are appended to
 * `backlog` (their order is kept).
 */
static unsigned sim_drain(sim_req *r, const unsigned *old_idx, unsigned n_old, const unsigned *fresh_idx, unsigned n_fresh, unsigned *backlog, unsigned *n_backlog,
			  int *seq)
{
	WRB_ENG_ORDER o;
	unsigned submitted = 0, i, n = n_old + n_fresh;

	WrbEngOrderInit(&o);
	*n_backlog = 0;
	for (i = 0; i < n; i++) {
		unsigned x = i < n_old ? old_idx[i] : fresh_idx[i - n_old];
		BOOLEAN keep = WrbEngOrderMustWait(&o, r[x].Kind) || (r[x].Kind != (ULONG)WRB_IOK_FLUSH && r[x].NoSlot);

		if (keep) {
			backlog[(*n_backlog)++] = x;
			WrbEngOrderKept(&o);
		} else {
			r[x].Submitted = ++*seq;
			submitted++;
		}
	}
	return submitted;
}

static void test_flush_drain_fixed(void)
{
	sim_req r[4];
	unsigned old[SIM_MAX], fresh[SIM_MAX], back[SIM_MAX], nb = 0, i;
	int seq = 0;

	memset(r, 0, sizeof(r));
	/* [WRITE held for want of a slot, FLUSH, READ]: the FLUSH waits behind the WRITE; the READ is not ordered and goes */
	r[0].Kind = (ULONG)WRB_IOK_WRITE;
	r[0].NoSlot = TRUE;
	r[1].Kind = (ULONG)WRB_IOK_FLUSH;
	r[2].Kind = (ULONG)WRB_IOK_READ;
	for (i = 0; i < 3u; i++)
		fresh[i] = i;
	WRT_CHECK_U64(sim_drain(r, NULL, 0, fresh, 3, back, &nb, &seq), 1);
	WRT_CHECK(r[0].Submitted == 0 && r[1].Submitted == 0 && r[2].Submitted == 1);
	WRT_CHECK_U64(nb, 2);
	WRT_CHECK(back[0] == 0u && back[1] == 1u); /* the backlog keeps the arrival order */
	/* the next drain: the slot is there, a new FLUSH arrives; the older ones go first, in order, and the new FLUSH after them */
	r[0].NoSlot = FALSE;
	r[3].Kind = (ULONG)WRB_IOK_FLUSH;
	old[0] = back[0];
	old[1] = back[1];
	fresh[0] = 3;
	WRT_CHECK_U64(sim_drain(r, old, 2, fresh, 1, back, &nb, &seq), 3);
	WRT_CHECK(r[0].Submitted == 2 && r[1].Submitted == 3 && r[3].Submitted == 4);
	WRT_CHECK_U64(nb, 0);

	/* a FLUSH with nothing held goes at once, and so does the next one */
	memset(r, 0, sizeof(r));
	seq = 0;
	r[0].Kind = (ULONG)WRB_IOK_FLUSH;
	r[1].Kind = (ULONG)WRB_IOK_FLUSH;
	fresh[0] = 0;
	fresh[1] = 1;
	WRT_CHECK_U64(sim_drain(r, NULL, 0, fresh, 2, back, &nb, &seq), 2);

	/* a held FLUSH holds the next one too (it is itself a held request) */
	memset(r, 0, sizeof(r));
	seq = 0;
	r[0].Kind = (ULONG)WRB_IOK_UNMAP;
	r[0].NoSlot = TRUE;
	r[1].Kind = (ULONG)WRB_IOK_FLUSH;
	r[2].Kind = (ULONG)WRB_IOK_FLUSH;
	fresh[0] = 0;
	fresh[1] = 1;
	fresh[2] = 2;
	WRT_CHECK_U64(sim_drain(r, NULL, 0, fresh, 3, back, &nb, &seq), 0);
	WRT_CHECK_U64(nb, 3);
}

static uint32_t sim_rng = 0x1badf00du;

static uint32_t sim_rnd(void)
{
	sim_rng ^= sim_rng << 13;
	sim_rng ^= sim_rng >> 17;
	sim_rng ^= sim_rng << 5;
	return sim_rng;
}

/* Random arrivals and random slot availability over many drains: whenever a FLUSH is submitted, every request that arrived before it is already submitted
 * (or submitted in the same drain, earlier: the sequence number says), and every request is eventually submitted exactly once. */
static void test_flush_drain_random(void)
{
	static sim_req r[4096];
	unsigned back[SIM_MAX * 8], nb = 0, old[SIM_MAX * 8], n_old = 0, fresh[SIM_MAX], n_fresh, next = 0, pass, i, j, flushes = 0, held_flushes = 0;
	int seq = 0;

	memset(r, 0, sizeof(r));
	for (pass = 0; pass < 400u && next + 8u < 4096u; pass++) {
		unsigned sub;

		n_fresh = sim_rnd() % 6u;
		for (i = 0; i < n_fresh; i++) {
			ULONG k = sim_rnd() % 6u;

			r[next].Kind = k == 0u ? (ULONG)WRB_IOK_READ : k == 1u ? (ULONG)WRB_IOK_WRITE : k == 2u ? (ULONG)WRB_IOK_FLUSH :
				       k == 3u ? (ULONG)WRB_IOK_UNMAP : k == 4u ? (ULONG)WRB_IOK_WRITE_SAME : (ULONG)WRB_IOK_WRITE;
			r[next].NoSlot = (BOOLEAN)(sim_rnd() % 3u == 0u); /* a third of the slots are missing at the gate */
			fresh[i] = next++;
		}
		sub = sim_drain(r, old, n_old, fresh, n_fresh, back, &nb, &seq);
		(void)sub;
		memcpy(old, back, nb * sizeof(old[0]));
		n_old = nb;
		/* the barrier: a submitted FLUSH has every earlier request submitted before it */
		for (i = 0; i < next; i++) {
			if (r[i].Kind != (ULONG)WRB_IOK_FLUSH || r[i].Submitted == 0)
				continue;
			for (j = 0; j < i; j++)
				WRT_CHECK(r[j].Submitted != 0 && r[j].Submitted < r[i].Submitted);
		}
		/* the slots come back over time: a request that has waited long enough is no longer short of one */
		for (i = 0; i < n_old; i++)
			if (sim_rnd() % 2u == 0u)
				r[old[i]].NoSlot = FALSE;
	}
	for (i = 0; i < next; i++) {
		if (r[i].Kind == (ULONG)WRB_IOK_FLUSH) {
			flushes++;
			if (r[i].Submitted == 0)
				held_flushes++;
		}
	}
	WRT_CHECK(flushes > 100u);
	WRT_CHECK(held_flushes < flushes); /* the walk is not stuck behind one request for ever */
}

/* ---- 3c. the loop's text: the three call sites are where they have to be -------------------------------------------------- */

/* the text of a file with every run of white space reduced to one blank, or NULL */
static char *slurp_squeezed(const char *path)
{
	FILE *f = fopen(path, "rb");
	long n;
	char *raw, *out;
	size_t i, o = 0;

	if (f == NULL)
		return NULL;
	fseek(f, 0, SEEK_END);
	n = ftell(f);
	fseek(f, 0, SEEK_SET);
	raw = malloc((size_t)n + 1u);
	out = malloc((size_t)n + 1u);
	if (raw == NULL || out == NULL || fread(raw, 1, (size_t)n, f) != (size_t)n) {
		fclose(f);
		free(raw);
		free(out);
		return NULL;
	}
	fclose(f);
	for (i = 0; i < (size_t)n; i++) {
		if (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\n' || raw[i] == '\r') {
			if (o > 0 && out[o - 1] != ' ')
				out[o++] = ' ';
		} else {
			out[o++] = raw[i];
		}
	}
	out[o] = '\0';
	free(raw);
	return out;
}

/* the first occurrence of `needle` at or after `from`, or NULL */
static const char *find_after(const char *from, const char *needle)
{
	return from == NULL ? NULL : strstr(from, needle);
}

static void test_loop_pin(void)
{
#ifdef WRB_DRIVER_SRC_DIR
	char path[512];
	char *t;
	const char *handle, *keep_fn, *chain, *drain, *gate, *kept, *init, *old, *fresh, *end;

	snprintf(path, sizeof(path), "%s/wrb_engine_loop.c", WRB_DRIVER_SRC_DIR);
	t = slurp_squeezed(path);
	WRT_CHECK(t != NULL);
	if (t == NULL)
		return;
	handle = strstr(t, "static BOOLEAN WrbEngHandleIo(");
	keep_fn = find_after(handle, "static VOID WrbEngKeep(");
	chain = find_after(keep_fn, "static VOID WrbEngDrainChain(");
	drain = find_after(chain, "static BOOLEAN WrbEngDrain(");
	end = find_after(drain, "static BOOLEAN WrbEngPass(");
	WRT_CHECK(handle && keep_fn && chain && drain && end);
	if (handle && keep_fn && chain && drain && end) {
		/* the gate: inside WrbEngHandleIo, as a reason to keep the request */
		gate = find_after(handle, "WrbEngOrderMustWait(&D->Order, Io->Kind)");
		WRT_CHECK(gate != NULL && gate < keep_fn);
		WRT_CHECK(find_after(handle, "WrbEngOrderMustWait(&D->Order, Io->Kind)) { return TRUE;") == gate);
		WRT_CHECK(find_after(handle, "D->Blocked || WrbEngOrderMustWait") != NULL);
		/* kept: inside WrbEngDrainChain, in the branch of a request WrbEngHandleIo kept, right after the backlog took it */
		WRT_CHECK(find_after(chain, "if (WrbEngHandleIo(Eng, Io, D)) { WrbEngKeep(Eng, Io, D); WrbEngOrderKept(&D->Order);") != NULL);
		kept = find_after(chain, "WrbEngOrderKept(&D->Order);");
		WRT_CHECK(kept != NULL && kept < drain);
		/* init once per drain, before the two chains; the backlog first, the new arrivals second, the same state for both */
		init = find_after(drain, "WrbEngOrderInit(&D.Order);");
		old = find_after(drain, "WrbEngDrainChain(Eng, Old, &D);");
		fresh = find_after(drain, "WrbEngDrainChain(Eng, Fresh, &D);");
		WRT_CHECK(init && old && fresh && init < old && old < fresh && fresh < end);
	}
	free(t);
#else
	fprintf(stderr, "test_loop_pin: WRB_DRIVER_SRC_DIR not defined: the pin on wrb_engine_loop.c is not checked\n");
#endif
}

int main(void)
{
	test_flush_drain_fixed();
	test_flush_drain_random();
	test_loop_pin();
	test_flush_order();
	test_total_ms();
	test_shutdown_total_ms();
	test_geometry();
	return wrt_finish();
}
