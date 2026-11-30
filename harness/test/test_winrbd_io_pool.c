/* SPDX-License-Identifier: MIT */
/*
 * test_winrbd_io_pool.c - the I/O context pool and the bounce allocator of the Windows driver (windows/driver/src/wrb_io.c and
 * wrb_bounce.c, design docs/design/windows-driver.md sections 3.3 to 3.5), built on Linux against a small slice of the kernel
 * (wrb_io_km_shim.h) and run through the real state machine.
 *
 * The two driver files are included below, not linked: the test defines the include guard of wrb_common.h (so the system headers it
 * needs are not looked for) and WRB_IO_HOST_TEST (so the storport callbacks of wrb_io.c are left out; the tests bring their own). What
 * is checked:
 *   - the allocator: size classes, exhaustion is back-pressure and never a failure, slots are disjoint and 64-byte aligned, a double
 *     release is refused, nothing is allocated after create, a failed allocation at any point of create leaves nothing behind, destroy
 *     refuses while a slot is in use and zeroes every byte before it frees;
 *   - the state machine: QUEUED -> SUBMITTED -> DONE, QUEUED / SUBMITTED -> ORPHAN -> FREE, the SRB is completed exactly once whoever
 *     gets there first (complete, abort, reset), the SRB is filled under the context lock and notified without any lock, a failed
 *     READ copies nothing, an orphan never touches its SRB or SRB buffer again (the buffers are freed first: AddressSanitizer is
 *     the witness), a stale generation is detected, the InCore window between "submitted" and "in the core" is closed;
 *   - an engine thread, two StartIo threads and an aborter that race for 20,000 requests: every SRB completes exactly once.
 */
#include "wrt.h"

#include <sched.h>
#include <time.h>
#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#if __GLIBC_PREREQ(2, 34)
#define HAVE_THREADS 1 /* pthread is in libc proper from glibc 2.34: no extra link library needed */
#include <pthread.h>
#endif
#endif

#define WRB_COMMON_H
#define WRB_IO_HOST_TEST
#include "wrb_io_km_shim.h"

#include "../../windows/driver/src/wrb_bounce.c"
#include "../../windows/driver/src/wrb_io.c"

/* ---- a fake SRB and the two callbacks ------------------------------------------------------------------------------ */

typedef struct TSrb {
	int id;
	uint8_t *buf;
	ULONG len;
	volatile int fills;
	volatile int notifies;
	UCHAR srb_status;
	UCHAR scsi_status;
	UCHAR key, asc, ascq;
	ULONG transferred;
} TSrb;

static volatile int g_bad_fill_lock;     /* Fill called without exactly one lock held */
static volatile int g_bad_notify_lock;   /* Notify called with a lock held */
static volatile int g_fill_after_notify; /* Fill on an SRB that was notified already (storport would have recycled it) */

static void t_fill(PVOID ctx, PVOID srb, const WRB_IO_RESULT *r, ULONG transferred)
{
	TSrb *s = (TSrb *)srb;

	(void)ctx;
	if (g_shim_locks_held != 1)
		__atomic_add_fetch(&g_bad_fill_lock, 1, __ATOMIC_SEQ_CST);
	if (s->notifies != 0)
		__atomic_add_fetch(&g_fill_after_notify, 1, __ATOMIC_SEQ_CST);
	__atomic_add_fetch(&s->fills, 1, __ATOMIC_SEQ_CST);
	s->srb_status = r->SrbStatus;
	s->scsi_status = r->ScsiStatus;
	s->key = r->SenseKey;
	s->asc = r->Asc;
	s->ascq = r->Ascq;
	s->transferred = transferred;
}

static void t_notify(PVOID ctx, PVOID srb)
{
	TSrb *s = (TSrb *)srb;

	(void)ctx;
	if (g_shim_locks_held != 0)
		__atomic_add_fetch(&g_bad_notify_lock, 1, __ATOMIC_SEQ_CST);
	__atomic_add_fetch(&s->notifies, 1, __ATOMIC_SEQ_CST);
}

static const WRB_IO_RESULT R_OK = {SRB_STATUS_SUCCESS, SCSISTAT_GOOD, 0, 0, 0, FALSE, 0};
static const WRB_IO_RESULT R_ABORTED = {SRB_STATUS_ABORTED, SCSISTAT_GOOD, 0, 0, 0, FALSE, 0};
static const WRB_IO_RESULT R_RESET = {SRB_STATUS_BUS_RESET, SCSISTAT_GOOD, 0, 0, 0, FALSE, 0};
static const WRB_IO_RESULT R_MEDIUM = {SRB_STATUS_ERROR, SCSISTAT_CHECK_CONDITION, 3, 0x11, 0x00, TRUE, 77};

static void srb_init(TSrb *s, int id, uint8_t *buf, ULONG len)
{
	memset(s, 0, sizeof(*s));
	s->id = id;
	s->buf = buf;
	s->len = len;
}

/* ---- pool helpers ---------------------------------------------------------------------------------------------------- */

#define SMALL_BYTES 4096u
#define SMALL_COUNT 4u
#define LARGE_BYTES 16384u
#define LARGE_COUNT 2u
#define CONTEXTS 8u

static WRB_IO_POOL_PARAMS params(ULONG contexts, ULONG sb, ULONG sc, ULONG lb, ULONG lc)
{
	WRB_IO_POOL_PARAMS p;

	memset(&p, 0, sizeof(p));
	p.Contexts = contexts;
	p.Bounce.SmallBytes = sb;
	p.Bounce.SmallCount = sc;
	p.Bounce.LargeBytes = lb;
	p.Bounce.LargeCount = lc;
	p.Host.Fill = t_fill;
	p.Host.Notify = t_notify;
	return p;
}

static WRB_IO_POOL *make_pool(ULONG contexts, ULONG sb, ULONG sc, ULONG lb, ULONG lc)
{
	WRB_IO_POOL_PARAMS p = params(contexts, sb, sc, lb, lc);
	WRB_IO_POOL *pool = NULL;

	WRT_CHECK(WrbIoPoolCreate(&p, &pool) == STATUS_SUCCESS);
	return pool;
}

static WRB_IO_POOL *std_pool(void)
{
	return make_pool(CONTEXTS, SMALL_BYTES, SMALL_COUNT, LARGE_BYTES, LARGE_COUNT);
}

static ULONG free_contexts(WRB_IO_POOL *pool)
{
	WRB_IO_STATS st;

	WrbIoPoolGetStats(pool, &st);
	return st.Free;
}

static void expect_clean(WRB_IO_POOL *pool)
{
	WRB_IO_STATS st;

	WrbIoPoolGetStats(pool, &st);
	WRT_CHECK(st.Free == st.Contexts);
	WRT_CHECK(st.Bounce.SlotsInUse[1] == 0u && st.Bounce.SlotsInUse[2] == 0u);
	WRT_CHECK(st.Refused == 0u);
}

/* StartIo: acquire, arm, push. Returns the context (the engine will find it on the submit list), NULL when refused. */
static WRB_IO *startio(WRB_IO_POOL *pool, TSrb *s, WRB_IO_KIND kind, ULONGLONG off, ULONGLONG len, WRB_SRB_EXT *ext)
{
	WRB_IO *io = WrbIoAcquire(pool);

	if (io == NULL)
		return NULL;
	if (!WrbIoArm(io, s, s->buf, s->len, kind, off, len, ext))
		return NULL;
	WrbIoPush(io);
	return io;
}

/* The engine takes one context off the submit list and admits it. */
static WRB_IO *engine_take_one(WRB_IO_POOL *pool)
{
	WRB_IO *io = WrbIoTakeSubmitted(pool);

	WRT_CHECK(io == NULL || WrbIoNext(io) == NULL);
	return io;
}

/* The fake core: a READ is finished by writing the pattern into the request buffer. */
static void core_fill(WRB_IO *io, uint8_t pat)
{
	if (io->Req.buf != NULL)
		memset(io->Req.buf, pat, (size_t)io->Req.length);
}

/* ---- the allocator ----------------------------------------------------------------------------------------------------- */

static void test_bounce_classes_and_exhaustion(void)
{
	WRB_BOUNCE_PARAMS bp;
	WRB_BOUNCE *b = NULL;
	WRB_BOUNCE_STATS st;
	ULONG cl[8], ix[8], i, k;
	PUCHAR d[8];

	memset(&bp, 0, sizeof(bp));
	bp.SmallBytes = SMALL_BYTES;
	bp.SmallCount = SMALL_COUNT;
	bp.LargeBytes = LARGE_BYTES;
	bp.LargeCount = LARGE_COUNT;
	WRT_CHECK(WrbBounceCreate(&bp, &b) == STATUS_SUCCESS);
	WRT_CHECK(WrbBounceSlotBytes(b, 1) == SMALL_BYTES && WrbBounceSlotBytes(b, 2) == LARGE_BYTES && WrbBounceSlotBytes(b, 0) == 0u);
	WRT_CHECK(WrbBounceMaxBytes(b) == LARGE_BYTES);

	/* The class is chosen by length. */
	WRT_CHECK(WrbBounceAcquire(b, 1, &cl[0], &ix[0], &d[0]) == WRB_BOUNCE_OK && cl[0] == 1u);
	WRT_CHECK(WrbBounceAcquire(b, SMALL_BYTES, &cl[1], &ix[1], &d[1]) == WRB_BOUNCE_OK && cl[1] == 1u);
	WRT_CHECK(WrbBounceAcquire(b, SMALL_BYTES + 1u, &cl[2], &ix[2], &d[2]) == WRB_BOUNCE_OK && cl[2] == 2u);
	WRT_CHECK(WrbBounceAcquire(b, LARGE_BYTES, &cl[3], &ix[3], &d[3]) == WRB_BOUNCE_OK && cl[3] == 2u);
	/* Never fits / caller errors. */
	WRT_CHECK(WrbBounceAcquire(b, LARGE_BYTES + 1u, &cl[4], &ix[4], &d[4]) == WRB_BOUNCE_TOO_BIG && d[4] == NULL && cl[4] == 0u);
	WRT_CHECK(WrbBounceAcquire(b, 0, &cl[4], &ix[4], &d[4]) == WRB_BOUNCE_INVALID);
	WRT_CHECK(WrbBounceAcquire(b, 10, NULL, &ix[4], &d[4]) == WRB_BOUNCE_INVALID);
	/* The large class is full (2 of 2): back-pressure, and the small class does not lend a slot to a large request. */
	WRT_CHECK(WrbBounceAcquire(b, LARGE_BYTES, &cl[4], &ix[4], &d[4]) == WRB_BOUNCE_EMPTY && d[4] == NULL);
	WRT_CHECK(WrbBounceAcquire(b, SMALL_BYTES + 1u, &cl[4], &ix[4], &d[4]) == WRB_BOUNCE_EMPTY);
	/* Fill the small class, then one more small request is back-pressure while the large class is still full of its own. */
	WRT_CHECK(WrbBounceAcquire(b, 100, &cl[4], &ix[4], &d[4]) == WRB_BOUNCE_OK);
	WRT_CHECK(WrbBounceAcquire(b, 100, &cl[5], &ix[5], &d[5]) == WRB_BOUNCE_OK);
	WRT_CHECK(WrbBounceAcquire(b, 100, &cl[6], &ix[6], &d[6]) == WRB_BOUNCE_EMPTY);
	WrbBounceGetStats(b, &st);
	WRT_CHECK(st.SlotsInUse[1] == 4u && st.SlotsInUse[2] == 2u && st.HighWater[1] == 4u && st.HighWater[2] == 2u);
	WRT_CHECK(st.Empty == 3u && st.Acquired == 6u);

	/* Every slot is its own flat run: write a distinct pattern over the whole slot, then check none was overwritten. 64-byte aligned. */
	for (i = 0; i < 6; i++) {
		WRT_CHECK(((uintptr_t)d[i] & 63u) == 0u);
		memset(d[i], (int)(0x10u + i), WrbBounceSlotBytes(b, cl[i]));
	}
	for (i = 0; i < 6; i++)
		for (k = 0; k < WrbBounceSlotBytes(b, cl[i]); k++)
			if (d[i][k] != (uint8_t)(0x10u + i)) {
				WRT_CHECK(0 && "slots overlap");
				break;
			}

	/* Release: back-pressure ends. A double release and nonsense are refused and change nothing. */
	WRT_CHECK(WrbBounceRelease(b, cl[0], ix[0]));
	WRT_CHECK(!WrbBounceRelease(b, cl[0], ix[0]));
	WRT_CHECK(!WrbBounceRelease(b, 0, 0) && !WrbBounceRelease(b, 3, 0) && !WrbBounceRelease(b, 1, 99));
	WRT_CHECK(WrbBounceAcquire(b, 100, &cl[6], &ix[6], &d[6]) == WRB_BOUNCE_OK);
	WrbBounceGetStats(b, &st);
	WRT_CHECK(st.BadRelease == 4u && st.SlotsInUse[1] == 4u);

	/* Destroy refuses while anything is in use and frees nothing. */
	{
		long live = g_shim_live_blocks;

		WRT_CHECK(!WrbBounceDestroy(b));
		WRT_CHECK(g_shim_live_blocks == live);
	}
	for (i = 1; i < 7; i++)
		WRT_CHECK(WrbBounceRelease(b, cl[i], ix[i]));
	{
		unsigned long nz = g_shim_free_nonzero;

		WRT_CHECK(WrbBounceDestroy(b)); /* the slots still hold the patterns: destroy overwrites them before it frees */
		WRT_CHECK(g_shim_free_nonzero == nz);
	}
}

static void test_bounce_odd_sizes_and_absent_classes(void)
{
	WRB_BOUNCE_PARAMS bp;
	WRB_BOUNCE *b = NULL;
	ULONG cl[3], ix[3];
	PUCHAR d[3];

	/* A slot size that is not a multiple of 64: slots still do not overlap (the stride rounds up). */
	memset(&bp, 0, sizeof(bp));
	bp.SmallBytes = 1000;
	bp.SmallCount = 3;
	WRT_CHECK(WrbBounceCreate(&bp, &b) == STATUS_SUCCESS);
	WRT_CHECK(WrbBounceAcquire(b, 1000, &cl[0], &ix[0], &d[0]) == WRB_BOUNCE_OK);
	WRT_CHECK(WrbBounceAcquire(b, 1000, &cl[1], &ix[1], &d[1]) == WRB_BOUNCE_OK);
	WRT_CHECK(WrbBounceAcquire(b, 1000, &cl[2], &ix[2], &d[2]) == WRB_BOUNCE_OK);
	memset(d[0], 1, 1000);
	memset(d[1], 2, 1000);
	memset(d[2], 3, 1000);
	WRT_CHECK(d[0][999] == 1 && d[1][0] == 2 && d[1][999] == 2 && d[2][0] == 3);
	WRT_CHECK(((uintptr_t)d[1] & 63u) == 0u && ((uintptr_t)d[2] & 63u) == 0u);
	/* Only a small class: anything above it never fits. */
	WRT_CHECK(WrbBounceAcquire(b, 1001, &cl[0], &ix[0], &d[0]) == WRB_BOUNCE_TOO_BIG);
	WRT_CHECK(WrbBounceRelease(b, 1, 0) && WrbBounceRelease(b, 1, 1) && WrbBounceRelease(b, 1, 2));
	WRT_CHECK(WrbBounceDestroy(b));

	/* Only a large class: a small request takes one of its slots. */
	memset(&bp, 0, sizeof(bp));
	bp.LargeBytes = 8192;
	bp.LargeCount = 1;
	WRT_CHECK(WrbBounceCreate(&bp, &b) == STATUS_SUCCESS);
	WRT_CHECK(WrbBounceAcquire(b, 10, &cl[0], &ix[0], &d[0]) == WRB_BOUNCE_OK && cl[0] == 2u);
	WRT_CHECK(WrbBounceAcquire(b, 10, &cl[1], &ix[1], &d[1]) == WRB_BOUNCE_EMPTY);
	WRT_CHECK(WrbBounceRelease(b, cl[0], ix[0]) && WrbBounceDestroy(b));
}

static void test_bounce_params_and_alloc_failure(void)
{
	WRB_BOUNCE_PARAMS bp;
	WRB_BOUNCE *b = (WRB_BOUNCE *)1;
	unsigned long n;

	memset(&bp, 0, sizeof(bp));
	WRT_CHECK(WrbBounceCreate(&bp, &b) == STATUS_INVALID_PARAMETER && b == NULL); /* no slot at all */
	bp.SmallBytes = 100;
	WRT_CHECK(WrbBounceCreate(&bp, &b) == STATUS_INVALID_PARAMETER);              /* a size without a count */
	bp.SmallBytes = 0;
	bp.SmallCount = 5;
	WRT_CHECK(WrbBounceCreate(&bp, &b) == STATUS_INVALID_PARAMETER);              /* a count without a size */
	bp.SmallBytes = 4096;
	bp.LargeBytes = 2048;
	bp.LargeCount = 2;
	WRT_CHECK(WrbBounceCreate(&bp, &b) == STATUS_INVALID_PARAMETER);              /* large below small */
	bp.LargeBytes = 4096; /* equal is allowed (MaxTransfer = the 64 KiB small slot): the large class is just never used */
	WRT_CHECK(WrbBounceCreate(&bp, &b) == STATUS_SUCCESS);
	{
		ULONG c, x;
		PUCHAR d;

		WRT_CHECK(WrbBounceAcquire(b, 4096, &c, &x, &d) == WRB_BOUNCE_OK && c == 1u);
		WRT_CHECK(WrbBounceAcquire(b, 4097, &c, &x, &d) == WRB_BOUNCE_TOO_BIG);
		WRT_CHECK(WrbBounceAcquire(b, 100, &c, &x, &d) == WRB_BOUNCE_OK && c == 1u);
		WRT_CHECK(WrbBounceRelease(b, 1, 0) && WrbBounceRelease(b, 1, 1));
		WRT_CHECK(WrbBounceDestroy(b));
		b = NULL;
	}
	WRT_CHECK(WrbBounceCreate(NULL, &b) == STATUS_INVALID_PARAMETER);
	WRT_CHECK(WrbBounceCreate(&bp, NULL) == STATUS_INVALID_PARAMETER);
	g_shim_fail_at = 0;
	/* an allocation that fails at any step of create leaves nothing behind */
	memset(&bp, 0, sizeof(bp));
	bp.SmallBytes = 4096;
	bp.SmallCount = 4;
	bp.LargeBytes = 8192;
	bp.LargeCount = 2;
	for (n = 1; n <= 3; n++) {
		g_shim_calls = 0;
		g_shim_fail_at = n;
		b = (WRB_BOUNCE *)1;
		WRT_CHECK(WrbBounceCreate(&bp, &b) == STATUS_INSUFFICIENT_RESOURCES && b == NULL);
		WRT_CHECK(g_shim_live_blocks == 0);
	}
	g_shim_fail_at = 0;
	g_shim_calls = 0;
	WRT_CHECK(WrbBounceCreate(&bp, &b) == STATUS_SUCCESS);
	WRT_CHECK(WrbBounceDestroy(b));
	WRT_CHECK(g_shim_live_blocks == 0);
}

/* ---- the state machine ------------------------------------------------------------------------------------------------- */

static void test_read_lifecycle(void)
{
	WRB_IO_POOL *pool = std_pool();
	uint8_t sbuf[4096];
	TSrb s;
	WRB_SRB_EXT ext, old;
	WRB_IO *io, *got;
	WRB_IO_STATS st;
	ULONG gen;
	unsigned long allocs;

	memset(sbuf, 0xee, sizeof(sbuf));
	srb_init(&s, 1, sbuf, sizeof(sbuf));
	allocs = g_shim_allocs;
	io = startio(pool, &s, WRB_IOK_READ, 8192, 4096, &ext);
	WRT_CHECK(io != NULL);
	WRT_CHECK(ext.Io == io && ext.Generation == io->Generation);
	WRT_CHECK(io->State == WRB_IO_QUEUED && io->Srb == &s && io->QueuedAt == g_shim_now);
	WRT_CHECK(free_contexts(pool) == CONTEXTS - 1u);
	WRT_CHECK(WrbIoFromExt(pool, &ext) == io);

	got = engine_take_one(pool);
	WRT_CHECK(got == io);
	WRT_CHECK(WrbIoAdmit(io, 45000) == WRB_ADMIT_OK);
	WRT_CHECK(io->State == WRB_IO_SUBMITTED && io->Bounce != NULL && io->BounceClass == 1u);
	WRT_CHECK(io->Req.kind == WR_IO_READ && io->Req.offset == 8192u && io->Req.length == 4096u && io->Req.buf == io->Bounce &&
		  io->Req.user == io && io->Req.timeout_ms == 45000u && io->Req.status == 0);
	WRT_CHECK(!WrbIoMarkInCore(io) && io->InCore);

	core_fill(io, 0x5a); /* the core delivers the data into the bounce buffer */
	WRT_CHECK(s.fills == 0 && s.notifies == 0 && sbuf[0] == 0xee); /* nothing reaches the SRB before the completion */
	gen = io->Generation;
	old = ext;
	WRT_CHECK(WrbIoComplete(io, &R_OK) == WRB_COMPLETE_DONE);
	WRT_CHECK(s.fills == 1 && s.notifies == 1 && s.srb_status == SRB_STATUS_SUCCESS && s.transferred == 4096u);
	WRT_CHECK(sbuf[0] == 0x5a && sbuf[4095] == 0x5a);
	WRT_CHECK(io->State == WRB_IO_FREE && io->Srb == NULL && io->Bounce == NULL && !io->InCore && io->Generation == gen + 1u);
	WRT_CHECK(free_contexts(pool) == CONTEXTS);

	/* The old SRB extension is stale now: detected, not followed. A pointer that is no context of ours is refused. */
	WRT_CHECK(WrbIoFromExt(pool, &old) == NULL);
	old.Io = (WRB_IO *)((char *)io + 1);
	WRT_CHECK(WrbIoFromExt(pool, &old) == NULL);
	old.Io = (WRB_IO *)&s;
	WRT_CHECK(WrbIoFromExt(pool, &old) == NULL);
	old.Io = NULL;
	WRT_CHECK(WrbIoFromExt(pool, &old) == NULL);
	WrbIoPoolGetStats(pool, &st);
	WRT_CHECK(st.Refused == 4u && st.Completed == 1u && st.Acquired == 1u);
	WRT_CHECK(g_shim_allocs == allocs); /* the whole round trip allocated nothing */

	WRT_CHECK(g_bad_fill_lock == 0 && g_bad_notify_lock == 0 && g_fill_after_notify == 0);
	WRT_CHECK(WrbIoPoolDestroy(pool));
}

static void test_write_lifecycle(void)
{
	WRB_IO_POOL *pool = std_pool();
	uint8_t sbuf[6000];
	TSrb s;
	WRB_SRB_EXT ext;
	WRB_IO *io;
	size_t i;

	for (i = 0; i < sizeof(sbuf); i++)
		sbuf[i] = (uint8_t)(i * 7u + 3u);
	srb_init(&s, 2, sbuf, sizeof(sbuf));
	io = startio(pool, &s, WRB_IOK_WRITE, 512, 6000, &ext);
	WRT_CHECK(io != NULL && engine_take_one(pool) == io);
	WRT_CHECK(WrbIoAdmit(io, 1000) == WRB_ADMIT_OK && io->BounceClass == 2u); /* 6000 > 4096: a large slot */
	WRT_CHECK(io->Req.kind == WR_IO_WRITE && memcmp(io->Bounce, sbuf, 6000) == 0);
	sbuf[0] ^= 0xffu; /* the copy is a copy: a later change of the SRB buffer does not reach the request */
	WRT_CHECK(io->Bounce[0] != sbuf[0]);
	WRT_CHECK(!WrbIoMarkInCore(io));
	WRT_CHECK(WrbIoComplete(io, &R_OK) == WRB_COMPLETE_DONE);
	WRT_CHECK(s.notifies == 1 && s.srb_status == SRB_STATUS_SUCCESS && s.transferred == 6000u);
	expect_clean(pool);
	WRT_CHECK(WrbIoPoolDestroy(pool));
}

static void test_failed_read_copies_nothing(void)
{
	WRB_IO_POOL *pool = std_pool();
	uint8_t sbuf[4096], ref[4096];
	TSrb s;
	WRB_SRB_EXT ext;
	WRB_IO *io;

	memset(sbuf, 0xee, sizeof(sbuf));
	memset(ref, 0xee, sizeof(ref));
	srb_init(&s, 3, sbuf, sizeof(sbuf));
	io = startio(pool, &s, WRB_IOK_READ, 0, 4096, &ext);
	WRT_CHECK(io != NULL && engine_take_one(pool) == io && WrbIoAdmit(io, 10) == WRB_ADMIT_OK && !WrbIoMarkInCore(io));
	core_fill(io, 0xaa); /* "unspecified bytes" of a failed read: stale data */
	WRT_CHECK(WrbIoComplete(io, &R_MEDIUM) == WRB_COMPLETE_DONE);
	WRT_CHECK(memcmp(sbuf, ref, sizeof(sbuf)) == 0); /* nothing was copied out */
	WRT_CHECK(s.transferred == 0u && s.srb_status == SRB_STATUS_ERROR && s.scsi_status == SCSISTAT_CHECK_CONDITION && s.key == 3 &&
		  s.asc == 0x11);
	/* Success without a data buffer ever having been attached is not success: a READ cannot complete OK from QUEUED. */
	srb_init(&s, 4, sbuf, sizeof(sbuf));
	io = startio(pool, &s, WRB_IOK_READ, 0, 4096, &ext);
	WRT_CHECK(io != NULL && engine_take_one(pool) == io);
	WRT_CHECK(WrbIoComplete(io, &R_OK) == WRB_COMPLETE_DONE);
	WRT_CHECK(s.srb_status == SRB_STATUS_ERROR && s.transferred == 0u && memcmp(sbuf, ref, sizeof(sbuf)) == 0);
	expect_clean(pool);
	WRT_CHECK(WrbIoPoolDestroy(pool));
}

static void test_no_data_kinds(void)
{
	WRB_IO_POOL *pool = std_pool();
	TSrb s[3];
	WRB_SRB_EXT ext;
	WRB_IO *io;
	const WRB_IO_KIND k[3] = {WRB_IOK_FLUSH, WRB_IOK_UNMAP, WRB_IOK_WRITE_SAME};
	const wr_io_kind want[3] = {WR_IO_FLUSH, WR_IO_DISCARD, WR_IO_WRITE_ZEROES};
	WRB_IO_STATS st;
	int i;

	for (i = 0; i < 3; i++) {
		srb_init(&s[i], 10 + i, NULL, 0);
		/* UNMAP and WRITE SAME are not bounded by the bounce size: a range of 1 TiB is fine */
		io = startio(pool, &s[i], k[i], 4096, (k[i] == WRB_IOK_FLUSH) ? 0 : (1ull << 40), &ext);
		WRT_CHECK(io != NULL && engine_take_one(pool) == io);
		WRT_CHECK(WrbIoAdmit(io, 500) == WRB_ADMIT_OK && io->Bounce == NULL && io->BounceClass == 0u);
		WRT_CHECK(io->Req.kind == want[i] && io->Req.buf == NULL && io->Req.user == io);
		if (k[i] == WRB_IOK_FLUSH) {
			WRT_CHECK(io->Req.offset == 0u && io->Req.length == 0u);
		} else {
			WRT_CHECK(io->Req.offset == 4096u && io->Req.length == (1ull << 40));
		}
		WRT_CHECK(!WrbIoMarkInCore(io) && WrbIoComplete(io, &R_OK) == WRB_COMPLETE_DONE);
		WRT_CHECK(s[i].notifies == 1 && s[i].transferred == 0u && s[i].srb_status == SRB_STATUS_SUCCESS);
	}
	WrbIoPoolGetStats(pool, &st);
	WRT_CHECK(st.Bounce.Acquired == 0u); /* no bounce slot was taken for any of them */
	expect_clean(pool);
	WRT_CHECK(WrbIoPoolDestroy(pool));
}

static void test_abort_queued(void)
{
	WRB_IO_POOL *pool = std_pool();
	uint8_t *sbuf = (uint8_t *)malloc(4096);
	TSrb s, other;
	WRB_SRB_EXT ext;
	WRB_IO *io, *got;
	WRB_BOUNCE_STATS bs;
	WRB_IO_STATS st;
	LONG epoch = WrbIoOrphanEpoch(pool);

	memset(sbuf, 1, 4096);
	srb_init(&s, 5, sbuf, 4096);
	srb_init(&other, 6, NULL, 0);
	io = startio(pool, &s, WRB_IOK_WRITE, 0, 4096, &ext);
	WRT_CHECK(io != NULL);
	WRT_CHECK(!WrbIoAbortSrb(pool, &other, &R_ABORTED)); /* not ours */
	WRT_CHECK(!WrbIoAbortSrb(pool, NULL, &R_ABORTED));
	WRT_CHECK(WrbIoAbortSrb(pool, &s, &R_ABORTED));
	WRT_CHECK(s.fills == 1 && s.notifies == 1 && s.srb_status == SRB_STATUS_ABORTED && io->State == WRB_IO_ORPHAN && io->Srb == NULL);
	WRT_CHECK(WrbIoOrphanEpoch(pool) == epoch + 1);
	WRT_CHECK(!WrbIoAbortSrb(pool, &s, &R_ABORTED)); /* a second abort of the same SRB: nothing to do, nothing completed twice */
	WRT_CHECK(s.fills == 1 && s.notifies == 1);
	free(sbuf); /* storport recycled the SRB and its buffer: the pool must never look at them again (AddressSanitizer checks) */
	got = engine_take_one(pool);
	WRT_CHECK(got == io);
	WRT_CHECK(WrbIoAdmit(io, 100) == WRB_ADMIT_DEAD); /* no bounce slot was taken for a dead request, no copy from the freed buffer */
	WrbBounceGetStats(pool->Bounce, &bs);
	WRT_CHECK(bs.Acquired == 0u);
	WrbIoPoolGetStats(pool, &st);
	WRT_CHECK(st.Orphaned == 1u);
	expect_clean(pool);
	WRT_CHECK(WrbIoPoolDestroy(pool));
}

static void test_abort_submitted_in_core(void)
{
	WRB_IO_POOL *pool = std_pool();
	uint8_t *sbuf = (uint8_t *)malloc(4096);
	TSrb s;
	WRB_SRB_EXT ext;
	WRB_IO *io, *c;
	ULONG cur;
	WRB_IO_STATS st;

	memset(sbuf, 2, 4096);
	srb_init(&s, 7, sbuf, 4096);
	io = startio(pool, &s, WRB_IOK_READ, 0, 4096, &ext);
	WRT_CHECK(io != NULL && engine_take_one(pool) == io && WrbIoAdmit(io, 100) == WRB_ADMIT_OK && !WrbIoMarkInCore(io));
	cur = 0;
	WRT_CHECK(WrbIoNextToCancel(pool, &cur) == NULL); /* live: nothing to cancel */

	WRT_CHECK(WrbIoAbortSrb(pool, &s, &R_ABORTED));
	WRT_CHECK(s.fills == 1 && s.notifies == 1 && io->State == WRB_IO_ORPHAN && io->InCore && io->Bounce != NULL);
	WrbIoPoolGetStats(pool, &st);
	WRT_CHECK(st.Bounce.SlotsInUse[1] == 1u && st.Free == CONTEXTS - 1u); /* the buffer is still the core's: held */
	free(sbuf);

	cur = 0;
	c = WrbIoNextToCancel(pool, &cur);
	WRT_CHECK(c == io);
	c->CancelSent = TRUE; /* the engine called wr_image_cancel */
	cur = 0;
	WRT_CHECK(WrbIoNextToCancel(pool, &cur) == NULL); /* once only */

	/* The core returns it (cancelled): completing it touches no SRB (freed) and gives everything back. */
	WRT_CHECK(WrbIoComplete(io, &R_ABORTED) == WRB_COMPLETE_ORPHAN);
	WRT_CHECK(s.fills == 1 && s.notifies == 1);
	WRT_CHECK(WrbIoComplete(io, &R_ABORTED) == WRB_COMPLETE_REFUSED); /* and a second completion of the same life is refused */
	WrbIoPoolGetStats(pool, &st);
	WRT_CHECK(st.Refused == 1u && st.Free == CONTEXTS && st.Bounce.SlotsInUse[1] == 0u);
	WRT_CHECK(g_bad_fill_lock == 0 && g_bad_notify_lock == 0 && g_fill_after_notify == 0);
	WRT_CHECK(WrbIoPoolDestroy(pool));
}

static void test_mark_in_core_window(void)
{
	WRB_IO_POOL *pool = std_pool();
	uint8_t sbuf[4096];
	TSrb s;
	WRB_SRB_EXT ext;
	WRB_IO *io;
	ULONG cur = 0;

	srb_init(&s, 8, sbuf, sizeof(sbuf));
	io = startio(pool, &s, WRB_IOK_READ, 0, 4096, &ext);
	WRT_CHECK(io != NULL && engine_take_one(pool) == io && WrbIoAdmit(io, 100) == WRB_ADMIT_OK);
	/* An abort lands between Admit and wr_image_submit: the engine submits anyway (it cannot know) and learns it from MarkInCore. */
	WRT_CHECK(WrbIoAbortSrb(pool, &s, &R_ABORTED));
	WRT_CHECK(WrbIoMarkInCore(io)); /* orphaned in the window: cancel now */
	WRT_CHECK(WrbIoNextToCancel(pool, &cur) == io);
	io->CancelSent = TRUE;
	WRT_CHECK(WrbIoComplete(io, &R_ABORTED) == WRB_COMPLETE_ORPHAN);
	/* And when wr_image_submit itself refused it (never in the core): Complete on the ORPHAN releases it without a pull. */
	srb_init(&s, 9, sbuf, sizeof(sbuf));
	io = startio(pool, &s, WRB_IOK_READ, 0, 4096, &ext);
	WRT_CHECK(io != NULL && engine_take_one(pool) == io && WrbIoAdmit(io, 100) == WRB_ADMIT_OK);
	WRT_CHECK(WrbIoAbortSrb(pool, &s, &R_ABORTED));
	WRT_CHECK(WrbIoComplete(io, &R_ABORTED) == WRB_COMPLETE_ORPHAN);
	expect_clean(pool);
	WRT_CHECK(WrbIoPoolDestroy(pool));
}

static void test_exactly_once_both_orders(void)
{
	WRB_IO_POOL *pool = std_pool();
	uint8_t sbuf[4096];
	TSrb a, b;
	WRB_SRB_EXT ext;
	WRB_IO *io, *io2;

	/* complete first, then an abort for the same SRB: the abort finds nothing (the context is FREE, and its address may be reused) */
	srb_init(&a, 20, sbuf, sizeof(sbuf));
	io = startio(pool, &a, WRB_IOK_READ, 0, 4096, &ext);
	WRT_CHECK(io != NULL && engine_take_one(pool) == io && WrbIoAdmit(io, 1) == WRB_ADMIT_OK && !WrbIoMarkInCore(io));
	WRT_CHECK(WrbIoComplete(io, &R_OK) == WRB_COMPLETE_DONE);
	WRT_CHECK(!WrbIoAbortSrb(pool, &a, &R_ABORTED) && !WrbIoOrphan(io, &R_ABORTED));
	WRT_CHECK(a.fills == 1 && a.notifies == 1);
	/* The same context is handed out again for another SRB: an abort aimed at the old SRB pointer does not hit the new request. */
	srb_init(&b, 21, sbuf, sizeof(sbuf));
	io2 = startio(pool, &b, WRB_IOK_READ, 0, 4096, &ext);
	WRT_CHECK(io2 != NULL);
	WRT_CHECK(!WrbIoAbortSrb(pool, &a, &R_ABORTED) && b.fills == 0);
	WRT_CHECK(WrbIoAbortSrb(pool, &b, &R_ABORTED) && b.fills == 1);
	WRT_CHECK(engine_take_one(pool) == io2 && WrbIoAdmit(io2, 1) == WRB_ADMIT_DEAD);
	/* abort first, then the engine completes: one completion in total */
	srb_init(&a, 22, sbuf, sizeof(sbuf));
	io = startio(pool, &a, WRB_IOK_READ, 0, 4096, &ext);
	WRT_CHECK(io != NULL && engine_take_one(pool) == io && WrbIoAdmit(io, 1) == WRB_ADMIT_OK && !WrbIoMarkInCore(io));
	WRT_CHECK(WrbIoOrphan(io, &R_RESET));
	WRT_CHECK(!WrbIoOrphan(io, &R_RESET)); /* an ORPHAN is not orphaned again */
	WRT_CHECK(WrbIoComplete(io, &R_OK) == WRB_COMPLETE_ORPHAN);
	WRT_CHECK(a.fills == 1 && a.notifies == 1 && a.srb_status == SRB_STATUS_BUS_RESET);
	expect_clean(pool);
	WRT_CHECK(WrbIoPoolDestroy(pool));
}

static void test_orphan_all_and_reap(void)
{
	WRB_IO_POOL *pool = std_pool();
	uint8_t sbuf[6][4096];
	TSrb s[6];
	WRB_SRB_EXT ext;
	WRB_IO *io[6];
	LONG epoch = WrbIoOrphanEpoch(pool);
	int i;

	/* 2 queued (never taken by the engine), 2 submitted and in the core, 1 submitted but not in the core yet; 3 contexts stay free. */
	for (i = 0; i < 6; i++)
		srb_init(&s[i], 30 + i, sbuf[i], 4096);
	for (i = 0; i < 5; i++) {
		io[i] = startio(pool, &s[i], (i & 1) ? WRB_IOK_READ : WRB_IOK_WRITE, 0, 4096, &ext);
		WRT_CHECK(io[i] != NULL);
	}
	WRT_CHECK(WrbIoTakeSubmitted(pool) == io[0]); /* all five, oldest first */
	for (i = 0; i < 5; i++)
		WrbIoSetNext(io[i], NULL);
	for (i = 2; i < 5; i++)
		WRT_CHECK(WrbIoAdmit(io[i], 1) == WRB_ADMIT_OK);
	WRT_CHECK(!WrbIoMarkInCore(io[2]) && !WrbIoMarkInCore(io[3])); /* io[4]: submitted, not marked yet */

	WRT_CHECK(WrbIoOrphanAll(pool, &R_RESET) == 5u);
	WRT_CHECK(WrbIoOrphanEpoch(pool) == epoch + 5);
	for (i = 0; i < 5; i++)
		WRT_CHECK(s[i].fills == 1 && s[i].notifies == 1 && s[i].srb_status == SRB_STATUS_BUS_RESET && io[i]->State == WRB_IO_ORPHAN);
	WRT_CHECK(WrbIoOrphanAll(pool, &R_RESET) == 0u); /* nothing left to complete: no SRB twice */
	WRT_CHECK(g_bad_fill_lock == 0 && g_bad_notify_lock == 0);

	/* The engine's cancel scan finds exactly the two that are in the core. */
	{
		ULONG cur = 0;
		WRB_IO *a = WrbIoNextToCancel(pool, &cur);
		WRB_IO *b = WrbIoNextToCancel(pool, &cur);

		WRT_CHECK(a == io[2] && b == io[3] && WrbIoNextToCancel(pool, &cur) == NULL);
	}
	/* Reap without the core's say-so frees the ones the core never knew (io[0], io[1], io[4]); the other two wait for the core. */
	WRT_CHECK(WrbIoReap(pool, FALSE) == 3u);
	WRT_CHECK(free_contexts(pool) == CONTEXTS - 2u);
	WRT_CHECK(!WrbIoPoolDestroy(pool)); /* refused: two contexts (and two bounce slots) are still the core's */
	WRT_CHECK(WrbIoComplete(io[2], &R_ABORTED) == WRB_COMPLETE_ORPHAN);
	WRT_CHECK(WrbIoReap(pool, FALSE) == 0u);
	WRT_CHECK(WrbIoReap(pool, TRUE) == 1u); /* the image was abandoned: the core no longer references anything */
	expect_clean(pool);
	WRT_CHECK(WrbIoPoolDestroy(pool));
}

/* Reap and the submit list: a context that is ORPHAN while it is still on the submit list is on exactly one list. */
static void test_reap_submit_list(void)
{
	WRB_IO_POOL *pool = std_pool();
	uint8_t sbuf[2][4096];
	TSrb s[2];
	WRB_SRB_EXT ext;
	WRB_IO *io[2];
	WRB_IO *seen[CONTEXTS];
	ULONG i;
	ULONG j;

	for (i = 0; i < 2; i++) {
		srb_init(&s[i], 80 + (int)i, sbuf[i], 4096);
		io[i] = startio(pool, &s[i], WRB_IOK_READ, 0, 4096, &ext);
		WRT_CHECK(io[i] != NULL);
	}
	WRT_CHECK(WrbIoOrphanAll(pool, &R_RESET) == 2u);
	/* Both are on the submit list, orphaned, not taken: the ordinary Reap leaves them to the engine. */
	WRT_CHECK(WrbIoReap(pool, FALSE) == 0u);
	WRT_CHECK(free_contexts(pool) == CONTEXTS - 2u);
	/* The destroy-path Reap empties the submit list first and takes them back; every context is on the free list exactly once afterwards. */
	WRT_CHECK(WrbIoReap(pool, TRUE) == 2u);
	WRT_CHECK(free_contexts(pool) == CONTEXTS);
	WRT_CHECK(WrbIoTakeSubmitted(pool) == NULL);
	for (i = 0; i < CONTEXTS; i++) {
		seen[i] = WrbIoAcquire(pool);
		WRT_CHECK(seen[i] != NULL);
		for (j = 0; j < i; j++)
			WRT_CHECK(seen[j] != seen[i]); /* no context twice */
	}
	WRT_CHECK(WrbIoAcquire(pool) == NULL);
	for (i = 0; i < CONTEXTS; i++)
		WRT_CHECK(!WrbIoArm(seen[i], &s[0], sbuf[0], 4096, WRB_IOK_READ, 0, 0, &ext)); /* gives each back */
	WRT_CHECK(free_contexts(pool) == CONTEXTS);
	WRT_CHECK(WrbIoPoolDestroy(pool));
}

static void test_backpressure(void)
{
	WRB_IO_POOL *pool = std_pool();
	uint8_t big[3][10000];
	uint8_t small[5][4096];
	TSrb sb[3], ss[5];
	WRB_SRB_EXT ext;
	WRB_IO *l[3], *sm[5];
	WRB_IO_STATS st;
	int i;

	for (i = 0; i < 3; i++) {
		srb_init(&sb[i], 40 + i, big[i], sizeof(big[i]));
		l[i] = startio(pool, &sb[i], WRB_IOK_WRITE, 0, 10000, &ext);
		WRT_CHECK(l[i] != NULL);
	}
	WRT_CHECK(WrbIoTakeSubmitted(pool) == l[0]); /* the three of them, oldest first */
	for (i = 0; i < 3; i++)
		WrbIoSetNext(l[i], NULL);
	WRT_CHECK(WrbIoAdmit(l[0], 9) == WRB_ADMIT_OK && WrbIoAdmit(l[1], 9) == WRB_ADMIT_OK);
	/* The third large request finds the large class full (2 of 2): back-pressure, not failure. It stays QUEUED, its SRB untouched. */
	WRT_CHECK(WrbIoAdmit(l[2], 9) == WRB_ADMIT_BACKPRESSURE);
	WRT_CHECK(WrbIoAdmit(l[2], 9) == WRB_ADMIT_BACKPRESSURE);
	WRT_CHECK(l[2]->State == WRB_IO_QUEUED && l[2]->Bounce == NULL && sb[2].fills == 0 && sb[2].notifies == 0);
	WrbIoPoolGetStats(pool, &st);
	WRT_CHECK(st.BounceBackpressure == 2u && st.Bounce.Empty == 2u);
	/* The small class is independent: it still has its four slots; the fifth small request waits, a large slot is not lent. */
	for (i = 0; i < 5; i++) {
		srb_init(&ss[i], 50 + i, small[i], sizeof(small[i]));
		sm[i] = startio(pool, &ss[i], WRB_IOK_READ, 0, 4096, &ext);
		WRT_CHECK(sm[i] != NULL);
	}
	(void)WrbIoTakeSubmitted(pool);
	for (i = 0; i < 5; i++)
		WrbIoSetNext(sm[i], NULL);
	for (i = 0; i < 4; i++)
		WRT_CHECK(WrbIoAdmit(sm[i], 9) == WRB_ADMIT_OK);
	WRT_CHECK(WrbIoAdmit(sm[4], 9) == WRB_ADMIT_BACKPRESSURE);
	/* A completion gives a slot back: the waiting ones go through. Nobody was failed on the way. */
	WRT_CHECK(!WrbIoMarkInCore(l[0]) && WrbIoComplete(l[0], &R_OK) == WRB_COMPLETE_DONE);
	WRT_CHECK(WrbIoAdmit(l[2], 9) == WRB_ADMIT_OK);
	WRT_CHECK(!WrbIoMarkInCore(sm[0]) && WrbIoComplete(sm[0], &R_OK) == WRB_COMPLETE_DONE);
	WRT_CHECK(WrbIoAdmit(sm[4], 9) == WRB_ADMIT_OK);
	for (i = 0; i < 3; i++)
		if (i != 0)
			WRT_CHECK(!WrbIoMarkInCore(l[i]) && WrbIoComplete(l[i], &R_OK) == WRB_COMPLETE_DONE);
	for (i = 1; i < 5; i++)
		WRT_CHECK(!WrbIoMarkInCore(sm[i]) && WrbIoComplete(sm[i], &R_OK) == WRB_COMPLETE_DONE);
	for (i = 0; i < 3; i++)
		WRT_CHECK(sb[i].notifies == 1 && sb[i].srb_status == SRB_STATUS_SUCCESS);
	for (i = 0; i < 5; i++)
		WRT_CHECK(ss[i].notifies == 1 && ss[i].srb_status == SRB_STATUS_SUCCESS);
	expect_clean(pool);
	WRT_CHECK(WrbIoPoolDestroy(pool));
}

static void test_pool_exhaustion_and_arm_validation(void)
{
	WRB_IO_POOL *pool = std_pool();
	WRB_IO *io[CONTEXTS + 1];
	uint8_t sbuf[8192];
	TSrb s;
	WRB_SRB_EXT ext;
	WRB_IO_STATS st;
	ULONG i;

	/* An empty pool answers NULL (the SRB is answered BUSY), and a returned context makes it work again. */
	for (i = 0; i < CONTEXTS; i++) {
		io[i] = WrbIoAcquire(pool);
		WRT_CHECK(io[i] != NULL && io[i]->State == WRB_IO_FREE);
	}
	WRT_CHECK(WrbIoAcquire(pool) == NULL && WrbIoAcquire(pool) == NULL);
	WrbIoPoolGetStats(pool, &st);
	WRT_CHECK(st.PoolEmpty == 2u && st.Free == 0u);
	srb_init(&s, 60, sbuf, sizeof(sbuf));
	/* Arm refuses what cannot be served, and returns the context to the pool each time. */
	WRT_CHECK(!WrbIoArm(io[0], &s, sbuf, sizeof(sbuf), WRB_IOK_READ, 0, 0, &ext) && ext.Io == NULL);       /* zero length */
	WRT_CHECK(!WrbIoArm(io[1], &s, sbuf, sizeof(sbuf), WRB_IOK_READ, 0, LARGE_BYTES + 1u, &ext));           /* above every bounce slot */
	WRT_CHECK(!WrbIoArm(io[2], &s, NULL, 0, WRB_IOK_WRITE, 0, 512, &ext));                                  /* no mapped SRB buffer (P3) */
	WRT_CHECK(!WrbIoArm(io[3], &s, sbuf, 100, WRB_IOK_WRITE, 0, 512, &ext));                                /* SRB buffer shorter than the request */
	WRT_CHECK(!WrbIoArm(io[4], &s, sbuf, sizeof(sbuf), WRB_IOK_NONE, 0, 512, &ext));
	WRT_CHECK(!WrbIoArm(io[5], &s, sbuf, sizeof(sbuf), (WRB_IO_KIND)99, 0, 512, &ext));
	WRT_CHECK(!WrbIoArm(io[6], NULL, sbuf, sizeof(sbuf), WRB_IOK_READ, 0, 512, &ext));
	WRT_CHECK(free_contexts(pool) == 7u);
	/* Arm of a context that is not FREE (here: already armed) is refused and the context is NOT returned (it is not ours). */
	WRT_CHECK(WrbIoArm(io[7], &s, sbuf, sizeof(sbuf), WRB_IOK_READ, 0, 512, &ext));
	WRT_CHECK(!WrbIoArm(io[7], &s, sbuf, sizeof(sbuf), WRB_IOK_READ, 0, 512, &ext));
	WRT_CHECK(free_contexts(pool) == 7u && io[7]->State == WRB_IO_QUEUED);
	WRT_CHECK(WrbIoAbortSrb(pool, &s, &R_ABORTED) && io[7]->State == WRB_IO_ORPHAN);
	/* Admit of a context nobody queued (FREE) or already admitted is a caller bug: BAD, nothing done. */
	io[0] = WrbIoAcquire(pool);
	WRT_CHECK(io[0] != NULL && WrbIoAdmit(io[0], 1) == WRB_ADMIT_BAD);
	/* The orphaned one was Armed and not pushed yet: Reap leaves it alone (the StartIo thread may still push it: one list entry on the free
	 * list and the submit list at once would corrupt both). Once it is pushed and taken, the engine finds it dead and recycles it. */
	WRT_CHECK(WrbIoReap(pool, FALSE) == 0u && io[7]->State == WRB_IO_ORPHAN);
	WrbIoPush(io[7]);
	WRT_CHECK(WrbIoReap(pool, FALSE) == 0u); /* on the submit list: still not Taken */
	WRT_CHECK(WrbIoTakeSubmitted(pool) == io[7]);
	WrbIoSetNext(io[7], NULL);
	WRT_CHECK(WrbIoAdmit(io[7], 1) == WRB_ADMIT_DEAD);
	WrbIoPoolGetStats(pool, &st);
	WRT_CHECK(st.Refused >= 2u);
	/* Give back what was only acquired. */
	WRT_CHECK(!WrbIoArm(io[0], &s, sbuf, sizeof(sbuf), WRB_IOK_READ, 0, 0, &ext));
	WRT_CHECK(free_contexts(pool) == CONTEXTS);
	WRT_CHECK(WrbIoPoolDestroy(pool));
}

static void test_unqueue(void)
{
	WRB_IO_POOL *pool = std_pool();
	uint8_t sbuf[4096];
	TSrb s;
	WRB_SRB_EXT ext;
	WRB_IO *io;

	/* The engine refused the context (it is stopping) before it was pushed: the SRB is still ours. */
	srb_init(&s, 70, sbuf, sizeof(sbuf));
	io = WrbIoAcquire(pool);
	WRT_CHECK(io != NULL && WrbIoArm(io, &s, sbuf, sizeof(sbuf), WRB_IOK_READ, 0, 4096, &ext));
	WRT_CHECK(WrbIoUnqueue(io));
	WRT_CHECK(s.fills == 0 && s.notifies == 0 && free_contexts(pool) == CONTEXTS);
	/* A reset got there first: it completed the SRB already, the caller must not. */
	srb_init(&s, 71, sbuf, sizeof(sbuf));
	io = WrbIoAcquire(pool);
	WRT_CHECK(io != NULL && WrbIoArm(io, &s, sbuf, sizeof(sbuf), WRB_IOK_READ, 0, 4096, &ext));
	WRT_CHECK(WrbIoOrphanAll(pool, &R_RESET) == 1u);
	WRT_CHECK(!WrbIoUnqueue(io));
	WRT_CHECK(s.fills == 1 && s.notifies == 1 && free_contexts(pool) == CONTEXTS);
	/* Pushed after the orphaning (the StartIo thread did not know): the engine finds a dead context and recycles it. */
	srb_init(&s, 72, sbuf, sizeof(sbuf));
	io = WrbIoAcquire(pool);
	WRT_CHECK(io != NULL && WrbIoArm(io, &s, sbuf, sizeof(sbuf), WRB_IOK_READ, 0, 4096, &ext));
	WRT_CHECK(WrbIoOrphanAll(pool, &R_RESET) == 1u);
	WrbIoPush(io);
	WRT_CHECK(engine_take_one(pool) == io && WrbIoAdmit(io, 1) == WRB_ADMIT_DEAD);
	WRT_CHECK(s.fills == 1 && s.notifies == 1);
	expect_clean(pool);
	WRT_CHECK(WrbIoPoolDestroy(pool));
}

static void test_fifo_and_requeue(void)
{
	WRB_IO_POOL *pool = std_pool();
	uint8_t sbuf[CONTEXTS][512];
	TSrb s[CONTEXTS];
	WRB_SRB_EXT ext;
	WRB_IO *io[CONTEXTS], *c;
	ULONG i;

	for (i = 0; i < 5; i++) {
		srb_init(&s[i], 80 + (int)i, sbuf[i], 512);
		io[i] = startio(pool, &s[i], WRB_IOK_READ, i * 512u, 512, &ext);
		WRT_CHECK(io[i] != NULL);
	}
	c = WrbIoTakeSubmitted(pool);
	for (i = 0; i < 5; i++) {
		WRT_CHECK(c == io[i]);
		c = WrbIoNext(c);
	}
	WRT_CHECK(c == NULL && WrbIoTakeSubmitted(pool) == NULL);
	/* wr_image_submit said WR_E_BUSY: the engine keeps the SUBMITTED context and rebuilds the request before it tries again. */
	for (i = 0; i < 5; i++)
		WrbIoSetNext(io[i], NULL);
	WRT_CHECK(WrbIoAdmit(io[0], 100) == WRB_ADMIT_OK);
	io[0]->Req.priv[3] = 0xdeadbeef; /* what a refused submit might have scribbled */
	io[0]->Req.status = -5;
	WrbIoPrepareReq(io[0], 200);
	WRT_CHECK(io[0]->Req.priv[3] == 0u && io[0]->Req.status == 0 && io[0]->Req.timeout_ms == 200u && io[0]->Req.length == 512u &&
		  io[0]->Req.buf == io[0]->Bounce && io[0]->State == WRB_IO_SUBMITTED);
	/* Admit of an already admitted context: refused, not a second bounce slot. */
	{
		WRB_IO_STATS st;

		WRT_CHECK(WrbIoAdmit(io[0], 100) == WRB_ADMIT_BAD);
		WrbIoPoolGetStats(pool, &st);
		WRT_CHECK(st.Bounce.SlotsInUse[1] == 1u);
	}
	WRT_CHECK(WrbIoOrphanAll(pool, &R_RESET) == 5u);
	WRT_CHECK(WrbIoReap(pool, TRUE) == 5u);
	WRT_CHECK(free_contexts(pool) == CONTEXTS); /* (one admit was refused above, so the Refused counter is not zero here) */
	WRT_CHECK(WrbIoPoolDestroy(pool));
}

static void test_create_destroy(void)
{
	WRB_IO_POOL_PARAMS p = params(CONTEXTS, SMALL_BYTES, SMALL_COUNT, LARGE_BYTES, LARGE_COUNT);
	WRB_IO_POOL *pool = (WRB_IO_POOL *)1;
	WRB_IO_POOL_PARAMS bad;
	unsigned long n, allocs;
	WRB_IO *io;
	uint8_t sbuf[4096];
	TSrb s;
	WRB_SRB_EXT ext;
	WRB_IO_STATS st;

	bad = p;
	bad.Contexts = 0;
	WRT_CHECK(WrbIoPoolCreate(&bad, &pool) == STATUS_INVALID_PARAMETER && pool == NULL);
	bad = p;
	bad.Host.Fill = NULL;
	WRT_CHECK(WrbIoPoolCreate(&bad, &pool) == STATUS_INVALID_PARAMETER);
	bad = p;
	bad.Host.Notify = NULL;
	WRT_CHECK(WrbIoPoolCreate(&bad, &pool) == STATUS_INVALID_PARAMETER);
	bad = p;
	bad.Bounce.LargeCount = 0;
	WRT_CHECK(WrbIoPoolCreate(&bad, &pool) == STATUS_INVALID_PARAMETER); /* the bounce allocator refuses: nothing is left behind */
	WRT_CHECK(g_shim_live_blocks == 0);
	WRT_CHECK(WrbIoPoolCreate(NULL, &pool) == STATUS_INVALID_PARAMETER);
	WRT_CHECK(WrbIoPoolCreate(&p, NULL) == STATUS_INVALID_PARAMETER);

	/* An allocation that fails at any step leaves nothing behind (pool block, bounce control, the two data blocks). */
	for (n = 1; n <= 4; n++) {
		g_shim_calls = 0;
		g_shim_fail_at = n;
		pool = (WRB_IO_POOL *)1;
		WRT_CHECK(WrbIoPoolCreate(&p, &pool) == STATUS_INSUFFICIENT_RESOURCES && pool == NULL);
		WRT_CHECK(g_shim_live_blocks == 0);
	}
	g_shim_fail_at = 0;
	g_shim_calls = 0;

	/* destroy refuses (and frees nothing) while a context is out, and zeroes everything when it does free */
	WRT_CHECK(WrbIoPoolCreate(&p, &pool) == STATUS_SUCCESS);
	allocs = g_shim_allocs;
	srb_init(&s, 90, sbuf, sizeof(sbuf));
	memset(sbuf, 0x77, sizeof(sbuf));
	io = startio(pool, &s, WRB_IOK_WRITE, 0, 4096, &ext);
	WRT_CHECK(io != NULL && engine_take_one(pool) == io && WrbIoAdmit(io, 1) == WRB_ADMIT_OK); /* the bounce slot now holds 0x77 */
	{
		long live = g_shim_live_blocks;

		WRT_CHECK(!WrbIoPoolDestroy(pool));
		WRT_CHECK(g_shim_live_blocks == live);
	}
	WRT_CHECK(!WrbIoMarkInCore(io) && WrbIoComplete(io, &R_OK) == WRB_COMPLETE_DONE);
	WRT_CHECK(g_shim_allocs == allocs); /* no allocation after create */
	WrbIoPoolGetStats(pool, &st);
	WRT_CHECK(st.Contexts == CONTEXTS && st.Free == CONTEXTS);
	{
		unsigned long nz = g_shim_free_nonzero;

		WRT_CHECK(WrbIoPoolDestroy(pool));
		WRT_CHECK(g_shim_free_nonzero == nz && g_shim_live_blocks == 0); /* every block was all zeroes when it was freed */
	}
}

static void test_real_profile_sizes(void)
{
	/* The default profile of wrb_profile.c: 256 contexts, 128 x 64 KiB, 8 x MaxTransfer (1 MiB). */
	WRB_IO_POOL *pool = make_pool(256, 64u * 1024u, 128, 1024u * 1024u, 8);
	static uint8_t sbuf[1024 * 1024];
	TSrb s[3];
	WRB_SRB_EXT ext;
	WRB_IO *io;
	ULONG len[3] = {4096u, 65536u, 1048576u};
	int i;

	WRT_CHECK(pool != NULL && WrbIoPoolMaxTransfer(pool) == 1024u * 1024u);
	for (i = 0; i < 3; i++) {
		memset(sbuf, 0x30 + i, len[i]);
		srb_init(&s[i], 100 + i, sbuf, len[i]);
		io = startio(pool, &s[i], WRB_IOK_WRITE, 0, len[i], &ext);
		WRT_CHECK(io != NULL && engine_take_one(pool) == io && WrbIoAdmit(io, 45000) == WRB_ADMIT_OK);
		WRT_CHECK(io->BounceClass == (len[i] <= 65536u ? 1u : 2u) && io->Bounce[len[i] - 1u] == (uint8_t)(0x30 + i));
		WRT_CHECK(!WrbIoMarkInCore(io) && WrbIoComplete(io, &R_OK) == WRB_COMPLETE_DONE && s[i].transferred == len[i]);
	}
	/* sizeof(WRB_IO) is what the profile's budget assumes */
	WRT_CHECK(sizeof(WRB_IO) <= 320u && (sizeof(WRB_IO) % 16u) == 0u);
	expect_clean(pool);
	WRT_CHECK(WrbIoPoolDestroy(pool));
}

/* ---- the race: an engine thread, two StartIo threads, an aborter ------------------------------------------------------- */

#ifdef HAVE_THREADS

#define N_SRB 20000
#define N_SUBMITTERS 2
#define T_CONTEXTS 24u

static TSrb *g_srbs;
static uint8_t *g_bufs;
static WRB_IO_POOL *g_pool;
static volatile int g_submitters_done;
static volatile int g_submit_cursor;  /* the highest index a submitter has pushed (the aborter aims below it) */
static volatile int g_stop;
static volatile unsigned long g_aborts; /* aborts that found their SRB (informational) */

static uint32_t xorshift(uint32_t *x)
{
	*x ^= *x << 13;
	*x ^= *x >> 17;
	*x ^= *x << 5;
	return *x;
}

static void *submitter(void *arg)
{
	int which = (int)(intptr_t)arg;
	int i;
	uint32_t rng = 0x1234567u + (uint32_t)which * 977u;

	for (i = which; i < N_SRB; i += N_SUBMITTERS) {
		TSrb *s = &g_srbs[i];
		WRB_IO *io;
		WRB_SRB_EXT ext;
		uint32_t r = xorshift(&rng);
		WRB_IO_KIND kind = (r % 4u == 0u) ? WRB_IOK_WRITE : ((r % 4u == 1u) ? WRB_IOK_FLUSH : WRB_IOK_READ);
		ULONG len = (r & 0x100u) ? 12000u : 3000u; /* a large or a small slot */

		srb_init(s, i, g_bufs + (size_t)i % 64u * 16384u, 16384u);
		for (;;) {
			io = WrbIoAcquire(g_pool);
			if (io != NULL)
				break;
			sched_yield();
		}
		if (!WrbIoArm(io, s, s->buf, s->len, kind, 0, kind == WRB_IOK_FLUSH ? 0 : len, &ext)) {
			__atomic_add_fetch(&g_fill_after_notify, 1000, __ATOMIC_SEQ_CST); /* must not happen: flag it */
			continue;
		}
		WrbIoPush(io);
		if (i > g_submit_cursor)
			g_submit_cursor = i;
	}
	__atomic_add_fetch(&g_submitters_done, 1, __ATOMIC_SEQ_CST);
	return NULL;
}

static void *aborter(void *arg)
{
	uint32_t rng = 0xabcdef1u;
	unsigned long n = 0;

	(void)arg;
	while (!g_stop) {
		int hi = g_submit_cursor;

		if (hi > 0) {
			int i = (int)(xorshift(&rng) % (uint32_t)hi);

			if (WrbIoAbortSrb(g_pool, &g_srbs[i], &R_ABORTED))
				g_aborts++;
		}
		if (++n % 500u == 0u)
			(void)WrbIoOrphanAll(g_pool, &R_RESET);
		sched_yield();
	}
	return NULL;
}

static int total_notifies(void)
{
	int i, n = 0;

	for (i = 0; i < N_SRB; i++)
		n += g_srbs[i].notifies;
	return n;
}

static void test_threads(void)
{
	pthread_t sub[N_SUBMITTERS], ab;
	WRB_IO *pending = NULL, *pending_tail = NULL;
	WRB_IO *incore[T_CONTEXTS * 2];
	int nincore = 0, i;
	uint32_t rng = 0x5eed1234u;
	unsigned long pass = 0;
	time_t t0 = time(NULL);
	WRB_IO_STATS st;

	g_srbs = (TSrb *)calloc(N_SRB, sizeof(TSrb));
	g_bufs = (uint8_t *)calloc(64, 16384);
	g_pool = make_pool(T_CONTEXTS, 4096, 8, 16384, 3);
	g_submitters_done = 0;
	g_submit_cursor = 0;
	g_stop = 0;
	for (i = 0; i < N_SRB; i++)
		g_srbs[i].id = -1;
	for (i = 0; i < N_SUBMITTERS; i++)
		WRT_CHECK(pthread_create(&sub[i], NULL, submitter, (void *)(intptr_t)i) == 0);
	WRT_CHECK(pthread_create(&ab, NULL, aborter, NULL) == 0);

	/* The engine (this thread). */
	for (;;) {
		WRB_IO *chain, *io, *next;
		ULONG cur;

		/* the contexts that waited for a bounce slot go first, in order, then the new ones */
		chain = WrbIoTakeSubmitted(g_pool);
		if (pending != NULL) {
			pending_tail->Link.Next = chain != NULL ? &chain->Link : NULL;
			chain = pending;
			pending = pending_tail = NULL;
		}
		for (io = chain; io != NULL; io = next) {
			WRB_ADMIT a;

			next = WrbIoNext(io);
			WrbIoSetNext(io, NULL);
			a = WrbIoAdmit(io, 100);
			if (a == WRB_ADMIT_BACKPRESSURE) {
				if (pending == NULL)
					pending = io;
				else
					WrbIoSetNext(pending_tail, io);
				pending_tail = io;
			} else if (a == WRB_ADMIT_OK) {
				if (WrbIoMarkInCore(io)) {
					/* orphaned in the window: the cancel scan below picks it up */
				}
				if (nincore < (int)(sizeof(incore) / sizeof(incore[0])))
					incore[nincore++] = io;
			} else if (a == WRB_ADMIT_BAD) {
				__atomic_add_fetch(&g_fill_after_notify, 1000, __ATOMIC_SEQ_CST);
			}
		}
		/* The engine aborts and resets a little itself, so that the race is always run (the aborter thread alone could be starved). */
		pass++;
		if (pass % 5u == 0u && g_submit_cursor > 0)
			if (WrbIoAbortSrb(g_pool, &g_srbs[xorshift(&rng) % (uint32_t)g_submit_cursor], &R_ABORTED))
				g_aborts++;
		if (pass % 97u == 0u)
			(void)WrbIoOrphanAll(g_pool, &R_RESET);
		/* step 3: cancel what was orphaned while in the core */
		cur = 0;
		while ((io = WrbIoNextToCancel(g_pool, &cur)) != NULL)
			io->CancelSent = TRUE;
		/* the "core" returns some of its requests, in random order, with random outcomes */
		for (i = 0; i < nincore;) {
			uint32_t r = xorshift(&rng);
			WRB_IO *c = incore[i];
			int finish = (c->State == WRB_IO_ORPHAN && c->CancelSent) || (r % 3u == 0u);

			if (!finish) {
				i++;
				continue;
			}
			if (c->Req.buf != NULL && c->Req.kind == WR_IO_READ)
				memset(c->Req.buf, 0x44, (size_t)c->Req.length);
			if (r % 7u == 0u)
				(void)WrbIoComplete(c, &R_MEDIUM);
			else
				(void)WrbIoComplete(c, &R_OK);
			incore[i] = incore[--nincore];
		}
		if (g_submitters_done == N_SUBMITTERS && nincore == 0 && pending == NULL && total_notifies() == N_SRB) {
			WRB_IO *tail = WrbIoTakeSubmitted(g_pool);

			if (tail == NULL)
				break;
			/* a dead context pushed late by a submitter that lost a race with a reset: it goes through Admit like the others */
			for (io = tail; io != NULL; io = next) {
				next = WrbIoNext(io);
				WrbIoSetNext(io, NULL);
				if (WrbIoAdmit(io, 100) == WRB_ADMIT_BAD)
					__atomic_add_fetch(&g_fill_after_notify, 1000, __ATOMIC_SEQ_CST);
			}
		}
		if (time(NULL) - t0 > 240) {
			WRT_CHECK(0 && "threads test timed out");
			break;
		}
		sched_yield();
	}
	g_stop = 1;
	pthread_join(ab, NULL);
	for (i = 0; i < N_SUBMITTERS; i++)
		pthread_join(sub[i], NULL);

	/* Every SRB was completed exactly once, whoever got there first. */
	{
		int bad = 0, aborted = 0, reset = 0, ok = 0, err = 0;

		for (i = 0; i < N_SRB; i++) {
			if (g_srbs[i].notifies != 1 || g_srbs[i].fills != 1)
				bad++;
			switch (g_srbs[i].srb_status) {
			case SRB_STATUS_ABORTED: aborted++; break;
			case SRB_STATUS_BUS_RESET: reset++; break;
			case SRB_STATUS_SUCCESS: ok++; break;
			default: err++; break;
			}
		}
		WRT_CHECK(bad == 0);
		fprintf(stderr, "winrbd.io_pool threads: %d requests, %d success, %d aborted, %d reset, %d error\n", N_SRB, ok, aborted, reset, err);
		WRT_CHECK(aborted + reset > 0 && ok > 0); /* the race was actually run */
	}
	WRT_CHECK(g_bad_fill_lock == 0 && g_bad_notify_lock == 0 && g_fill_after_notify == 0);
	WrbIoPoolGetStats(g_pool, &st);
	WRT_CHECK(st.Refused == 0u && st.Free == T_CONTEXTS); /* every context came home through the engine, nothing needed a reap */
	expect_clean(g_pool);
	WRT_CHECK(WrbIoPoolDestroy(g_pool));
	free(g_srbs);
	free(g_bufs);
}

#endif /* HAVE_THREADS */

int main(void)
{
	test_bounce_classes_and_exhaustion();
	test_bounce_odd_sizes_and_absent_classes();
	test_bounce_params_and_alloc_failure();
	test_read_lifecycle();
	test_write_lifecycle();
	test_failed_read_copies_nothing();
	test_no_data_kinds();
	test_abort_queued();
	test_abort_submitted_in_core();
	test_mark_in_core_window();
	test_exactly_once_both_orders();
	test_orphan_all_and_reap();
	test_reap_submit_list();
	test_backpressure();
	test_pool_exhaustion_and_arm_validation();
	test_unqueue();
	test_fifo_and_requeue();
	test_create_destroy();
	test_real_profile_sizes();
#ifdef HAVE_THREADS
	test_threads();
#else
	fprintf(stderr, "note: the thread race test needs glibc >= 2.34 and was not built\n");
#endif
	WRT_CHECK(g_shim_live_blocks == 0 && g_shim_live_bytes == 0u);
	WRT_CHECK(g_bad_fill_lock == 0 && g_bad_notify_lock == 0 && g_fill_after_notify == 0);
	return wrt_finish();
}
