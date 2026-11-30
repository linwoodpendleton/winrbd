/* SPDX-License-Identifier: MIT */
/*
 * test_win_profile.c - the Windows kernel profile (windows/driver/src/wrb_profile.c), built on Linux against win_kshim.h.
 *
 * What is checked:
 *   1. the shim itself, where the profile's arithmetic depends on it (overflow-checked add and multiply, the secure zero);
 *   2. WrbProfileBuild() over every legal (block size, MaxTransfer, mode, read-only) combination:
 *        - the core configuration is exactly what the core's own profile functions give (wr_config_profile_kernel + the three
 *          enables), the core memory is exactly wr_client_mem_required() of it, and the sum NonPagedTotal is the sum of its parts;
 *        - the bounce, staging and context pools cover what the design says they cover (a MaxTransfer request fits a slot,
 *          one slot class per size, one staging pair per connection slot, a context for every request storport may hand over);
 *        - the 512 / 4096 block size never changes a budget (nothing below the SCSI layer knows it), MaxTransfer changes
 *          exactly the large bounce slots, a secure mode costs memory only when it is asked for;
 *   3. the refusals: an invalid configuration is refused with the validator's status and leaves an all-zero profile;
 *   2b. the numbers of the design's table (3.4) for the default configuration, so the document and the code cannot drift apart silently, and
 *       that a WRB_IO fits the per-context budget the total is computed with;
 *   4. the budget is real: a core client created in regions of exactly the profile's sizes works, one byte less is refused
 *      (WR_E_BUDGET), and the cephx key that went in through WRB_CONFIG is in the arena while the client lives and gone after
 *      wr_client_destroy (design 8.3: the only copy left after the configuration is wiped is the core's, and the core wipes it).
 */
#include "wrt.h"

#include "wrb_io.h"
#include "wrb_profile.h"

/* ---- the shim ------------------------------------------------------------------------------------------------------- */

static void test_shim(void)
{
	SIZE_T r = 7;
	ULONG u = 7;
	ULONGLONG ull = 7;
	uint8_t buf[16];
	size_t k;

	WRT_CHECK(NT_SUCCESS(RtlSIZETAdd(1, 2, &r)) && r == 3);
	WRT_CHECK(NT_SUCCESS(RtlSIZETAdd(SIZE_T_MAX - 1, 1, &r)) && r == SIZE_T_MAX);
	WRT_CHECK(!NT_SUCCESS(RtlSIZETAdd(SIZE_T_MAX, 1, &r)) && r == SIZE_T_MAX); /* the real helpers store the maximum on failure */
	WRT_CHECK(!NT_SUCCESS(RtlSIZETAdd(1, SIZE_T_MAX, &r)));
	WRT_CHECK(RtlSIZETAdd(SIZE_T_MAX, 1, &r) == STATUS_INTEGER_OVERFLOW);
	WRT_CHECK(NT_SUCCESS(RtlSIZETMult(0, SIZE_T_MAX, &r)) && r == 0);
	WRT_CHECK(NT_SUCCESS(RtlSIZETMult(SIZE_T_MAX, 1, &r)) && r == SIZE_T_MAX);
	WRT_CHECK(!NT_SUCCESS(RtlSIZETMult(SIZE_T_MAX, 2, &r)));
	WRT_CHECK(!NT_SUCCESS(RtlSIZETMult((SIZE_T)1 << 63, 2, &r)));
	WRT_CHECK(NT_SUCCESS(RtlSIZETMult((SIZE_T)1 << 31, 2, &r)) && r == (SIZE_T)1 << 32);
	WRT_CHECK(NT_SUCCESS(RtlULongAdd(0xfffffffeu, 1, &u)) && u == 0xffffffffu);
	WRT_CHECK(!NT_SUCCESS(RtlULongAdd(0xffffffffu, 1, &u)));
	WRT_CHECK(NT_SUCCESS(RtlULongMult(65536u, 65535u, &u)) && u == 0xffff0000u);
	WRT_CHECK(!NT_SUCCESS(RtlULongMult(65536u, 65536u, &u)));
	WRT_CHECK(NT_SUCCESS(RtlULongLongMult(1ull << 32, 1ull << 31, &ull)) && ull == 1ull << 63);
	WRT_CHECK(!NT_SUCCESS(RtlULongLongMult(1ull << 32, 1ull << 32, &ull)));
	WRT_CHECK(!NT_SUCCESS(RtlULongLongAdd(UINT64_MAX, 1, &ull)));
	WRT_CHECK(NT_SUCCESS(RtlULongLongToULong(0xffffffffull, &u)) && u == 0xffffffffu);
	WRT_CHECK(!NT_SUCCESS(RtlULongLongToULong(0x100000000ull, &u)));
	WRT_CHECK(STATUS_SUCCESS == 0 && !NT_SUCCESS(STATUS_UNSUCCESSFUL) && !NT_SUCCESS(STATUS_INTEGER_OVERFLOW));
	WRT_CHECK(NT_SUCCESS(STATUS_PENDING)); /* positive: success class (an informational status) */

	memset(buf, 0xA5, sizeof(buf));
	WRT_CHECK(RtlSecureZeroMemory(buf + 4, 8) == buf + 4);
	for (k = 0; k < sizeof(buf); k++)
		WRT_CHECK_U64(buf[k], (k >= 4 && k < 12) ? 0 : 0xA5);

	/* the sizes the driver's static asserts rely on */
	WRT_CHECK(sizeof(ULONG) == 4 && sizeof(USHORT) == 2 && sizeof(ULONGLONG) == 8 && sizeof(BOOLEAN) == 1);
	WRT_CHECK(sizeof(SENSE_DATA) == 18 && sizeof(CDB) == 16);
}

/* ---- the profiles ---------------------------------------------------------------------------------------------------- */

static void fill_valid(WRB_CONFIG *c)
{
	static const uint8_t k32[32] = {0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
					0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50};

	WrbConfigDefaults(c);
	strcpy(c->Cluster.user, "winrbd");
	WRT_CHECK_STATUS(WR_OK, wr_key_from_raw(&c->Cluster.key, WR_KEY_TYPE_AES256K, k32, sizeof(k32)));
	c->Flags |= WRB_CF_KEY_PRESENT;
	c->Cluster.mons[0].family = WR_AF_IPV4;
	c->Cluster.mons[0].port = 3300;
	c->Cluster.mons[0].ip[0] = 10;
	c->Cluster.mons[0].ip[1] = 77;
	c->Cluster.mons[0].ip[3] = 10;
	c->Cluster.n_mons = 1;
	strcpy(c->Pool, "winrbd");
	strcpy(c->Image, "wrtest-p3-a");
}

static int is_zero(const void *p, size_t n)
{
	const volatile uint8_t *b = (const volatile uint8_t *)p;
	size_t k;

	for (k = 0; k < n; k++)
		if (b[k] != 0)
			return 0;
	return 1;
}

/* what the core's own profile functions give for a mode (the oracle for WRB_PROFILE.Core) */
static void core_oracle(wr_config *core, uint8_t mode)
{
	wr_config_profile_kernel(core);
	wr_config_enable_maps(core, WR_MAPS_KERNEL);
	wr_config_enable_osd(core, WR_MAPS_KERNEL);
	wr_config_enable_secure(core, WR_MAPS_KERNEL, mode);
}

static void check_profile(const WRB_CONFIG *cfg, const WRB_PROFILE *p, const char *what)
{
	wr_config core;
	wr_mem_req req;
	SIZE_T parts;
	SIZE_T rest;
	const unsigned long before = wrt_failures;

	core_oracle(&core, cfg->MsgrMode);
	WRT_CHECK(memcmp(&p->Core, &core, sizeof(core)) == 0);
	WRT_CHECK_STATUS(WR_OK, wr_client_mem_required(&core, &req));
	WRT_CHECK_U64(p->CoreMem.arena, req.arena);
	WRT_CHECK_U64(p->CoreMem.bulk, req.bulk);
	WRT_CHECK(p->CoreMem.arena > 0 && p->CoreMem.bulk > 0);
	WRT_CHECK(p->CoreMem.arena % 16 == 0 && p->CoreMem.bulk % 16 == 0); /* the regions are handed over 16-byte aligned: a size that is not would break the next carve */

	/* the OSD client and the image layer are on (a profile without them cannot open an image), and the connection table has the room the core demands */
	WRT_CHECK(p->Core.osd_sessions > 0 && p->Core.max_images >= 1 && p->Core.max_reqs > 0 && p->Core.map_slot_bytes > 0);
	WRT_CHECK(p->Core.max_conns >= p->Core.osd_sessions + 2u);
	WRT_CHECK_U64(p->Core.mode_policy, cfg->MsgrMode);

	/* bounce buffers: a request of MaxTransfer fits ONE large slot (the core addresses a flat buffer), a 64 KiB one fits a small slot */
	WRT_CHECK_U64(p->BounceLargeBytes, cfg->MaxTransfer);
	WRT_CHECK(p->BounceLargeCount >= 1);
	WRT_CHECK(p->BounceSmallBytes >= 64u * 1024u && p->BounceSmallBytes <= p->BounceLargeBytes);
	WRT_CHECK(p->BounceSmallCount >= 1);
	WRT_CHECK(p->BounceSmallBytes % cfg->BlockSize == 0 && p->BounceLargeBytes % cfg->BlockSize == 0); /* a slot is a whole number of blocks */

	/* staging: one receive buffer and one send ring per connection slot of the core; sized so that a frame can never exceed them */
	WRT_CHECK_U64(p->ConnSlots, p->Core.max_conns);
	WRT_CHECK(p->StageRxBytes >= p->Core.rx_buf_bytes && p->StageTxBytes >= p->Core.tx_buf_bytes);
	WRT_CHECK(p->StageRxBytes % 16 == 0 && p->StageTxBytes % 16 == 0);

	/* contexts: every SRB storport may hand over (MaxNumberOfIO) plus every request that outlives its SRB inside the core (max_reqs);
	 * storport's own limits are what the adapter reports, and one lun can never have more than the adapter */
	WRT_CHECK(p->MaxNumberOfIO >= 1 && p->MaxIOsPerLun >= 1 && p->MaxIOsPerLun <= p->MaxNumberOfIO);
	WRT_CHECK_U64(p->MaxNumberOfIO, WRB_MAX_IO_PER_ADAPTER);
	WRT_CHECK_U64(p->MaxIOsPerLun, WRB_MAX_IO_PER_LUN);
	WRT_CHECK_U64(p->IoContexts, (uint64_t)p->MaxNumberOfIO + p->Core.max_reqs);

	/* the total: the sum of its parts. The per-context part is the one number this test does not know (it is the driver's bound on
	 * sizeof(WRB_IO)): it must come out as a whole number of bytes per context, and a context is at least a few cache lines */
	parts = p->CoreMem.arena + p->CoreMem.bulk;
	parts += (SIZE_T)p->BounceSmallBytes * p->BounceSmallCount;
	parts += (SIZE_T)p->BounceLargeBytes * p->BounceLargeCount;
	parts += ((SIZE_T)p->StageRxBytes + p->StageTxBytes) * p->ConnSlots;
	WRT_CHECK(p->NonPagedTotal > parts);
	rest = p->NonPagedTotal - parts;
	WRT_CHECK(rest % p->IoContexts == 0);
	WRT_CHECK(rest / p->IoContexts >= 128 && rest / p->IoContexts <= 1024);
	WRT_CHECK((rest / p->IoContexts) % 16 == 0);

	if (wrt_failures != before)
		fprintf(stderr, "  (profile %s)\n", what);
}

static void test_build_matrix(void)
{
	static const ULONG mt[] = {64u * 1024u, 128u * 1024u, 512u * 1024u, 1024u * 1024u, 2u * 1024u * 1024u, 4u * 1024u * 1024u};
	static const ULONG bs[] = {WRB_BLOCK_512, WRB_BLOCK_4096};
	WRB_PROFILE base;
	size_t i, b;
	unsigned mode;
	int have_base = 0;

	memset(&base, 0, sizeof(base));
	for (b = 0; b < 2; b++)
		for (i = 0; i < sizeof(mt) / sizeof(mt[0]); i++)
			for (mode = WR_MODE_CRC_ONLY; mode <= WR_MODE_STOCK; mode++) {
				WRB_CONFIG c;
				WRB_PROFILE p, p2;
				char what[96];

				fill_valid(&c);
				c.BlockSize = bs[b];
				c.MaxTransfer = mt[i];
				c.MsgrMode = (UCHAR)mode;
				c.ReadOnly = (UCHAR)((i + mode) & 1u);
				snprintf(what, sizeof(what), "block %u, transfer %u, mode %u", (unsigned)bs[b], (unsigned)mt[i], mode);

				memset(&p, 0xA5, sizeof(p));
				WRT_CHECK_STATUS(WR_OK, WrbProfileBuild(&c, &p));
				check_profile(&c, &p, what);

				/* pure: the same input gives the same bytes (padding included: the output is cleared first) */
				memset(&p2, 0x5A, sizeof(p2));
				WRT_CHECK_STATUS(WR_OK, WrbProfileBuild(&c, &p2));
				WRT_CHECK(memcmp(&p, &p2, sizeof(p)) == 0);

				/* what does and does not change a budget */
				if (b == 0 && i == 3 && mode == WR_MODE_CRC_ONLY) {
					base = p;
					have_base = 1;
				}
			}

	WRT_CHECK(have_base);
	if (have_base) {
		WRB_CONFIG c;
		WRB_PROFILE p;

		/* the block size changes no budget (nothing below the SCSI layer knows it); neither does read-only */
		fill_valid(&c);
		c.MsgrMode = WR_MODE_CRC_ONLY; /* the mode of base */
		c.BlockSize = WRB_BLOCK_4096;
		c.ReadOnly = 1;
		WRT_CHECK_STATUS(WR_OK, WrbProfileBuild(&c, &p));
		WRT_CHECK(memcmp(&p, &base, sizeof(p)) == 0);

		/* MaxTransfer changes the large slots and nothing else: 64 KiB to 4 MiB, exactly large_count * the difference */
		fill_valid(&c);
		c.MsgrMode = WR_MODE_CRC_ONLY;
		c.MaxTransfer = 64u * 1024u;
		WRT_CHECK_STATUS(WR_OK, WrbProfileBuild(&c, &p));
		WRT_CHECK_U64(base.NonPagedTotal - p.NonPagedTotal, (uint64_t)base.BounceLargeCount * (base.BounceLargeBytes - p.BounceLargeBytes));
		WRT_CHECK(p.BounceLargeCount == base.BounceLargeCount && p.BounceSmallCount == base.BounceSmallCount);
		WRT_CHECK(p.CoreMem.arena == base.CoreMem.arena && p.CoreMem.bulk == base.CoreMem.bulk);

		/* a secure mode costs core memory (the per-connection transmit bounce) and only that: staging and contexts are unchanged */
		fill_valid(&c);
		c.MsgrMode = WR_MODE_SECURE_ONLY;
		WRT_CHECK_STATUS(WR_OK, WrbProfileBuild(&c, &p));
		WRT_CHECK(p.CoreMem.arena + p.CoreMem.bulk > base.CoreMem.arena + base.CoreMem.bulk);
		WRT_CHECK(p.BounceLargeBytes == base.BounceLargeBytes && p.StageRxBytes == base.StageRxBytes);
		WRT_CHECK(p.IoContexts == base.IoContexts && p.ConnSlots == base.ConnSlots);
		WRT_CHECK_U64(p.NonPagedTotal - base.NonPagedTotal,
			      (p.CoreMem.arena + p.CoreMem.bulk) - (base.CoreMem.arena + base.CoreMem.bulk));
	}
}

/* Design 3.4, the table of what is allocated at attach, for the default configuration (512-byte blocks, 1 MiB transfers, stock mode). */
static void test_design_table(void)
{
	WRB_CONFIG c;
	WRB_PROFILE p;
	SIZE_T rest;

	fill_valid(&c);
	WRT_CHECK_STATUS(WR_OK, WrbProfileBuild(&c, &p));
	WRT_CHECK_U64(p.CoreMem.arena, 1767u * 1024u);   /* "core arena 1,767 KiB" */
	WRT_CHECK_U64(p.CoreMem.bulk, 18438u * 1024u);   /* "core bulk 18,438 KiB" */
	WRT_CHECK(p.BounceSmallCount == 128 && p.BounceSmallBytes == 64u * 1024u);  /* 128 x 64 KiB = 8 MiB */
	WRT_CHECK(p.BounceLargeCount == 8 && p.BounceLargeBytes == 1024u * 1024u);  /* 8 x MaxTransfer = 8 MiB */
	WRT_CHECK(p.ConnSlots == 18 && p.StageRxBytes == 128u * 1024u && p.StageTxBytes == 128u * 1024u); /* 18 x (128 KiB + 128 KiB) = 4.5 MiB */
	WRT_CHECK_U64(p.IoContexts, 256);                /* 128 + core max_reqs */
	WRT_CHECK_U64(p.MaxNumberOfIO, 128);
	WRT_CHECK_U64(p.MaxIOsPerLun, 64);
	/* "about 40.3 MiB" */
	WRT_CHECK(p.NonPagedTotal >= 40u * 1024u * 1024u && p.NonPagedTotal < 41u * 1024u * 1024u);

	/* the per-context part of the total is the budget the I/O context is held under (the static assert in wrb_io.h): a context that grew past it would
	 * make the total a lie */
	rest = p.NonPagedTotal - (p.CoreMem.arena + p.CoreMem.bulk) - (SIZE_T)p.BounceSmallBytes * p.BounceSmallCount -
	       (SIZE_T)p.BounceLargeBytes * p.BounceLargeCount - ((SIZE_T)p.StageRxBytes + p.StageTxBytes) * p.ConnSlots;
	WRT_CHECK(sizeof(WRB_IO) <= rest / p.IoContexts);
	WRT_CHECK(sizeof(WRB_IO) % MEMORY_ALLOCATION_ALIGNMENT == 0);
	/* storport's own limits: no more SRBs than the adapter reports can be outstanding, and every one can have a context */
	WRT_CHECK(p.IoContexts >= p.MaxNumberOfIO + p.Core.max_reqs);
}

/* ---- refusals -------------------------------------------------------------------------------------------------------- */

static void test_refusals(void)
{
	WRB_CONFIG c;
	WRB_PROFILE p;

	/* every configuration the validator refuses is refused with the validator's status, and the profile is all zero */
	fill_valid(&c);
	c.Version = 9;
	memset(&p, 0xA5, sizeof(p));
	WRT_CHECK_STATUS(WR_E_ABI, WrbProfileBuild(&c, &p));
	WRT_CHECK(is_zero(&p, sizeof(p)));

	fill_valid(&c);
	c.Flags &= ~WRB_CF_KEY_PRESENT;
	memset(&p, 0xA5, sizeof(p));
	WRT_CHECK_STATUS(WR_E_INVAL, WrbProfileBuild(&c, &p));
	WRT_CHECK(is_zero(&p, sizeof(p)));

	fill_valid(&c);
	c.MaxTransfer = 8u * 1024u * 1024u;
	memset(&p, 0xA5, sizeof(p));
	WRT_CHECK_STATUS(WR_E_INVAL, WrbProfileBuild(&c, &p));
	WRT_CHECK(is_zero(&p, sizeof(p)));

	fill_valid(&c);
	c.BlockSize = 4096;
	c.MaxTransfer = 64u * 1024u + 512u;
	memset(&p, 0xA5, sizeof(p));
	WRT_CHECK_STATUS(WR_E_INVAL, WrbProfileBuild(&c, &p));
	WRT_CHECK(is_zero(&p, sizeof(p)));

	fill_valid(&c);
	c.MsgrMode = 0;
	memset(&p, 0xA5, sizeof(p));
	WRT_CHECK_STATUS(WR_E_INVAL, WrbProfileBuild(&c, &p));
	WRT_CHECK(is_zero(&p, sizeof(p)));

	/* an empty configuration (the defaults) is not a profile either */
	WrbConfigDefaults(&c);
	memset(&p, 0xA5, sizeof(p));
	WRT_CHECK_STATUS(WR_E_INVAL, WrbProfileBuild(&c, &p));
	WRT_CHECK(is_zero(&p, sizeof(p)));
}

/* ---- the budget is real: a core client in exactly these regions ------------------------------------------------------- */

static uint64_t g_rng = 0x9e3779b97f4a7c15ull;

static wr_status h_random(void *ctx, uint8_t *out, size_t n)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < n; i++) {
		g_rng ^= g_rng >> 12;
		g_rng ^= g_rng << 25;
		g_rng ^= g_rng >> 27;
		out[i] = (uint8_t)((g_rng * 0x2545f4914f6cdd1dull) >> 56);
	}
	return WR_OK;
}

static uint8_t *align64(uint8_t *raw)
{
	return (uint8_t *)(((uintptr_t)raw + 63u) & ~(uintptr_t)63u);
}

static int contains(const uint8_t *hay, size_t n, const uint8_t *needle, size_t m)
{
	size_t k;

	for (k = 0; k + m <= n; k++)
		if (hay[k] == needle[0] && memcmp(hay + k, needle, m) == 0)
			return 1;
	return 0;
}

static void test_core_accepts_budget(void)
{
	unsigned mode;

	for (mode = WR_MODE_CRC_ONLY; mode <= WR_MODE_STOCK; mode++) {
		WRB_CONFIG c;
		WRB_PROFILE p;
		wr_host_ops host;
		wr_client *cl = NULL;
		uint8_t key[32];
		uint8_t *raw_a, *raw_b, *a, *b;
		wr_status st;

		fill_valid(&c);
		c.MsgrMode = (UCHAR)mode;
		memcpy(key, c.Cluster.key.secret, sizeof(key));
		WRT_CHECK_STATUS(WR_OK, WrbProfileBuild(&c, &p));

		memset(&host, 0, sizeof(host));
		host.size = (uint32_t)sizeof(host);
		host.random = h_random;

		raw_a = (uint8_t *)calloc(1, p.CoreMem.arena + 128u);
		raw_b = (uint8_t *)calloc(1, p.CoreMem.bulk + 128u);
		WRT_CHECK(raw_a != NULL && raw_b != NULL);
		if (raw_a == NULL || raw_b == NULL) {
			free(raw_a);
			free(raw_b);
			continue;
		}
		a = align64(raw_a);
		b = align64(raw_b);

		/* one byte short in either region: refused, and nothing half-built */
		st = wr_client_create(&p.Core, &host, &c.Cluster, (wr_mem_region){a, p.CoreMem.arena - 1}, (wr_mem_region){b, p.CoreMem.bulk}, &cl);
		WRT_CHECK_STATUS(WR_E_BUDGET, st);
		WRT_CHECK(cl == NULL);
		st = wr_client_create(&p.Core, &host, &c.Cluster, (wr_mem_region){a, p.CoreMem.arena}, (wr_mem_region){b, p.CoreMem.bulk - 1}, &cl);
		WRT_CHECK_STATUS(WR_E_BUDGET, st);
		WRT_CHECK(cl == NULL);

		/* exactly the sizes the profile says: created, and the key is now in the arena (that is where the design says it lives) */
		memset(a, 0, p.CoreMem.arena);
		memset(b, 0, p.CoreMem.bulk);
		st = wr_client_create(&p.Core, &host, &c.Cluster, (wr_mem_region){a, p.CoreMem.arena}, (wr_mem_region){b, p.CoreMem.bulk}, &cl);
		WRT_CHECK_STATUS(WR_OK, st);
		if (st == WR_OK) {
			WRT_CHECK(contains(a, p.CoreMem.arena, key, sizeof(key)));

			/* design 8.3: the configuration is wiped as soon as the client has copied it; the arena then holds the only copy ... */
			WrbConfigWipe(&c);
			WRT_CHECK(is_zero(&c, sizeof(c)));
			WRT_CHECK(contains(a, p.CoreMem.arena, key, sizeof(key)));
			/* ... and the core removes it when the client goes */
			wr_client_destroy(cl);
			WRT_CHECK(!contains(a, p.CoreMem.arena, key, sizeof(key)));
			WRT_CHECK(!contains(b, p.CoreMem.bulk, key, sizeof(key)));
		}
		free(raw_a);
		free(raw_b);
	}
}

/* The regions the driver hands the core come from the pool allocator, which guarantees 16 bytes (and a page for a block of a page or more), not 64:
 * the budget must hold for a region that starts at any 16-byte boundary, with nothing to spare. */
static void test_core_accepts_budget_alignments(void)
{
	WRB_CONFIG c;
	WRB_PROFILE p;
	wr_host_ops host;
	size_t off;

	fill_valid(&c);
	WRT_CHECK_STATUS(WR_OK, WrbProfileBuild(&c, &p));
	memset(&host, 0, sizeof(host));
	host.size = (uint32_t)sizeof(host);
	host.random = h_random;
	for (off = 0; off < 64; off += 16) {
		uint8_t *raw_a = (uint8_t *)calloc(1, p.CoreMem.arena + 128u);
		uint8_t *raw_b = (uint8_t *)calloc(1, p.CoreMem.bulk + 128u);
		wr_client *cl = NULL;
		wr_status st;

		WRT_CHECK(raw_a != NULL && raw_b != NULL);
		if (raw_a != NULL && raw_b != NULL) {
			uint8_t *a = align64(raw_a) + off;
			uint8_t *b = align64(raw_b) + (64u - off) % 64u;

			st = wr_client_create(&p.Core, &host, &c.Cluster, (wr_mem_region){a, p.CoreMem.arena}, (wr_mem_region){b, p.CoreMem.bulk}, &cl);
			if (st != WR_OK)
				fprintf(stderr, "  (regions at +%zu: %d)\n", off, (int)st);
			WRT_CHECK_STATUS(WR_OK, st);
			if (st == WR_OK)
				wr_client_destroy(cl);
		}
		free(raw_a);
		free(raw_b);
	}
	WrbConfigWipe(&c);
}

int main(void)
{
	test_shim();
	test_build_matrix();
	test_design_table();
	test_refusals();
	test_core_accepts_budget();
	test_core_accepts_budget_alignments();
	return wrt_finish();
}
