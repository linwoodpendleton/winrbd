/* SPDX-License-Identifier: MIT */
/*
 * test_wrbscsi_bs - the same disk at 512 and at 4096 bytes per block, through the pure decoder of the Windows driver's SCSI emulation
 * (docs/design/windows-driver.md 7.2, 7.3, 7.6; Phase 3 part B, milestone 4). The other wrbscsi tests loop over both sizes inside their own
 * checks; this one states the property that matters for 4096 and checks it as a property: a request for a byte range of the image means the
 * same bytes whatever the block size, and nothing that is not a whole number of blocks ever reaches the engine.
 *
 *   equivalence   a byte range, aligned to 4096, asked for as READ / WRITE (6, 10, 12, 16) at 512 and at 4096: the same byte offset and the same byte
 *                 length reach the engine; the LBA and the block count differ by the factor 8
 *   edges         the first block, the last block, one past the last, a range that crosses the end, at both sizes
 *   misaligned    an SRB whose transfer length is not the whole number of blocks the CDB names (one byte more or less, half a block, one 512-byte
 *                 sector of a 4096-byte block, zero): nothing is queued, no matter which of the eight forms; the verdict is the data-overrun SRB status
 *   transfer      MaxTransfer to the block (at the limit queues, one block more is refused), the 6-byte forms (256 blocks) at both sizes
 *   capacity      READ CAPACITY (10) and (16): last LBA, block length, the 32-bit saturation, LBPME / LBPRZ, no physical-block exponent
 *   block limits  VPD B0 in blocks: maximum transfer, transfer granularity, unmap count (256 objects, never more than the disk), one descriptor, unmap
 *                 granularity, WRITE SAME length; B2 provisioning; the answers in bytes are the same at both sizes
 *   unmap         the cap of one UNMAP (design 7.6): the largest allowed queues, one block more is INVALID FIELD IN PARAMETER LIST, whatever the block size
 *   write same    one block of zeros is `block size` bytes: a short payload is refused, a 512-byte payload on a 4096-byte disk is not a block
 *   huge disks    a block count whose byte length overflows 64 bits at 4096 is refused, not wrapped
 */
#include "wrbscsi_rig.h"

#define OP_READ6 0x08
#define OP_WRITE6 0x0A
#define OP_READ10 0x28
#define OP_WRITE10 0x2A
#define OP_READ12 0xA8
#define OP_WRITE12 0xAA
#define OP_READ16 0x88
#define OP_WRITE16 0x8A

#define KIB 1024ull
#define MIB (1024ull * 1024ull)
#define GIB (1024ull * 1024ull * 1024ull)

static const uint32_t SIZES[2] = {512u, 4096u};
static const uint8_t RW_OPS[8] = {OP_READ6, OP_READ10, OP_READ12, OP_READ16, OP_WRITE6, OP_WRITE10, OP_WRITE12, OP_WRITE16};

static int is_write_op(uint8_t op)
{
	return op == OP_WRITE6 || op == OP_WRITE10 || op == OP_WRITE12 || op == OP_WRITE16;
}

/* A READ / WRITE CDB of the form op; false when the form cannot carry the numbers (the 6-byte forms: 21-bit LBA, at most 256 blocks; 10: 16-bit count). */
static int rw_cdb(uint8_t op, uint64_t lba, uint64_t blocks, uint8_t *c, size_t *n)
{
	memset(c, 0, 16);
	c[0] = op;
	switch (op) {
	case OP_READ6:
	case OP_WRITE6:
		if (lba > 0x1FFFFFu || blocks > 256u)
			return 0;
		c[1] = (uint8_t)((lba >> 16) & 0x1F);
		c[2] = (uint8_t)(lba >> 8);
		c[3] = (uint8_t)lba;
		c[4] = (uint8_t)(blocks == 256u ? 0u : blocks);
		*n = 6;
		return 1;
	case OP_READ10:
	case OP_WRITE10:
		if (lba > 0xFFFFFFFFu || blocks > 0xFFFFu)
			return 0;
		put_be32(c + 2, (uint32_t)lba);
		c[7] = (uint8_t)(blocks >> 8);
		c[8] = (uint8_t)blocks;
		*n = 10;
		return 1;
	case OP_READ12:
	case OP_WRITE12:
		if (lba > 0xFFFFFFFFu || blocks > 0xFFFFFFFFu)
			return 0;
		put_be32(c + 2, (uint32_t)lba);
		put_be32(c + 6, (uint32_t)blocks);
		*n = 12;
		return 1;
	default:
		put_be64(c + 2, lba);
		put_be32(c + 10, (uint32_t)(blocks > 0xFFFFFFFFu ? 0xFFFFFFFFu : blocks));
		*n = 16;
		return blocks <= 0xFFFFFFFFu;
	}
}

static void io(const uint8_t *cdb, size_t n, const WRB_SCSI_DISK *d, uint32_t data_len, WRB_SCSI_OUT *o)
{
	uint8_t r[WRB_SCSI_RESP_MAX];
	uint8_t *b = (uint8_t *)malloc((size_t)data_len + 1u);

	if (b == NULL)
		exit(2);
	memset(b, 0x5A, (size_t)data_len + 1u);
	run(cdb, n, d, WRB_LU_READY, b, data_len, 0, o, r);
	free(b);
}

static int is_io(const WRB_SCSI_OUT *o, uint32_t kind, uint64_t lba, uint64_t off, uint64_t len)
{
	return o->disposition == WRB_SCD_IO && o->io_kind == kind && o->lba == lba && o->offset == off && o->length == len;
}

/* A disk of `bytes` bytes at block size bs. */
static WRB_SCSI_DISK disk_bytes(uint32_t bs, uint64_t bytes)
{
	return mk_disk(bs, bytes / bs);
}

/* ---- equivalence ------------------------------------------------------------------------------------------------------------ */

static void test_equivalence(void)
{
	/* byte ranges (offset, length), all multiples of 4096, in a 1 GiB image; the second and third cross a 4 MiB object boundary */
	static const uint64_t ranges[][2] = {
		{0, 4096}, {4096, 4096}, {4u * MIB - 4096u, 8192}, {8u * MIB - 4096u, 12288}, {100u * MIB, 1u * MIB}, {GIB - 4096u, 4096}, {GIB - 1u * MIB, 1u * MIB},
		{12288, 512u * KIB}, {0, 256u * 4096u},
	};
	size_t r, o;
	unsigned s;

	for (r = 0; r < sizeof(ranges) / sizeof(ranges[0]); r++) {
		for (o = 0; o < sizeof(RW_OPS); o++) {
			uint64_t offs[2] = {0, 0}, lens[2] = {0, 0};
			int queued[2] = {0, 0};

			for (s = 0; s < 2; s++) {
				WRB_SCSI_DISK d = disk_bytes(SIZES[s], GIB);
				WRB_SCSI_OUT out;
				uint8_t c[16];
				size_t n = 0;
				uint64_t lba = ranges[r][0] / SIZES[s];
				uint64_t blocks = ranges[r][1] / SIZES[s];

				if (!rw_cdb(RW_OPS[o], lba, blocks, c, &n)) {
					continue; /* this form cannot say it at this block size (a 6-byte count is at most 256 blocks) */
				}
				io(c, n, &d, (uint32_t)ranges[r][1], &out);
				if (ranges[r][1] > d.max_transfer) {
					WRT_CHECK(out.disposition == WRB_SCD_SRB); /* over MaxTransfer: refused, never queued */
					continue;
				}
				WRT_CHECK(is_io(&out, is_write_op(RW_OPS[o]) ? WRB_SCIO_WRITE : WRB_SCIO_READ, lba, ranges[r][0], ranges[r][1]));
				queued[s] = out.disposition == WRB_SCD_IO;
				offs[s] = out.offset;
				lens[s] = out.length;
			}
			if (queued[0] && queued[1]) { /* both sizes could say it: the engine gets the same bytes */
				WRT_CHECK_U64(offs[0], offs[1]);
				WRT_CHECK_U64(lens[0], lens[1]);
			}
		}
	}
}

/* ---- edges ------------------------------------------------------------------------------------------------------------------ */

static void test_edges(void)
{
	unsigned s;

	for (s = 0; s < 2; s++) {
		uint32_t bs = SIZES[s];
		uint64_t blocks = (64u * MIB) / bs;
		WRB_SCSI_DISK d = mk_disk(bs, blocks);
		size_t o;

		for (o = 0; o < sizeof(RW_OPS); o++) {
			uint8_t op = RW_OPS[o];
			uint32_t kind = is_write_op(op) ? WRB_SCIO_WRITE : WRB_SCIO_READ;
			int six = (op == OP_READ6 || op == OP_WRITE6); /* a 6-byte form addresses 21 bits of LBA: it cannot reach the end of a 64 MiB disk at 512 */
			WRB_SCSI_OUT out;
			uint8_t c[16];
			size_t n = 0;

			WRT_CHECK(rw_cdb(op, 0, 1, c, &n)); /* the first block */
			io(c, n, &d, bs, &out);
			WRT_CHECK(is_io(&out, kind, 0, 0, bs));
			if (six && blocks - 1u > 0x1FFFFFu) {
				continue;
			}
			WRT_CHECK(rw_cdb(op, blocks - 1u, 1, c, &n)); /* the last block */
			io(c, n, &d, bs, &out);
			WRT_CHECK(is_io(&out, kind, blocks - 1u, (blocks - 1u) * bs, bs));
			WRT_CHECK(rw_cdb(op, blocks - 2u, 2, c, &n)); /* the last two */
			io(c, n, &d, 2u * bs, &out);
			WRT_CHECK(is_io(&out, kind, blocks - 2u, (blocks - 2u) * bs, 2ull * bs));
			WRT_CHECK(rw_cdb(op, blocks - 1u, 2, c, &n)); /* crosses the end */
			io(c, n, &d, 2u * bs, &out);
			WRT_CHECK(out.disposition == WRB_SCD_CHECK && out.key == 5 && out.asc == 0x21 && out.info_valid && out.info == (uint32_t)(blocks - 1u));
			if (!six || blocks <= 0x1FFFFFu) {
				WRT_CHECK(rw_cdb(op, blocks, 1, c, &n)); /* one past the last */
				io(c, n, &d, bs, &out);
				WRT_CHECK(out.disposition == WRB_SCD_CHECK && out.key == 5 && out.asc == 0x21 && out.info_valid && out.info == (uint32_t)blocks);
			}
		}
	}
}

/* ---- misaligned transfer lengths -------------------------------------------------------------------------------------------- */

static void test_misaligned(void)
{
	unsigned s;

	for (s = 0; s < 2; s++) {
		uint32_t bs = SIZES[s];
		WRB_SCSI_DISK d = mk_disk(bs, (64u * MIB) / bs);
		size_t o;

		for (o = 0; o < sizeof(RW_OPS); o++) {
			uint8_t c[16];
			size_t n = 0;
			uint32_t want = 3u * bs; /* three blocks named by the CDB */
			uint32_t lens[8];
			unsigned k, nl = 0;
			WRB_SCSI_OUT out;

			lens[nl++] = want + 1u;
			lens[nl++] = want - 1u;
			lens[nl++] = want + bs / 2u;
			lens[nl++] = want - bs / 2u;
			lens[nl++] = want + bs;       /* a whole block too many */
			lens[nl++] = want - bs;       /* a whole block too few */
			lens[nl++] = 512u;            /* one 512-byte sector: a whole block at 512, an eighth of one at 4096 */
			lens[nl++] = 0u;
			WRT_CHECK(rw_cdb(RW_OPS[o], 10, 3, c, &n));
			for (k = 0; k < nl; k++) {
				if (lens[k] == want) {
					continue;
				}
				io(c, n, &d, lens[k], &out);
				WRT_CHECK(out.disposition != WRB_SCD_IO); /* nothing the engine would have to guess about reaches it */
				WRT_CHECK(out.disposition == WRB_SCD_SRB && out.srb_code == WRB_SCS_DATA_OVERRUN);
			}
			io(c, n, &d, want, &out); /* and the right length does */
			WRT_CHECK(out.disposition == WRB_SCD_IO && out.length == (uint64_t)want && out.offset == 10ull * bs);
		}
	}
}

/* ---- the transfer limit ----------------------------------------------------------------------------------------------------- */

static void test_transfer_limit(void)
{
	unsigned s;

	for (s = 0; s < 2; s++) {
		uint32_t bs = SIZES[s];
		WRB_SCSI_DISK d = mk_disk(bs, (GIB) / bs);
		uint64_t max_blocks = d.max_transfer / bs;
		WRB_SCSI_OUT out;
		uint8_t c[16];
		size_t n;

		WRT_CHECK(d.max_transfer % bs == 0u);
		/* at the limit it queues, one block more is refused (the SRB would not even fit the bounce slot) */
		WRT_CHECK(rw_cdb(OP_WRITE16, 77, max_blocks, c, &n));
		io(c, n, &d, d.max_transfer, &out);
		WRT_CHECK(is_io(&out, WRB_SCIO_WRITE, 77, 77ull * bs, d.max_transfer));
		WRT_CHECK(rw_cdb(OP_WRITE16, 77, max_blocks + 1u, c, &n));
		io(c, n, &d, d.max_transfer + bs, &out);
		WRT_CHECK(out.disposition == WRB_SCD_SRB && out.srb_code == WRB_SCS_INVALID_REQUEST);
		/* a 6-byte form names at most 256 blocks: 128 KiB at 512, 1 MiB at 4096 (exactly MaxTransfer) */
		WRT_CHECK(rw_cdb(OP_READ6, 5, 256, c, &n));
		io(c, n, &d, 256u * bs, &out);
		WRT_CHECK(is_io(&out, WRB_SCIO_READ, 5, 5ull * bs, 256ull * bs));
		/* a count of zero in a 6-byte CDB is 256 blocks, not nothing: with the right SRB length it queues the 256 blocks */
		c[4] = 0;
		io(c, 6, &d, 256u * bs, &out);
		WRT_CHECK(is_io(&out, WRB_SCIO_READ, 5, 5ull * bs, 256ull * bs));
		io(c, 6, &d, 0, &out); /* ... and a zero-length SRB is not that transfer */
		WRT_CHECK(out.disposition == WRB_SCD_SRB);
	}
}

/* ---- READ CAPACITY ---------------------------------------------------------------------------------------------------------- */

static void test_capacity(void)
{
	unsigned s;

	for (s = 0; s < 2; s++) {
		uint32_t bs = SIZES[s];
		WRB_SCSI_OUT o;
		uint8_t r[WRB_SCSI_RESP_MAX];
		uint8_t c10[10] = {0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0};
		uint8_t c16[16] = {0x9E, 0x10, 0};

		/* a 1 GiB disk: the last LBA and the block length, the same bytes of disk at both sizes */
		{
			WRB_SCSI_DISK d = disk_bytes(bs, GIB);

			run_ready(c10, 10, &d, &o, r);
			WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 8u);
			WRT_CHECK_U64(WrbScsiBe32(r), GIB / bs - 1u);
			WRT_CHECK_U64(WrbScsiBe32(r + 4), bs);
			c16[13] = 32;
			c16[10] = 0;
			c16[11] = 0;
			c16[12] = 0;
			run_ready(c16, 16, &d, &o, r);
			WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 32u);
			WRT_CHECK_U64(WrbScsiBe64(r), GIB / bs - 1u);
			WRT_CHECK_U64(WrbScsiBe32(r + 8), bs);
			WRT_CHECK((r[12] & 0x3F) == 0);   /* no protection information */
			WRT_CHECK((r[13] & 0x0F) == 0);   /* the physical block is the logical block: exponent 0 */
			WRT_CHECK((r[14] & 0xC0) == 0xC0); /* LBPME and LBPRZ: the disk is thin and unmapped blocks read zero */
			WRT_CHECK((r[14] & 0x3F) == 0 && r[15] == 0); /* lowest aligned LBA 0 */
		}
		/* 32 TiB: more than 2^32 blocks at both sizes, READ CAPACITY (10) saturates and the client asks for (16), which has the number */
		{
			WRB_SCSI_DISK d = disk_bytes(bs, 32ull * 1024u * GIB);

			run_ready(c10, 10, &d, &o, r);
			WRT_CHECK(o.resp_len == 8u);
			WRT_CHECK_U64(WrbScsiBe32(r), 0xFFFFFFFFu);
			WRT_CHECK_U64(WrbScsiBe32(r + 4), bs);
			run_ready(c16, 16, &d, &o, r);
			WRT_CHECK_U64(WrbScsiBe64(r), 32ull * 1024u * GIB / bs - 1u);
			WRT_CHECK_U64(WrbScsiBe32(r + 8), bs);
		}
		/* exactly 2^32 blocks (16 TiB at 4096): the last LBA is 0xFFFFFFFF, which is what the saturated value says too */
		if (bs == 4096u) {
			WRB_SCSI_DISK d = disk_bytes(bs, 16ull * 1024u * GIB);

			run_ready(c10, 10, &d, &o, r);
			WRT_CHECK_U64(WrbScsiBe32(r), 0xFFFFFFFFu);
		}
	}
}

/* ---- the block limits page -------------------------------------------------------------------------------------------------- */

static void test_block_limits(void)
{
	unsigned s;
	uint64_t unmap_bytes[2] = {0, 0};
	uint64_t transfer_bytes[2] = {0, 0};

	for (s = 0; s < 2; s++) {
		uint32_t bs = SIZES[s];
		WRB_SCSI_DISK d = disk_bytes(bs, 64ull * GIB); /* more than 256 objects of 4 MiB: the unmap cap decides, not the disk */
		WRB_SCSI_OUT o;
		uint8_t r[WRB_SCSI_RESP_MAX];
		uint8_t inq[6] = {0x12, 0x01, 0xB0, 0, 64, 0};

		run_ready(inq, 6, &d, &o, r);
		WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 64u);
		WRT_CHECK(r[1] == 0xB0 && WrbScsiBe16(r + 2) == 0x3C);
		WRT_CHECK_U64(WrbScsiBe16(r + 6), d.object_size / bs);          /* optimal transfer length granularity: the object */
		WRT_CHECK_U64(WrbScsiBe32(r + 8), d.max_transfer / bs);         /* maximum transfer length */
		WRT_CHECK_U64(WrbScsiBe32(r + 20), 256ull * 4u * MIB / bs);     /* maximum unmap LBA count: 256 objects */
		WRT_CHECK_U64(WrbScsiBe32(r + 24), 1);                          /* one descriptor */
		WRT_CHECK_U64(WrbScsiBe32(r + 28), d.object_size / bs);         /* optimal unmap granularity */
		WRT_CHECK_U64(WrbScsiBe64(r + 36), d.max_transfer / bs);        /* maximum WRITE SAME length */
		unmap_bytes[s] = WrbScsiBe32(r + 20) * (uint64_t)bs;
		transfer_bytes[s] = WrbScsiBe32(r + 8) * (uint64_t)bs;
		/* a small disk: the cap is the disk */
		{
			WRB_SCSI_DISK small = disk_bytes(bs, 64u * MIB);

			run_ready(inq, 6, &small, &o, r);
			WRT_CHECK_U64(WrbScsiBe32(r + 20), (64u * MIB) / bs);
		}
		/* provisioning: thin, unmap and WRITE SAME(16) unmap, zeros after unmap */
		{
			uint8_t i2[6] = {0x12, 0x01, 0xB2, 0, 8, 0};

			run_ready(i2, 6, &d, &o, r);
			WRT_CHECK(o.resp_len == 8u && r[1] == 0xB2 && r[5] == 0xC4 && r[6] == 0x02);
		}
	}
	WRT_CHECK_U64(unmap_bytes[0], unmap_bytes[1]);       /* the same bytes at both sizes */
	WRT_CHECK_U64(transfer_bytes[0], transfer_bytes[1]);
}

/* ---- the cap of one UNMAP --------------------------------------------------------------------------------------------------- */

static size_t unmap_list1(uint8_t *p, uint64_t lba, uint32_t blocks)
{
	memset(p, 0, 24);
	p[1] = 22;
	p[3] = 16;
	put_be64(p + 8, lba);
	put_be32(p + 16, blocks);
	return 24;
}

static void unmap_one(const WRB_SCSI_DISK *d, uint64_t lba, uint32_t blocks, WRB_SCSI_OUT *o)
{
	uint8_t l[24];
	uint8_t c[10] = {0x42, 0, 0, 0, 0, 0, 0, 0, 24, 0};
	uint8_t r[WRB_SCSI_RESP_MAX];
	size_t n = unmap_list1(l, lba, blocks);

	run(c, 10, d, WRB_LU_READY, l, (uint32_t)n, 0, o, r);
}

static void test_unmap_cap(void)
{
	unsigned s;

	for (s = 0; s < 2; s++) {
		uint32_t bs = SIZES[s];
		WRB_SCSI_DISK d = disk_bytes(bs, 64ull * GIB);
		uint64_t cap = WrbScsiUnmapMaxBlocks(&d);
		WRB_SCSI_OUT o;

		WRT_CHECK_U64(cap, 256ull * d.object_size / bs);
		WRT_CHECK_U64(cap * bs, 1u * GIB); /* 256 objects of 4 MiB */
		/* the largest command queues, at the start and at the end of the disk */
		unmap_one(&d, 0, (uint32_t)cap, &o);
		WRT_CHECK(is_io(&o, WRB_SCIO_DISCARD, 0, 0, cap * bs));
		unmap_one(&d, d.block_count - cap, (uint32_t)cap, &o);
		WRT_CHECK(is_io(&o, WRB_SCIO_DISCARD, d.block_count - cap, (d.block_count - cap) * bs, cap * bs));
		/* one block more: INVALID FIELD IN PARAMETER LIST, what the page promised */
		unmap_one(&d, 0, (uint32_t)cap + 1u, &o);
		WRT_CHECK(o.disposition == WRB_SCD_CHECK && o.key == 5 && o.asc == 0x26 && o.ascq == 0);
		unmap_one(&d, 8, 0xFFFFFFFFu, &o); /* more than the disk: out of range, not "too many" */
		WRT_CHECK(o.disposition == WRB_SCD_CHECK && o.key == 5 && o.asc == 0x21);
		/* out of the disk is still an out-of-range error, ahead of the cap */
		unmap_one(&d, d.block_count, 1, &o);
		WRT_CHECK(o.disposition == WRB_SCD_CHECK && o.asc == 0x21 && o.info_valid);
		unmap_one(&d, d.block_count - 5u, 6u, &o);
		WRT_CHECK(o.disposition == WRB_SCD_CHECK && o.asc == 0x21);
		/* a descriptor of zero blocks is nothing, whatever the cap */
		unmap_one(&d, 3, 0, &o);
		WRT_CHECK(o.disposition == WRB_SCD_GOOD);

		/* other object sizes: the cap follows the object (64 KiB objects: 16 MiB, 32 MiB objects: 8 GiB), never beyond 32 bits of blocks, never below one */
		d.object_size = 64u * 1024u;
		WRT_CHECK_U64(WrbScsiUnmapMaxBlocks(&d), 256ull * 64u * KIB / bs);
		d.object_size = 32u * 1024u * 1024u;
		WRT_CHECK_U64(WrbScsiUnmapMaxBlocks(&d), 256ull * 32u * MIB / bs);
		d.object_size = 0u; /* unknown: the default object */
		WRT_CHECK_U64(WrbScsiUnmapMaxBlocks(&d), 256ull * 4u * MIB / bs);
		{ /* the block-limits page counts in the same object: cap and granularity are consistent (a published disk never has 0, but a hand-made one must not disagree with itself) */
			uint8_t inq[6] = {0x12, 0x01, 0xB0, 0, 64, 0};
			WRB_SCSI_OUT ob;
			uint8_t rb[WRB_SCSI_RESP_MAX];

			run_ready(inq, 6, &d, &ob, rb);
			WRT_CHECK_U64(WrbScsiBe32(rb + 20), 256ull * 4u * MIB / bs);
			WRT_CHECK_U64(WrbScsiBe32(rb + 28), 4u * MIB / bs);
			WRT_CHECK_U64(WrbScsiBe16(rb + 6), 4u * MIB / bs);
		}
		{
			WRB_SCSI_DISK t = d;

			t.object_size = 0x80000000u; /* 256 objects of 2 GiB, counted in one-byte blocks, would not fit the page's 32-bit field */
			t.block_size = 1u;
			t.block_count = 0xFFFFFFFFFFFFull;
			WRT_CHECK_U64(WrbScsiUnmapMaxBlocks(&t), 0xFFFFFFFFull);
		}
		d = disk_bytes(bs, bs);                                  /* a one-block disk */
		WRT_CHECK_U64(WrbScsiUnmapMaxBlocks(&d), 1u);
		d.block_size = 0; /* a disk the decoder would refuse to serve at all: the helper still divides by something */
		WRT_CHECK(WrbScsiUnmapMaxBlocks(&d) >= 1u);
	}
}

/* ---- WRITE SAME ------------------------------------------------------------------------------------------------------------- */

static void test_write_same(void)
{
	unsigned s;

	for (s = 0; s < 2; s++) {
		uint32_t bs = SIZES[s];
		WRB_SCSI_DISK d = disk_bytes(bs, 256u * MIB);
		uint8_t c[16];
		uint8_t *zero = (uint8_t *)calloc(1, 2u * 4096u);
		WRB_SCSI_OUT o;
		uint8_t r[WRB_SCSI_RESP_MAX];

		if (zero == NULL)
			exit(2);
		memset(c, 0, sizeof(c));
		c[0] = 0x93;
		c[1] = 0x08; /* UNMAP */
		put_be64(c + 2, 100);
		put_be32(c + 10, 64);
		run(c, 16, &d, WRB_LU_READY, zero, bs, 0, &o, r);
		WRT_CHECK(is_io(&o, WRB_SCIO_DISCARD, 100, 100ull * bs, 64ull * bs));
		c[1] = 0; /* zeroes */
		run(c, 16, &d, WRB_LU_READY, zero, bs, 0, &o, r);
		WRT_CHECK(is_io(&o, WRB_SCIO_WRITE_ZEROES, 100, 100ull * bs, 64ull * bs));
		/* the payload is one block: a byte short is not a block; a bigger SRB is fine (the extra is ignored) */
		run(c, 16, &d, WRB_LU_READY, zero, bs - 1u, 0, &o, r);
		WRT_CHECK(o.disposition == WRB_SCD_SRB && o.srb_code == WRB_SCS_DATA_OVERRUN);
		run(c, 16, &d, WRB_LU_READY, zero, 512u, 0, &o, r); /* a 512-byte sector: a block at 512, an eighth of one at 4096 */
		WRT_CHECK(bs == 512u ? o.disposition == WRB_SCD_IO : (o.disposition == WRB_SCD_SRB && o.srb_code == WRB_SCS_DATA_OVERRUN));
		run(c, 16, &d, WRB_LU_READY, zero, 2u * 4096u, 0, &o, r);
		WRT_CHECK(o.disposition == WRB_SCD_IO);
		/* a non-zero byte anywhere in the block: not supported (zeroes and unmap only) */
		zero[bs - 1u] = 1;
		run(c, 16, &d, WRB_LU_READY, zero, bs, 0, &o, r);
		WRT_CHECK(o.disposition == WRB_SCD_CHECK && o.asc == 0x24);
		zero[bs - 1u] = 0;
		zero[bs] = 1; /* a byte after the block is not part of it */
		run(c, 16, &d, WRB_LU_READY, zero, 2u * 4096u, 0, &o, r);
		WRT_CHECK(o.disposition == WRB_SCD_IO);
		/* the count is bounded by MaxTransfer / block size (the page says so), and a count of zero by WSNZ */
		put_be32(c + 10, d.max_transfer / bs);
		run(c, 16, &d, WRB_LU_READY, zero, bs, 0, &o, r);
		WRT_CHECK(o.disposition == WRB_SCD_IO && o.length == d.max_transfer);
		put_be32(c + 10, d.max_transfer / bs + 1u);
		run(c, 16, &d, WRB_LU_READY, zero, bs, 0, &o, r);
		WRT_CHECK(o.disposition == WRB_SCD_CHECK && o.asc == 0x24);
		put_be32(c + 10, 0);
		run(c, 16, &d, WRB_LU_READY, zero, bs, 0, &o, r);
		WRT_CHECK(o.disposition == WRB_SCD_CHECK && o.asc == 0x24);
		free(zero);
	}
}

/* ---- flush ------------------------------------------------------------------------------------------------------------------ */

static void test_flush(void)
{
	unsigned s;

	for (s = 0; s < 2; s++) {
		uint32_t bs = SIZES[s];
		WRB_SCSI_DISK d = disk_bytes(bs, 64u * MIB);
		WRB_SCSI_OUT o;
		uint8_t c10[10] = {0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0};
		uint8_t c16[16] = {0x91, 0};
		uint8_t r[WRB_SCSI_RESP_MAX];

		/* SYNCHRONIZE CACHE is the whole-disk barrier at both sizes: a flush with no range, whatever the CDB says */
		put_be32(c10 + 2, 7);
		c10[8] = 3;
		run(c10, 10, &d, WRB_LU_READY, NULL, 0, 0, &o, r);
		WRT_CHECK(is_io(&o, WRB_SCIO_FLUSH, 0, 0, 0));
		put_be64(c16 + 2, 7);
		put_be32(c16 + 10, 3);
		run(c16, 16, &d, WRB_LU_READY, NULL, 0, 0, &o, r);
		WRT_CHECK(is_io(&o, WRB_SCIO_FLUSH, 0, 0, 0));
		/* both sizes: FUA on a write is accepted and changes nothing (a completed write is durable); DPO likewise */
		{
			uint8_t w[10] = {OP_WRITE10, 0x18, 0, 0, 0, 1, 0, 0, 2, 0}; /* DPO | FUA */
			uint8_t *b = (uint8_t *)calloc(1, 2u * bs);

			if (b == NULL)
				exit(2);
			run(w, 10, &d, WRB_LU_READY, b, 2u * bs, 0, &o, r);
			WRT_CHECK(is_io(&o, WRB_SCIO_WRITE, 1, 1ull * bs, 2ull * bs));
			free(b);
		}
		/* the write cache the disk reports is none (O5): MODE SENSE caching page, WCE (byte 2 of the page, bit 2) clear */
		{
			uint8_t ms[10] = {0x5A, 0, 0x08, 0, 0, 0, 0, 0, 64, 0};

			run_ready(ms, 10, &d, &o, r);
			WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 28u && r[8] == 0x08 && (r[10] & 0x04) == 0);
		}
	}
}

/* ---- disks whose byte length does not fit ------------------------------------------------------------------------------------ */

static void test_huge(void)
{
	/* a block count the cluster could never make real, but one that the arithmetic must not wrap on: at 4096, LBA 2^52 is byte 2^64 */
	WRB_SCSI_DISK d = mk_disk(4096u, 1ull << 53);
	WRB_SCSI_OUT o;
	uint8_t c[16];
	size_t n;

	WRT_CHECK(rw_cdb(OP_READ16, 1ull << 52, 1, c, &n));
	io(c, n, &d, 4096u, &o);
	WRT_CHECK(o.disposition == WRB_SCD_SRB && o.srb_code == WRB_SCS_INVALID_REQUEST); /* not queued, not wrapped to byte 0 */
	WRT_CHECK(rw_cdb(OP_READ16, (1ull << 52) - 1u, 1, c, &n));
	io(c, n, &d, 4096u, &o);
	WRT_CHECK(is_io(&o, WRB_SCIO_READ, (1ull << 52) - 1u, ((1ull << 52) - 1u) * 4096ull, 4096));
	/* a disk of 2^63 bytes at 512: the last block is at byte 2^63 - 512 */
	d = mk_disk(512u, 1ull << 54);
	WRT_CHECK(rw_cdb(OP_WRITE16, (1ull << 54) - 1u, 1, c, &n));
	io(c, n, &d, 512u, &o);
	WRT_CHECK(is_io(&o, WRB_SCIO_WRITE, (1ull << 54) - 1u, ((1ull << 54) - 1u) * 512ull, 512));
}

int main(void)
{
	test_equivalence();
	test_edges();
	test_misaligned();
	test_transfer_limit();
	test_capacity();
	test_block_limits();
	test_unmap_cap();
	test_write_same();
	test_flush();
	test_huge();
	return wrt_finish();
}
