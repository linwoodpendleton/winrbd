/* SPDX-License-Identifier: MIT */
/*
 * test_wrbscsi_rw - the commands that touch the medium, through the pure decoder (docs/design/windows-driver.md 7.1 and 7.2): READ and
 * WRITE (6, 10, 12, 16) at 512 and 4096 bytes per block; the 64-bit length and range rules in the order of 7.2 (CDB length, reserved
 * fields, range before the zero-length shortcut, byte arithmetic with overflow, MaxTransfer, the SRB's transfer length, read-only);
 * READ (6) with a count of zero = 256; SYNCHRONIZE CACHE; UNMAP (one descriptor, every length field of the parameter list);
 * WRITE SAME (16) (unmap or zero block only); VERIFY; data direction; and a seeded random sweep of the invariants (what the decoder
 * lets through to the engine is always whole blocks, inside the disk, at most MaxTransfer, exactly the length the SRB owns).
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

/* A read or write CDB of any of the eight forms; returns its length. For the 6-byte forms lba is 21 bits and blocks is 0..256 (256 is coded 0). */
static size_t rw_cdb(uint8_t op, uint64_t lba, uint64_t blocks, uint8_t *c)
{
	memset(c, 0, 16);
	c[0] = op;
	switch (op) {
	case OP_READ6:
	case OP_WRITE6:
		c[1] = (uint8_t)((lba >> 16) & 0x1F);
		c[2] = (uint8_t)(lba >> 8);
		c[3] = (uint8_t)lba;
		c[4] = (uint8_t)(blocks == 256 ? 0 : blocks);
		return 6;
	case OP_READ10:
	case OP_WRITE10:
		put_be32(c + 2, (uint32_t)lba);
		c[7] = (uint8_t)(blocks >> 8);
		c[8] = (uint8_t)blocks;
		return 10;
	case OP_READ12:
	case OP_WRITE12:
		put_be32(c + 2, (uint32_t)lba);
		put_be32(c + 6, (uint32_t)blocks);
		return 12;
	default:
		put_be64(c + 2, lba);
		put_be32(c + 10, (uint32_t)blocks);
		return 16;
	}
}

static int is_write_op(uint8_t op)
{
	return op == OP_WRITE6 || op == OP_WRITE10 || op == OP_WRITE12 || op == OP_WRITE16;
}

/* data-out bytes the SRB would hold: a pattern, so that a decoder that read them would show it */
static uint8_t *buf_of(size_t n)
{
	uint8_t *b = (uint8_t *)malloc(n + 1u);
	size_t i;

	if (b == NULL)
		exit(2);
	for (i = 0; i < n; i++)
		b[i] = (uint8_t)(i * 7u + 1u);
	return b;
}

static void io(const uint8_t *cdb, size_t n, const WRB_SCSI_DISK *d, uint32_t data_len, uint32_t dir, WRB_SCSI_OUT *o)
{
	uint8_t r[WRB_SCSI_RESP_MAX];
	uint8_t *b = buf_of(data_len);

	run(cdb, n, d, WRB_LU_READY, b, data_len, dir, o, r);
	free(b);
}

static int is_io(const WRB_SCSI_OUT *o, uint32_t kind, uint64_t lba, uint64_t off, uint64_t len)
{
	return o->disposition == WRB_SCD_IO && o->io_kind == kind && o->lba == lba && o->offset == off && o->length == len;
}

static int is_srb(const WRB_SCSI_OUT *o, uint32_t code)
{
	return o->disposition == WRB_SCD_SRB && o->srb_code == code;
}

static void test_basic_forms(void)
{
	static const uint8_t ops[] = {OP_READ6, OP_READ10, OP_READ12, OP_READ16, OP_WRITE6, OP_WRITE10, OP_WRITE12, OP_WRITE16};
	static const uint32_t sizes[] = {512, 4096};
	size_t s, i;

	for (s = 0; s < 2; s++) {
		uint32_t bs = sizes[s];
		WRB_SCSI_DISK d = mk_disk(bs, 1u << 20);

		for (i = 0; i < sizeof(ops); i++) {
			uint8_t c[16];
			WRB_SCSI_OUT o;
			size_t n;
			uint32_t kind = is_write_op(ops[i]) ? WRB_SCIO_WRITE : WRB_SCIO_READ;

			n = rw_cdb(ops[i], 100, 8, c);
			io(c, n, &d, 8 * bs, 0, &o);
			WRT_CHECK(is_io(&o, kind, 100, 100ull * bs, 8ull * bs));
			/* the largest transfer: MaxTransfer exactly (the 6-byte forms reach 256 blocks at most) */
			{
				uint32_t mb = d.max_transfer / bs;

				if ((ops[i] == OP_READ6 || ops[i] == OP_WRITE6) && mb > 256u)
					mb = 256u;
				n = rw_cdb(ops[i], 7, mb, c);
				io(c, n, &d, mb * bs, 0, &o);
				WRT_CHECK(is_io(&o, kind, 7, 7ull * bs, (uint64_t)mb * bs));
			}
			/* ... and one block more is refused as a request, not queued */
			if (ops[i] != OP_READ6 && ops[i] != OP_WRITE6) {
				n = rw_cdb(ops[i], 7, d.max_transfer / bs + 1, c);
				io(c, n, &d, d.max_transfer + bs, 0, &o);
				WRT_CHECK(is_srb(&o, WRB_SCS_INVALID_REQUEST));
			}
			/* the last block of the disk, and the first */
			n = rw_cdb(ops[i], d.block_count - 1, 1, c);
			io(c, n, &d, bs, 0, &o);
			WRT_CHECK(is_io(&o, kind, d.block_count - 1, (d.block_count - 1) * bs, bs));
			n = rw_cdb(ops[i], 0, 1, c);
			io(c, n, &d, bs, 0, &o);
			WRT_CHECK(is_io(&o, kind, 0, 0, bs));
		}
	}
}

static void test_six_byte(void)
{
	uint32_t bs;

	for (bs = 512; bs <= 4096; bs *= 8) {
		WRB_SCSI_DISK d = mk_disk(bs, 1u << 24);
		uint8_t c[16];
		WRB_SCSI_OUT o;

		/* a count of zero is 256 blocks, not "nothing" */
		memset(c, 0, 16);
		c[0] = OP_READ6;
		c[3] = 9;
		io(c, 6, &d, 256 * bs, 0, &o);
		WRT_CHECK(is_io(&o, WRB_SCIO_READ, 9, 9ull * bs, 256ull * bs));
		io(c, 6, &d, 0, 0, &o);
		WRT_CHECK(is_srb(&o, WRB_SCS_DATA_OVERRUN)); /* the SRB must own 256 blocks */
		c[0] = OP_WRITE6;
		io(c, 6, &d, 256 * bs, 0, &o);
		WRT_CHECK(is_io(&o, WRB_SCIO_WRITE, 9, 9ull * bs, 256ull * bs));
		/* count 255 and 1 */
		c[4] = 255;
		io(c, 6, &d, 255 * bs, 0, &o);
		WRT_CHECK(is_io(&o, WRB_SCIO_WRITE, 9, 9ull * bs, 255ull * bs));
		c[4] = 1;
		io(c, 6, &d, bs, 0, &o);
		WRT_CHECK(is_io(&o, WRB_SCIO_WRITE, 9, 9ull * bs, bs));
		/* the 21-bit LBA, with the obsolete LUN bits of byte 1 set (ignored) */
		c[1] = 0xE0 | 0x1F;
		c[2] = 0xFF;
		c[3] = 0xFF;
		io(c, 6, &d, bs, 0, &o);
		WRT_CHECK(is_io(&o, WRB_SCIO_WRITE, 0x1FFFFF, 0x1FFFFFull * bs, bs));
		/* READ(6) has no protection field: byte 1 bits 7..5 are not an error */
		c[0] = OP_READ6;
		io(c, 6, &d, bs, 0, &o);
		WRT_CHECK(o.disposition == WRB_SCD_IO);
	}
	/* the 6-byte form at the end of a small disk: 256 blocks do not fit in 255 */
	{
		WRB_SCSI_DISK d = mk_disk(512, 255);
		uint8_t c[16];
		WRB_SCSI_OUT o;

		memset(c, 0, 16);
		c[0] = OP_READ6;
		io(c, 6, &d, 256 * 512, 0, &o);
		WRT_CHECK(is_check(&o, 5, 0x21, 0) && o.info_valid && o.info == 0);
	}
}

static void test_zero_length_and_range(void)
{
	WRB_SCSI_DISK d = mk_disk(512, 1000);
	uint8_t c[16];
	WRB_SCSI_OUT o;
	size_t n;
	static const uint8_t ops[] = {OP_READ10, OP_READ12, OP_READ16, OP_WRITE10, OP_WRITE12, OP_WRITE16};
	size_t i;

	for (i = 0; i < sizeof(ops); i++) {
		/* zero blocks: success with no I/O, anywhere up to and including one past the end ... */
		n = rw_cdb(ops[i], 5, 0, c);
		io(c, n, &d, 0, 0, &o);
		WRT_CHECK(o.disposition == WRB_SCD_GOOD);
		io(c, n, &d, 4096, 0, &o); /* the SRB's length is not looked at for zero blocks */
		WRT_CHECK(o.disposition == WRB_SCD_GOOD);
		n = rw_cdb(ops[i], 1000, 0, c);
		io(c, n, &d, 0, 0, &o);
		WRT_CHECK(o.disposition == WRB_SCD_GOOD);
		/* ... but not beyond it: the range test is BEFORE the zero-length shortcut */
		n = rw_cdb(ops[i], 1001, 0, c);
		io(c, n, &d, 0, 0, &o);
		WRT_CHECK(is_check(&o, 5, 0x21, 0) && o.info_valid && o.info == 1001);
		/* the last block is in, the next is out, a transfer that crosses the end is out */
		n = rw_cdb(ops[i], 999, 1, c);
		io(c, n, &d, 512, 0, &o);
		WRT_CHECK(o.disposition == WRB_SCD_IO);
		n = rw_cdb(ops[i], 1000, 1, c);
		io(c, n, &d, 512, 0, &o);
		WRT_CHECK(is_check(&o, 5, 0x21, 0) && o.info == 1000);
		n = rw_cdb(ops[i], 999, 2, c);
		io(c, n, &d, 1024, 0, &o);
		WRT_CHECK(is_check(&o, 5, 0x21, 0) && o.info == 999);
		n = rw_cdb(ops[i], 0, 1001, c);
		io(c, n, &d, 1001 * 512, 0, &o);
		WRT_CHECK(is_check(&o, 5, 0x21, 0) && o.info == 0);
	}
	/* wrap-around attempts: lba + blocks overflows 64 bits, blocks is the largest, lba is the largest */
	n = rw_cdb(OP_READ16, UINT64_MAX, 1, c);
	io(c, n, &d, 512, 0, &o);
	WRT_CHECK(is_check(&o, 5, 0x21, 0) && !o.info_valid); /* INFORMATION cannot hold it: VALID stays 0 */
	n = rw_cdb(OP_READ16, UINT64_MAX, 0, c);
	io(c, n, &d, 0, 0, &o);
	WRT_CHECK(is_check(&o, 5, 0x21, 0));
	n = rw_cdb(OP_READ16, UINT64_MAX - 1, 2, c);
	io(c, n, &d, 1024, 0, &o);
	WRT_CHECK(is_check(&o, 5, 0x21, 0));
	n = rw_cdb(OP_READ16, 1ull << 63, 0xFFFFFFFFu, c);
	io(c, n, &d, 0, 0, &o);
	WRT_CHECK(is_check(&o, 5, 0x21, 0));
	n = rw_cdb(OP_READ12, 0, 0xFFFFFFFFu, c);
	io(c, n, &d, 0, 0, &o);
	WRT_CHECK(is_check(&o, 5, 0x21, 0));
	n = rw_cdb(OP_WRITE12, 0xFFFFFFFFu, 0xFFFFFFFFu, c);
	io(c, n, &d, 0, 0, &o);
	WRT_CHECK(is_check(&o, 5, 0x21, 0) && o.info_valid && o.info == 0xFFFFFFFFu);
}

static void test_big_disks(void)
{
	/* 512 TiB of 512-byte blocks: offsets beyond 2^32 and 2^48 are exact */
	WRB_SCSI_DISK d = mk_disk(512, 1ull << 40);
	uint8_t c[16];
	WRB_SCSI_OUT o;
	size_t n;

	n = rw_cdb(OP_READ16, (1ull << 40) - 10, 10, c);
	io(c, n, &d, 5120, 0, &o);
	WRT_CHECK(is_io(&o, WRB_SCIO_READ, (1ull << 40) - 10, ((1ull << 40) - 10) * 512ull, 5120));
	WRT_CHECK(o.offset > (1ull << 48));
	n = rw_cdb(OP_READ16, (1ull << 40) - 10, 11, c);
	io(c, n, &d, 5632, 0, &o);
	WRT_CHECK(is_check(&o, 5, 0x21, 0) && !o.info_valid);
	/* a disk whose byte size would overflow 64 bits (a core that never reports one, but the arithmetic must hold): refused, not wrapped */
	d = mk_disk(4096, 1ull << 60);
	n = rw_cdb(OP_READ16, 1ull << 58, 1, c);
	io(c, n, &d, 4096, 0, &o);
	WRT_CHECK(is_srb(&o, WRB_SCS_INVALID_REQUEST));
	n = rw_cdb(OP_WRITE16, (1ull << 52) - 1, 1, c); /* the largest LBA whose byte offset still fits */
	io(c, n, &d, 4096, 0, &o);
	WRT_CHECK(is_io(&o, WRB_SCIO_WRITE, (1ull << 52) - 1, ((1ull << 52) - 1) * 4096ull, 4096));
}

static void test_srb_length(void)
{
	WRB_SCSI_DISK d = mk_disk(512, 1000);
	uint8_t c[16];
	WRB_SCSI_OUT o;
	size_t n = rw_cdb(OP_WRITE10, 10, 8, c);

	io(c, n, &d, 4096, 0, &o);
	WRT_CHECK(o.disposition == WRB_SCD_IO);
	io(c, n, &d, 4095, 0, &o);
	WRT_CHECK(is_srb(&o, WRB_SCS_DATA_OVERRUN));
	io(c, n, &d, 4097, 0, &o);
	WRT_CHECK(is_srb(&o, WRB_SCS_DATA_OVERRUN));
	io(c, n, &d, 0, 0, &o);
	WRT_CHECK(is_srb(&o, WRB_SCS_DATA_OVERRUN));
	io(c, n, &d, 0xFFFFFFFFu, 0, &o); /* a length that would wrap a 32-bit sum */
	WRT_CHECK(is_srb(&o, WRB_SCS_DATA_OVERRUN));
	/* the length mismatch is judged before write-protect (7.2 rule order) */
	d.read_only = 1;
	io(c, n, &d, 4095, 0, &o);
	WRT_CHECK(is_srb(&o, WRB_SCS_DATA_OVERRUN));
}

static void test_read_only_and_direction(void)
{
	WRB_SCSI_DISK d = mk_disk(512, 1000);
	uint8_t c[16];
	WRB_SCSI_OUT o;
	size_t n;

	d.read_only = 1;
	n = rw_cdb(OP_WRITE10, 10, 8, c);
	io(c, n, &d, 4096, 0, &o);
	WRT_CHECK(is_check(&o, 7, 0x27, 0)); /* DATA PROTECT, WRITE PROTECTED */
	n = rw_cdb(OP_WRITE10, 10, 0, c);
	io(c, n, &d, 0, 0, &o);
	WRT_CHECK(o.disposition == WRB_SCD_GOOD);
	n = rw_cdb(OP_READ10, 10, 8, c);
	io(c, n, &d, 4096, 0, &o);
	WRT_CHECK(o.disposition == WRB_SCD_IO && o.io_kind == WRB_SCIO_READ);
	d.read_only = 0;

	/* direction: only a flag that says the opposite is refused; "both" and "none" are unspecified */
	n = rw_cdb(OP_READ10, 10, 8, c);
	io(c, n, &d, 4096, WRB_DIR_OUT, &o);
	WRT_CHECK(is_srb(&o, WRB_SCS_INVALID_REQUEST));
	io(c, n, &d, 4096, WRB_DIR_IN, &o);
	WRT_CHECK(o.disposition == WRB_SCD_IO);
	io(c, n, &d, 4096, WRB_DIR_IN | WRB_DIR_OUT, &o);
	WRT_CHECK(o.disposition == WRB_SCD_IO);
	n = rw_cdb(OP_WRITE10, 10, 8, c);
	io(c, n, &d, 4096, WRB_DIR_IN, &o);
	WRT_CHECK(is_srb(&o, WRB_SCS_INVALID_REQUEST));
	io(c, n, &d, 4096, WRB_DIR_OUT, &o);
	WRT_CHECK(o.disposition == WRB_SCD_IO);
}

static void test_reserved_fields(void)
{
	WRB_SCSI_DISK d = mk_disk(512, 1000);
	uint8_t c[16];
	WRB_SCSI_OUT o;
	size_t n;
	static const uint8_t ops[] = {OP_READ10, OP_READ12, OP_READ16, OP_WRITE10, OP_WRITE12, OP_WRITE16};
	size_t i;

	for (i = 0; i < sizeof(ops); i++) {
		n = rw_cdb(ops[i], 10, 8, c);
		c[1] = 0x20; /* RDPROTECT / WRPROTECT: no protection information on this disk */
		io(c, n, &d, 4096, 0, &o);
		WRT_CHECK(is_check(&o, 5, 0x24, 0));
		c[1] = 0x18; /* DPO and FUA: accepted (a completed write is durable, there is no cache to bypass) */
		io(c, n, &d, 4096, 0, &o);
		WRT_CHECK(o.disposition == WRB_SCD_IO);
		c[1] = 0x02; /* FUA_NV */
		io(c, n, &d, 4096, 0, &o);
		WRT_CHECK(o.disposition == WRB_SCD_IO);
	}
}

static void test_not_ready(void)
{
	WRB_SCSI_DISK d = mk_disk(512, 1000);
	uint8_t c[16];
	WRB_SCSI_OUT o;
	uint8_t r[WRB_SCSI_RESP_MAX];
	size_t n = rw_cdb(OP_READ10, 10, 8, c);
	uint8_t *b = buf_of(4096);

	run(c, n, NULL, WRB_LU_ABSENT, b, 4096, 0, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x25, 0));
	run(c, n, &d, WRB_LU_NOT_READY, b, 4096, 0, &o, r);
	WRT_CHECK(is_check(&o, 2, 0x04, 0x03));
	run(c, n, NULL, WRB_LU_READY, b, 4096, 0, &o, r);
	WRT_CHECK(is_check(&o, 2, 0x04, 0x03));
	free(b);
}

static void test_sync_cache(void)
{
	WRB_SCSI_DISK d = mk_disk(512, 1000);
	uint8_t c10[10] = {0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0};
	uint8_t c16[16] = {0x91, 0};
	WRB_SCSI_OUT o;

	/* a barrier is always the whole disk: zero blocks (= to the end), a range, an immediate flush: all FLUSH, range zeroed */
	io(c10, 10, &d, 0, 0, &o);
	WRT_CHECK(is_io(&o, WRB_SCIO_FLUSH, 0, 0, 0));
	c10[1] = 0x02; /* IMMED */
	c10[5] = 20;
	c10[8] = 8;
	io(c10, 10, &d, 0, 0, &o);
	WRT_CHECK(is_io(&o, WRB_SCIO_FLUSH, 0, 0, 0));
	put_be32(c10 + 2, 1000);
	c10[7] = 0;
	c10[8] = 0;
	io(c10, 10, &d, 0, 0, &o);
	WRT_CHECK(o.disposition == WRB_SCD_IO && o.io_kind == WRB_SCIO_FLUSH); /* zero blocks at the end: still a flush */
	put_be32(c10 + 2, 1001);
	io(c10, 10, &d, 0, 0, &o);
	WRT_CHECK(is_check(&o, 5, 0x21, 0) && o.info == 1001);
	put_be32(c10 + 2, 999);
	c10[8] = 2;
	io(c10, 10, &d, 0, 0, &o);
	WRT_CHECK(is_check(&o, 5, 0x21, 0) && o.info == 999);
	c10[8] = 1;
	io(c10, 10, &d, 0, 0, &o);
	WRT_CHECK(o.disposition == WRB_SCD_IO);
	put_be64(c16 + 2, 0);
	put_be32(c16 + 10, 0);
	io(c16, 16, &d, 0, 0, &o);
	WRT_CHECK(is_io(&o, WRB_SCIO_FLUSH, 0, 0, 0));
	put_be64(c16 + 2, 1ull << 40);
	io(c16, 16, &d, 0, 0, &o);
	WRT_CHECK(is_check(&o, 5, 0x21, 0) && !o.info_valid);
	put_be64(c16 + 2, 0);
	put_be32(c16 + 10, 0xFFFFFFFFu);
	io(c16, 16, &d, 0, 0, &o);
	WRT_CHECK(is_check(&o, 5, 0x21, 0));
	/* a read-only disk has nothing to flush: success without a round trip */
	d.read_only = 1;
	put_be32(c16 + 10, 0);
	io(c16, 16, &d, 0, 0, &o);
	WRT_CHECK(o.disposition == WRB_SCD_GOOD);
}

/* An UNMAP parameter list with header lengths as given and `ndesc` descriptors (lba, blocks) from the arrays. */
static size_t unmap_list(uint8_t *p, uint32_t unmap_len, uint32_t bddl, unsigned ndesc, const uint64_t *lbas, const uint32_t *cnts)
{
	unsigned i;

	memset(p, 0, 8u + 16u * ndesc);
	p[0] = (uint8_t)(unmap_len >> 8);
	p[1] = (uint8_t)unmap_len;
	p[2] = (uint8_t)(bddl >> 8);
	p[3] = (uint8_t)bddl;
	for (i = 0; i < ndesc; i++) {
		put_be64(p + 8 + 16 * i, lbas[i]);
		put_be32(p + 16 + 16 * i, cnts[i]);
	}
	return 8u + 16u * ndesc;
}

static void unmap_run(const WRB_SCSI_DISK *d, uint8_t cdb1, uint32_t plen, const uint8_t *list, uint32_t list_len, uint32_t dir, WRB_SCSI_OUT *o)
{
	uint8_t c[10] = {0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0};
	uint8_t r[WRB_SCSI_RESP_MAX];

	c[1] = cdb1;
	c[7] = (uint8_t)(plen >> 8);
	c[8] = (uint8_t)plen;
	run(c, 10, d, WRB_LU_READY, list, list_len, dir, o, r);
}

static void test_unmap(void)
{
	uint32_t bs;

	for (bs = 512; bs <= 4096; bs *= 8) {
		WRB_SCSI_DISK d = mk_disk(bs, 1000);
		uint8_t l[8 + 16 * 3];
		uint64_t lba[3] = {10, 500, 600};
		uint32_t cnt[3] = {20, 5, 5};
		WRB_SCSI_OUT o;
		size_t n;

		/* one descriptor */
		n = unmap_list(l, 22, 16, 1, lba, cnt);
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n, 0, &o);
		WRT_CHECK(is_io(&o, WRB_SCIO_DISCARD, 10, 10ull * bs, 20ull * bs));
		/* the whole disk */
		lba[0] = 0;
		cnt[0] = 1000;
		n = unmap_list(l, 22, 16, 1, lba, cnt);
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n, 0, &o);
		WRT_CHECK(is_io(&o, WRB_SCIO_DISCARD, 0, 0, 1000ull * bs));
		/* more bytes in the SRB than the list says: the extra is ignored */
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n + 0, 0, &o);
		WRT_CHECK(o.disposition == WRB_SCD_IO);
		{
			uint8_t big[64];

			memset(big, 0xEE, sizeof(big));
			memcpy(big, l, n);
			unmap_run(&d, 0, (uint32_t)n, big, 64, 0, &o);
			WRT_CHECK(o.disposition == WRB_SCD_IO && o.length == 1000ull * bs);
		}
		/* past the end, crossing the end, wrapping */
		lba[0] = 1000;
		cnt[0] = 1;
		n = unmap_list(l, 22, 16, 1, lba, cnt);
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n, 0, &o);
		WRT_CHECK(is_check(&o, 5, 0x21, 0) && o.info == 1000);
		lba[0] = 999;
		cnt[0] = 2;
		n = unmap_list(l, 22, 16, 1, lba, cnt);
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n, 0, &o);
		WRT_CHECK(is_check(&o, 5, 0x21, 0) && o.info == 999);
		lba[0] = UINT64_MAX - 1;
		cnt[0] = 0xFFFFFFFFu;
		n = unmap_list(l, 22, 16, 1, lba, cnt);
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n, 0, &o);
		WRT_CHECK(is_check(&o, 5, 0x21, 0) && !o.info_valid);
		/* a descriptor of zero blocks is nothing to do (and is range-checked first) */
		lba[0] = 5;
		cnt[0] = 0;
		n = unmap_list(l, 22, 16, 1, lba, cnt);
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n, 0, &o);
		WRT_CHECK(o.disposition == WRB_SCD_GOOD);
		lba[0] = 1001;
		n = unmap_list(l, 22, 16, 1, lba, cnt);
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n, 0, &o);
		WRT_CHECK(is_check(&o, 5, 0x21, 0));
		lba[0] = 10;
		cnt[0] = 20;

		/* two descriptors: refused (the block-limits page says one) */
		n = unmap_list(l, 38, 32, 2, lba, cnt);
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n, 0, &o);
		WRT_CHECK(is_check(&o, 5, 0x26, 0)); /* INVALID FIELD IN PARAMETER LIST */
		/* a descriptor length that is not a multiple of 16, or short of one */
		n = unmap_list(l, 22, 15, 1, lba, cnt);
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n, 0, &o);
		WRT_CHECK(is_check(&o, 5, 0x26, 0));
		n = unmap_list(l, 22, 8, 1, lba, cnt);
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n, 0, &o);
		WRT_CHECK(is_check(&o, 5, 0x26, 0));
		/* an empty list is not an error */
		n = unmap_list(l, 6, 0, 0, lba, cnt);
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n, 0, &o);
		WRT_CHECK(o.disposition == WRB_SCD_GOOD);
		/* the descriptor data length says more than the SRB holds: PARAMETER LIST LENGTH ERROR (the list is cut short) */
		n = unmap_list(l, 22, 16, 1, lba, cnt);
		unmap_run(&d, 0, 20, l, 20, 0, &o); /* plen 20 < 8 + 16 */
		WRT_CHECK(is_check(&o, 5, 0x1A, 0));
		unmap_run(&d, 0, 7, l, 7, 0, &o); /* shorter than the header */
		WRT_CHECK(is_check(&o, 5, 0x1A, 0));
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n - 1, 0, &o); /* the SRB holds less than the CDB announces */
		WRT_CHECK(is_check(&o, 5, 0x1A, 0));
		unmap_run(&d, 0, (uint32_t)n, NULL, 0, 0, &o); /* no data buffer at all */
		WRT_CHECK(is_check(&o, 5, 0x1A, 0));
		/* parameter list length 0: no data, success */
		unmap_run(&d, 0, 0, NULL, 0, 0, &o);
		WRT_CHECK(o.disposition == WRB_SCD_GOOD);
		/* anchor */
		unmap_run(&d, 1, (uint32_t)n, l, (uint32_t)n, 0, &o);
		WRT_CHECK(is_check(&o, 5, 0x24, 0));
		/* direction */
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n, WRB_DIR_IN, &o);
		WRT_CHECK(is_srb(&o, WRB_SCS_INVALID_REQUEST));
		/* read-only, no unmap support */
		d.read_only = 1;
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n, 0, &o);
		WRT_CHECK(is_check(&o, 7, 0x27, 0));
		d.read_only = 0;
		d.unmap_supported = 0;
		unmap_run(&d, 0, (uint32_t)n, l, (uint32_t)n, 0, &o);
		WRT_CHECK(is_check(&o, 5, 0x20, 0));
	}
}

static void ws16(uint8_t *c, uint8_t flags, uint64_t lba, uint32_t blocks)
{
	memset(c, 0, 16);
	c[0] = 0x93;
	c[1] = flags;
	put_be64(c + 2, lba);
	put_be32(c + 10, blocks);
}

static void test_write_same(void)
{
	uint32_t bs;

	for (bs = 512; bs <= 4096; bs *= 8) {
		WRB_SCSI_DISK d = mk_disk(bs, 100000);
		uint8_t c[16];
		uint8_t zero_block[4096];
		uint8_t pat[4096];
		WRB_SCSI_OUT o;
		uint32_t maxb = d.max_transfer / bs;
		uint8_t r[WRB_SCSI_RESP_MAX];

		memset(zero_block, 0, sizeof(zero_block));
		memset(pat, 0, sizeof(pat));
		pat[bs - 1] = 1;

		/* a zero block: write zeroes; with UNMAP: discard */
		ws16(c, 0, 1000, 64);
		run(c, 16, &d, WRB_LU_READY, zero_block, bs, 0, &o, r);
		WRT_CHECK(is_io(&o, WRB_SCIO_WRITE_ZEROES, 1000, 1000ull * bs, 64ull * bs));
		ws16(c, 0x08, 1000, 64);
		run(c, 16, &d, WRB_LU_READY, zero_block, bs, 0, &o, r);
		WRT_CHECK(is_io(&o, WRB_SCIO_DISCARD, 1000, 1000ull * bs, 64ull * bs));
		/* the largest count the block-limits page advertises, and one more */
		ws16(c, 0, 0, maxb);
		run(c, 16, &d, WRB_LU_READY, zero_block, bs, 0, &o, r);
		WRT_CHECK(is_io(&o, WRB_SCIO_WRITE_ZEROES, 0, 0, (uint64_t)maxb * bs));
		ws16(c, 0, 0, maxb + 1);
		run(c, 16, &d, WRB_LU_READY, zero_block, bs, 0, &o, r);
		WRT_CHECK(is_check(&o, 5, 0x24, 0));
		/* a count of zero (WSNZ) */
		ws16(c, 0, 0, 0);
		run(c, 16, &d, WRB_LU_READY, zero_block, bs, 0, &o, r);
		WRT_CHECK(is_check(&o, 5, 0x24, 0));
		/* any other pattern, with or without UNMAP: refused (the first block, the last byte of it) */
		ws16(c, 0, 10, 8);
		run(c, 16, &d, WRB_LU_READY, pat, bs, 0, &o, r);
		WRT_CHECK(is_check(&o, 5, 0x24, 0));
		ws16(c, 0x08, 10, 8);
		run(c, 16, &d, WRB_LU_READY, pat, bs, 0, &o, r);
		WRT_CHECK(is_check(&o, 5, 0x24, 0));
		/* only the first block is the pattern: bytes after it are not looked at */
		{
			uint8_t two[8192];

			memset(two, 0xFF, sizeof(two));
			memset(two, 0, bs);
			ws16(c, 0, 10, 8);
			run(c, 16, &d, WRB_LU_READY, two, 2 * bs, 0, &o, r);
			WRT_CHECK(o.disposition == WRB_SCD_IO && o.io_kind == WRB_SCIO_WRITE_ZEROES);
		}
		/* the SRB holds less than a block, or nothing */
		run(c, 16, &d, WRB_LU_READY, zero_block, bs - 1, 0, &o, r);
		WRT_CHECK(is_srb(&o, WRB_SCS_DATA_OVERRUN));
		run(c, 16, &d, WRB_LU_READY, NULL, 0, 0, &o, r);
		WRT_CHECK(is_srb(&o, WRB_SCS_DATA_OVERRUN));
		/* range */
		ws16(c, 0, 100000 - 8, 8);
		run(c, 16, &d, WRB_LU_READY, zero_block, bs, 0, &o, r);
		WRT_CHECK(o.disposition == WRB_SCD_IO);
		ws16(c, 0, 100000 - 7, 8);
		run(c, 16, &d, WRB_LU_READY, zero_block, bs, 0, &o, r);
		WRT_CHECK(is_check(&o, 5, 0x21, 0) && o.info == 100000 - 7);
		ws16(c, 0, UINT64_MAX, 1);
		run(c, 16, &d, WRB_LU_READY, zero_block, bs, 0, &o, r);
		WRT_CHECK(is_check(&o, 5, 0x21, 0));
		/* WRPROTECT, ANCHOR, PBDATA, LBDATA */
		{
			static const uint8_t bad[] = {0x20, 0x40, 0x80, 0x10, 0x04, 0x02, 0x08 | 0x10};
			size_t i;

			for (i = 0; i < sizeof(bad); i++) {
				ws16(c, bad[i], 10, 8);
				run(c, 16, &d, WRB_LU_READY, zero_block, bs, 0, &o, r);
				WRT_CHECK(is_check(&o, 5, 0x24, 0));
			}
		}
		/* UNMAP not supported: WRITE SAME with UNMAP is refused, without it zeroes are written */
		d.unmap_supported = 0;
		ws16(c, 0x08, 10, 8);
		run(c, 16, &d, WRB_LU_READY, zero_block, bs, 0, &o, r);
		WRT_CHECK(is_check(&o, 5, 0x24, 0));
		ws16(c, 0, 10, 8);
		run(c, 16, &d, WRB_LU_READY, zero_block, bs, 0, &o, r);
		WRT_CHECK(o.disposition == WRB_SCD_IO);
		d.unmap_supported = 1;
		/* direction, read-only */
		run(c, 16, &d, WRB_LU_READY, zero_block, bs, WRB_DIR_IN, &o, r);
		WRT_CHECK(is_srb(&o, WRB_SCS_INVALID_REQUEST));
		d.read_only = 1;
		run(c, 16, &d, WRB_LU_READY, zero_block, bs, 0, &o, r);
		WRT_CHECK(is_check(&o, 7, 0x27, 0));
	}
}

static void test_verify(void)
{
	WRB_SCSI_DISK d = mk_disk(512, 1000);
	uint8_t c10[10] = {0x2F, 0, 0, 0, 0, 0, 0, 0, 0, 0};
	WRB_SCSI_OUT o;

	/* no I/O: success when the range is inside */
	c10[8] = 8;
	io(c10, 10, &d, 0, 0, &o);
	WRT_CHECK(o.disposition == WRB_SCD_GOOD);
	c10[1] = 0x04; /* BYTCHK = 10b */
	io(c10, 10, &d, 0, 0, &o);
	WRT_CHECK(is_check(&o, 5, 0x24, 0));
	c10[1] = 0x20; /* VRPROTECT */
	io(c10, 10, &d, 0, 0, &o);
	WRT_CHECK(is_check(&o, 5, 0x24, 0));
	c10[1] = 0x10; /* DPO: harmless */
	io(c10, 10, &d, 0, 0, &o);
	WRT_CHECK(o.disposition == WRB_SCD_GOOD);
}

/* The invariants over a seeded random sweep: whatever the decoder queues is whole blocks, inside the disk, at most MaxTransfer, exactly the SRB's length. */
static uint64_t rng_state = 0x9E3779B97F4A7C15ull;

static uint64_t rng(void)
{
	rng_state ^= rng_state << 13;
	rng_state ^= rng_state >> 7;
	rng_state ^= rng_state << 17;
	return rng_state;
}

static void test_random_sweep(void)
{
	static const uint8_t ops[] = {OP_READ6, OP_READ10, OP_READ12, OP_READ16, OP_WRITE6, OP_WRITE10, OP_WRITE12, OP_WRITE16};
	static const uint32_t bss[] = {512, 4096};
	unsigned iter;
	unsigned queued = 0;

	for (iter = 0; iter < 200000; iter++) {
		uint32_t bs = bss[rng() & 1u];
		uint64_t pick = rng() % 3;
		unsigned shift = (unsigned)(rng() % 60u); /* one call per statement: the order of evaluation must not decide the sequence */
		uint64_t count = (pick == 0) ? (rng() >> shift) + 1u : (rng() % 5000u) + 1u;
		WRB_SCSI_DISK d = mk_disk(bs, count);
		uint8_t op = ops[rng() % 8u];
		uint8_t c[16];
		uint64_t lba, blocks;
		uint32_t data_len;
		WRB_SCSI_OUT o;
		size_t n;

		/* corners with a good probability: near 0, near the end, near 2^32 / 2^63, anywhere */
		switch (rng() % 5u) {
		case 0:
			lba = rng() % 8u;
			break;
		case 1:
			lba = count - (rng() % 8u);
			break;
		case 2:
			lba = 0xFFFFFFFFull - (rng() % 4u);
			break;
		case 3:
			lba = (1ull << 63) + (rng() % 4u);
			break;
		default:
			lba = rng();
			break;
		}
		blocks = (rng() % 3 == 0) ? 0u + rng() % 5u : rng() % 3000u;
		n = rw_cdb(op, lba, blocks, c);
		/* what the CDB actually says (an independent parse: the six-byte forms keep 21 bits and read 0 as 256, the others truncate) */
		switch (n) {
		case 6:
			lba = ((uint64_t)(c[1] & 0x1Fu) << 16) | ((uint64_t)c[2] << 8) | c[3];
			blocks = c[4] == 0 ? 256u : c[4];
			break;
		case 10:
			lba = ((uint64_t)c[2] << 24) | ((uint64_t)c[3] << 16) | ((uint64_t)c[4] << 8) | c[5];
			blocks = ((uint64_t)c[7] << 8) | c[8];
			break;
		case 12:
			lba = ((uint64_t)c[2] << 24) | ((uint64_t)c[3] << 16) | ((uint64_t)c[4] << 8) | c[5];
			blocks = ((uint64_t)c[6] << 24) | ((uint64_t)c[7] << 16) | ((uint64_t)c[8] << 8) | c[9];
			break;
		default:
			lba = ((uint64_t)c[2] << 56) | ((uint64_t)c[3] << 48) | ((uint64_t)c[4] << 40) | ((uint64_t)c[5] << 32) |
			      ((uint64_t)c[6] << 24) | ((uint64_t)c[7] << 16) | ((uint64_t)c[8] << 8) | c[9];
			blocks = ((uint64_t)c[10] << 24) | ((uint64_t)c[11] << 16) | ((uint64_t)c[12] << 8) | c[13];
			break;
		}
		data_len = (rng() % 4u == 0) ? (uint32_t)(rng() % 4096u) : (uint32_t)((blocks * bs) & 0xFFFFFFFFull);
		d.read_only = (uint8_t)(rng() % 7u == 0);
		/* the buffer is sized to data_len, capped: the decoder is not allowed to read the data of a READ / WRITE anyway */
		{
			uint8_t r[WRB_SCSI_RESP_MAX];
			uint8_t *c2 = (uint8_t *)dup_exact(c, n);
			WRB_SCSI_IN in;

			memset(&in, 0, sizeof(in));
			in.cdb = c2;
			in.cdb_len = (uint32_t)n;
			in.data = NULL;
			in.data_len = data_len;
			in.lu_state = WRB_LU_READY;
			in.disk = &d;
			WrbScsiDecode(&in, &o, r);
			free(c2);
		}
		if (o.disposition == WRB_SCD_IO) {
			queued++;
			WRT_CHECK(o.io_kind == (is_write_op(op) ? WRB_SCIO_WRITE : WRB_SCIO_READ));
			WRT_CHECK(!(is_write_op(op) && d.read_only));
			WRT_CHECK(o.length > 0 && o.length == data_len && o.length <= d.max_transfer);
			WRT_CHECK(o.offset % bs == 0 && o.length % bs == 0);
			WRT_CHECK(o.offset / bs == lba && o.length / bs == blocks);
			WRT_CHECK(lba <= count && blocks <= count - lba); /* inside the disk, compared in blocks: no byte arithmetic that could wrap */
		} else if (o.disposition == WRB_SCD_GOOD) {
			WRT_CHECK(blocks == 0 && lba <= count);
		}
		if (o.disposition == WRB_SCD_CHECK && o.asc == 0x21) {
			WRT_CHECK(lba > count || blocks > count - lba);
		}
	}
	WRT_CHECK(queued > 1000); /* the sweep did reach the queueing arm many times */
}

int main(void)
{
	test_basic_forms();
	test_six_byte();
	test_zero_length_and_range();
	test_big_disks();
	test_srb_length();
	test_read_only_and_direction();
	test_reserved_fields();
	test_not_ready();
	test_sync_cache();
	test_unmap();
	test_write_same();
	test_verify();
	test_random_sweep();
	return wrt_finish();
}
