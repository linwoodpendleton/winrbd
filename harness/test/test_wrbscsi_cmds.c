/* SPDX-License-Identifier: MIT */
/*
 * test_wrbscsi_cmds - the commands of the Windows driver's SCSI emulation that need no I/O (docs/design/windows-driver.md section 7.1),
 * through the pure decoder WrbScsiDecode: TEST UNIT READY by state, INQUIRY (standard, absent LUN, VPD 00 / 80 / 83 / B0 / B1 / B2 byte by
 * byte), MODE SENSE (6) and (10), READ CAPACITY (10) and (16) at 512 and 4096 and above 2 TiB, REPORT LUNS, VERIFY / START STOP /
 * PREVENT ALLOW, unknown opcodes, short CDBs, allocation lengths (zero, shorter, longer), and the "no answer is built from uninitialised
 * bytes" rule (the response buffer is poisoned before every call).
 */
#include "wrbscsi_rig.h"

static const uint8_t TUR[6] = {0x00, 0, 0, 0, 0, 0};

static void inq(uint8_t evpd, uint8_t page, uint16_t alloc, uint8_t *cdb)
{
	memset(cdb, 0, 6);
	cdb[0] = 0x12;
	cdb[1] = evpd;
	cdb[2] = page;
	cdb[3] = (uint8_t)(alloc >> 8);
	cdb[4] = (uint8_t)alloc;
}

static void test_tur_states(void)
{
	WRB_SCSI_DISK d = mk_disk(512, 2048);
	WRB_SCSI_OUT o;
	uint8_t r[WRB_SCSI_RESP_MAX];

	run(TUR, 6, &d, WRB_LU_READY, NULL, 0, 0, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_GOOD);
	run(TUR, 6, NULL, WRB_LU_ABSENT, NULL, 0, 0, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x25, 0x00)); /* ILLEGAL REQUEST, logical unit not supported */
	run(TUR, 6, &d, WRB_LU_NOT_READY, NULL, 0, 0, &o, r);
	WRT_CHECK(is_check(&o, 2, 0x04, 0x03)); /* NOT READY, manual intervention required */
	run(TUR, 6, NULL, WRB_LU_NOT_READY, NULL, 0, 0, &o, r);
	WRT_CHECK(is_check(&o, 2, 0x04, 0x03));
	run(TUR, 6, NULL, WRB_LU_READY, NULL, 0, 0, &o, r); /* "ready" with no information: never serve it */
	WRT_CHECK(is_check(&o, 2, 0x04, 0x03));
	/* A disk of zero blocks or zero block size is not served (READ CAPACITY would wrap, the range code would divide by zero). */
	d.block_count = 0;
	run(TUR, 6, &d, WRB_LU_READY, NULL, 0, 0, &o, r);
	WRT_CHECK(is_check(&o, 2, 0x04, 0x03));
	d = mk_disk(0, 100);
	run(TUR, 6, &d, WRB_LU_READY, NULL, 0, 0, &o, r);
	WRT_CHECK(is_check(&o, 2, 0x04, 0x03));
}

static void test_other_noio(void)
{
	WRB_SCSI_DISK d = mk_disk(512, 2048);
	WRB_SCSI_OUT o;
	uint8_t r[WRB_SCSI_RESP_MAX];
	uint8_t ss[6] = {0x1B, 0, 0, 0, 0x01, 0};
	uint8_t pa[6] = {0x1E, 0, 0, 0, 0x01, 0};
	uint8_t v10[10] = {0x2F, 0, 0, 0, 0, 0, 0, 0, 8, 0};
	uint8_t v16[16] = {0x8F, 0};
	uint8_t bad[1] = {0xFF};

	run_ready(ss, 6, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_GOOD);
	run_ready(pa, 6, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_GOOD);
	run_ready(v10, 10, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_GOOD);
	v10[8] = 0; /* blocks: 0x0800 + ... leave lba 0, 2048 blocks */
	v10[7] = 0x08;
	run_ready(v10, 10, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_GOOD); /* exactly the whole disk */
	v10[7] = 0x08;
	v10[8] = 0x01;
	run_ready(v10, 10, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x21, 0)); /* one block too many */
	v10[1] = 0x02; /* BYTCHK = 1: compare with data we do not get */
	run_ready(v10, 10, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x24, 0));
	put_be64(v16 + 2, 2048);
	put_be32(v16 + 10, 0);
	run_ready(v16, 16, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_GOOD); /* lba == block_count with no blocks: inside, per 7.2 */
	put_be64(v16 + 2, 2049);
	run_ready(v16, 16, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x21, 0) && o.info_valid && o.info == 2049);

	/* Everything the table does not list is refused: MODE SELECT, PERSISTENT RESERVE, LOG SENSE, REQUEST SENSE, a vendor opcode. */
	{
		static const uint8_t ops[] = {0x15, 0x03, 0x4D, 0x5E, 0x5F, 0xA3, 0xA2, 0x41, 0x3B, 0x3C, 0x1D, 0xC0, 0x9F, 0x01, 0x04};
		size_t i;

		for (i = 0; i < sizeof(ops); i++) {
			uint8_t cdb[16];

			memset(cdb, 0, sizeof(cdb));
			cdb[0] = ops[i];
			run_ready(cdb, 16, &d, &o, r);
			WRT_CHECK(is_check(&o, 5, 0x20, 0x00)); /* INVALID COMMAND OPERATION CODE */
			run(cdb, 16, NULL, WRB_LU_ABSENT, NULL, 0, 0, &o, r);
			WRT_CHECK(is_check(&o, 5, 0x20, 0x00)); /* even with the LUN absent: the opcode is wrong whatever the state */
		}
	}
	run_ready(bad, 1, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x20, 0x00));
	run_ready(bad, 0, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_SRB && o.srb_code == WRB_SCS_INVALID_REQUEST); /* an SRB without a CDB */
}

static void test_short_cdb(void)
{
	WRB_SCSI_DISK d = mk_disk(512, 2048);
	WRB_SCSI_OUT o;
	uint8_t r[WRB_SCSI_RESP_MAX];
	uint8_t cdb[16];
	/* opcode, group size */
	static const uint8_t ops[][2] = {{0x00, 6},  {0x12, 6},  {0x1A, 6},  {0x1B, 6},  {0x1E, 6},  {0x08, 6},  {0x0A, 6},
					 {0x25, 10}, {0x28, 10}, {0x2A, 10}, {0x2F, 10}, {0x35, 10}, {0x42, 10}, {0x5A, 10},
					 {0xA0, 12}, {0xA8, 12}, {0xAA, 12}, {0x88, 16}, {0x8A, 16}, {0x8F, 16}, {0x91, 16},
					 {0x93, 16}, {0x9E, 16}};
	size_t i;
	uint32_t len;

	for (i = 0; i < sizeof(ops) / sizeof(ops[0]); i++) {
		WRT_CHECK(WrbScsiCdbSize(ops[i][0]) == ops[i][1]);
		for (len = 1; len < ops[i][1]; len++) {
			memset(cdb, 0, sizeof(cdb));
			cdb[0] = ops[i][0];
			run_ready(cdb, len, &d, &o, r);
			WRT_CHECK(is_check(&o, 5, 0x24, 0x00)); /* INVALID FIELD IN CDB, and nothing read beyond len (ASan) */
		}
	}
	WRT_CHECK(WrbScsiCdbSize(0x60) == 0); /* group 3 */
	WRT_CHECK(WrbScsiCdbSize(0xC0) == 0); /* vendor */
}

static void test_inquiry_std(void)
{
	WRB_SCSI_DISK d = mk_disk(512, 2048);
	WRB_SCSI_OUT o;
	uint8_t r[WRB_SCSI_RESP_MAX];
	uint8_t cdb[6];

	inq(0, 0, 255, cdb);
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 74);
	WRT_CHECK(r[0] == 0x00 && r[1] == 0x00 && r[2] == 0x06 && r[3] == 0x02 && r[4] == 69);
	WRT_CHECK((r[7] & 0x02) != 0);
	WRT_CHECK_MEM(r + 8, "WINRBD  RBD DISK        ", 24);
	WRT_CHECK(r[32] == '0' && r[33] == '.' && r[34] == '1' && r[35] == ' ');
	WRT_CHECK(r[58] == 0x04 && r[59] == 0x60);
	{
		size_t i;

		for (i = 36; i < 58; i++)
			WRT_CHECK(r[i] == 0); /* no uninitialised byte */
		for (i = 74; i < WRB_SCSI_RESP_MAX; i++)
			WRT_CHECK(r[i] == 0);
	}
	/* 36 bytes asked: the first 36 of the same data. */
	inq(0, 0, 36, cdb);
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 36 && r[4] == 69);
	/* allocation length 0 is "no data", not an error */
	inq(0, 0, 0, cdb);
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 0);
	/* allocation length 5 */
	inq(0, 0, 5, cdb);
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 5);
	/* a page code without EVPD, and CMDDT */
	inq(0, 0x80, 255, cdb);
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x24, 0));
	inq(2, 0, 255, cdb);
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x24, 0));
	/* a disk that has failed after an open still identifies itself; one with no information too */
	inq(0, 0, 255, cdb);
	run(cdb, 6, &d, WRB_LU_NOT_READY, NULL, 0, 0, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 74 && r[0] == 0x00);
	run(cdb, 6, NULL, WRB_LU_NOT_READY, NULL, 0, 0, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 74 && r[0] == 0x00);
	/* the absent LUN: peripheral qualifier 011b, type 1Fh */
	run(cdb, 6, NULL, WRB_LU_ABSENT, NULL, 0, 0, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 36 && r[0] == 0x7F && r[4] == 31);
	WRT_CHECK(r[8] == 0 && r[16] == 0);
	/* ... and no VPD page of it */
	inq(1, 0x00, 255, cdb);
	run(cdb, 6, NULL, WRB_LU_ABSENT, NULL, 0, 0, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x25, 0));
}

static void test_vpd(void)
{
	WRB_SCSI_DISK d = mk_disk(512, 2048);
	WRB_SCSI_OUT o;
	uint8_t r[WRB_SCSI_RESP_MAX];
	uint8_t cdb[6];
	size_t i;

	/* 00: the supported pages */
	inq(1, 0x00, 255, cdb);
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 10);
	WRT_CHECK(r[0] == 0 && r[1] == 0 && r[2] == 0 && r[3] == 6);
	WRT_CHECK(r[4] == 0x00 && r[5] == 0x80 && r[6] == 0x83 && r[7] == 0xB0 && r[8] == 0xB1 && r[9] == 0xB2);
	run(cdb, 6, NULL, WRB_LU_NOT_READY, NULL, 0, 0, &o, r); /* the list needs no disk */
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 10);

	/* 80: the serial number is the image id */
	inq(1, 0x80, 255, cdb);
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 4 + 12);
	WRT_CHECK(r[1] == 0x80 && r[2] == 0 && r[3] == 12);
	WRT_CHECK_MEM(r + 4, "10c3bc2f6a7e", 12);
	/* an id with a control byte and a high byte: printable ASCII only */
	memset(d.image_id, 0, sizeof(d.image_id));
	d.image_id[0] = 'a';
	d.image_id[1] = '\x01';
	d.image_id[2] = (char)0xE9;
	d.image_id[3] = 'b';
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(o.resp_len == 8 && r[3] == 4 && r[4] == 'a' && r[5] == '_' && r[6] == '_' && r[7] == 'b');
	/* an id that fills all 64 bytes (no NUL) is cut at 63 */
	memset(d.image_id, 'x', sizeof(d.image_id));
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(o.resp_len == 4 + 63 && r[3] == 63);
	d = mk_disk(512, 2048);

	/* 83: one T10 vendor designator, "WINRBD  <pool id>/<image id>" */
	inq(1, 0x83, 255, cdb);
	run_ready(cdb, 6, &d, &o, r);
	{
		const char *want = "WINRBD  7/10c3bc2f6a7e";
		size_t n = strlen(want);

		WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 8 + n);
		WRT_CHECK(r[1] == 0x83 && r[2] == 0 && r[3] == 4 + n);
		WRT_CHECK(r[4] == 0x02 && r[5] == 0x01 && r[6] == 0 && r[7] == n);
		WRT_CHECK_MEM(r + 8, want, n);
	}
	/* with the cluster fsid, a negative pool id, and a one-byte descriptor length that cannot overflow */
	d.fsid_known = 1;
	for (i = 0; i < 16; i++)
		d.fsid[i] = (uint8_t)(0xF0u + i);
	d.pool_id = -5;
	run_ready(cdb, 6, &d, &o, r);
	{
		const char *want = "WINRBD  -5/10c3bc2f6a7e/f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
		size_t n = strlen(want);

		WRT_CHECK(o.resp_len == 8 + n && r[7] == n);
		WRT_CHECK_MEM(r + 8, want, n);
	}
	d.pool_id = INT64_MIN;
	memset(d.image_id, 'y', 63);
	d.image_id[63] = 0;
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && r[7] == 8 + 20 + 1 + 63 + 1 + 32 && o.resp_len == 8u + r[7]); /* the longest page: 125 + 8 */
	WRT_CHECK(r[8 + 8] == '-' && r[8 + 8 + 1] == '9');
	d = mk_disk(512, 2048);

	/* B0: block limits */
	inq(1, 0xB0, 255, cdb);
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 64);
	WRT_CHECK(r[1] == 0xB0 && r[2] == 0 && r[3] == 0x3C);
	WRT_CHECK(r[4] == 0x01);                 /* WSNZ */
	WRT_CHECK(r[6] == 0x20 && r[7] == 0x00); /* optimal transfer granularity: 4 MiB / 512 = 8192 blocks */
	WRT_CHECK(r[8] == 0 && r[9] == 0 && r[10] == 0x08 && r[11] == 0x00); /* maximum transfer: 1 MiB / 512 = 2048 blocks */
	WRT_CHECK(r[20] == 0 && r[21] == 0 && r[22] == 0x08 && r[23] == 0x00); /* maximum unmap LBA count: the whole disk, 2048 */
	WRT_CHECK(r[27] == 1);                   /* one unmap descriptor */
	WRT_CHECK(r[30] == 0x20 && r[31] == 0x00); /* optimal unmap granularity 8192 */
	WRT_CHECK(r[36] == 0 && r[41] == 0 && r[42] == 0x08 && r[43] == 0x00); /* maximum write same: 2048 */
	for (i = 64; i < WRB_SCSI_RESP_MAX; i++)
		WRT_CHECK(r[i] == 0);
	/* 4096 */
	d = mk_disk(4096, 2048);
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(r[6] == 0x04 && r[7] == 0x00); /* 4 MiB / 4096 = 1024 */
	WRT_CHECK(r[10] == 0x01 && r[11] == 0x00); /* 1 MiB / 4096 = 256 */
	/* an object size above the 16-bit field is "not reported" (0); the unmap count is 256 objects (64 MiB objects: 2^25 blocks), not the disk of more than 2^32 blocks */
	d = mk_disk(512, 0x300000000ull);
	d.object_size = 64u * 1024u * 1024u;
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(r[6] == 0 && r[7] == 0);
	WRT_CHECK(r[20] == 0x02 && r[21] == 0 && r[22] == 0 && r[23] == 0);
	/* a disk smaller than 256 objects: the count is the disk (the first block-limits check above: 2048 blocks) */
	/* an object so large that 256 of them are above 2^32 blocks saturates the 32-bit field */
	d.object_size = 0x80000000u;
	d.block_size = 1u; /* only to reach the saturation: the field is in blocks */
	d.max_transfer = 1u;
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(r[20] == 0xFF && r[21] == 0xFF && r[22] == 0xFF && r[23] == 0xFF);
	/* no unmap: the unmap fields are zero, the block limits stay */
	d = mk_disk(512, 2048);
	d.unmap_supported = 0;
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(r[20] == 0 && r[23] == 0 && r[24] == 0 && r[27] == 0 && r[28] == 0 && r[31] == 0);
	WRT_CHECK(r[10] == 0x08);
	d = mk_disk(512, 2048);

	/* B1: non-rotating */
	inq(1, 0xB1, 255, cdb);
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(o.resp_len == 64 && r[1] == 0xB1 && r[3] == 0x3C && r[4] == 0 && r[5] == 1);

	/* B2: logical block provisioning */
	inq(1, 0xB2, 255, cdb);
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(o.resp_len == 8 && r[1] == 0xB2 && r[3] == 4);
	WRT_CHECK(r[5] == 0xC4 && r[6] == 0x02); /* LBPU, LBPWS, LBPRZ = 1; thin provisioned */
	d.unmap_supported = 0;
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(r[5] == 0 && r[6] == 0);
	d.unmap_supported = 1;

	/* a page we do not have, and a page that needs a disk we do not have */
	inq(1, 0x86, 255, cdb);
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x24, 0));
	inq(1, 0xB0, 255, cdb);
	run(cdb, 6, NULL, WRB_LU_NOT_READY, NULL, 0, 0, &o, r);
	WRT_CHECK(is_check(&o, 2, 0x04, 0x03));
	/* short allocation lengths cut every page; the declared page length is not changed */
	inq(1, 0x83, 6, cdb);
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(o.resp_len == 6 && r[3] == 4 + 22);
	inq(1, 0x83, 0, cdb);
	run_ready(cdb, 6, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 0);
}

static void test_mode_sense(void)
{
	WRB_SCSI_DISK d = mk_disk(512, 2048);
	WRB_SCSI_OUT o;
	uint8_t r[WRB_SCSI_RESP_MAX];
	uint8_t c6[6] = {0x1A, 0, 0x08, 0, 255, 0};
	uint8_t c10[10] = {0x5A, 0, 0x08, 0, 0, 0, 0, 0, 255, 0};
	size_t i;

	/* (6): header 4 bytes + caching page 20 */
	run_ready(c6, 6, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 24);
	WRT_CHECK(r[0] == 23 && r[1] == 0 && r[2] == 0x10 && r[3] == 0); /* DPOFUA, not write protected, no block descriptor */
	WRT_CHECK(r[4] == 0x08 && r[5] == 0x12);
	for (i = 6; i < WRB_SCSI_RESP_MAX; i++)
		WRT_CHECK(r[i] == 0); /* WCE = 0, RCD = 0, everything else 0 */
	/* (10): header 8 bytes */
	run_ready(c10, 10, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 28);
	WRT_CHECK(r[0] == 0 && r[1] == 26 && r[2] == 0 && r[3] == 0x10 && r[7] == 0);
	WRT_CHECK(r[8] == 0x08 && r[9] == 0x12 && r[10] == 0);
	/* read-only: the write-protect bit */
	d.read_only = 1;
	run_ready(c6, 6, &d, &o, r);
	WRT_CHECK(r[2] == 0x90);
	run_ready(c10, 10, &d, &o, r);
	WRT_CHECK(r[3] == 0x90);
	d.read_only = 0;
	/* all pages (3Fh), with and without the subpage 0FFh */
	c6[2] = 0x3F;
	run_ready(c6, 6, &d, &o, r);
	WRT_CHECK(o.resp_len == 24 && r[4] == 0x08);
	c6[3] = 0xFF;
	run_ready(c6, 6, &d, &o, r);
	WRT_CHECK(o.resp_len == 24);
	c6[3] = 1;
	run_ready(c6, 6, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x24, 0));
	/* changeable values (01b) and defaults (10b): the same shape, nothing changeable; saved (11b): not supported */
	c6[2] = 0x48;
	c6[3] = 0;
	run_ready(c6, 6, &d, &o, r);
	WRT_CHECK(o.resp_len == 24 && r[4] == 0x08);
	c6[2] = 0x88;
	run_ready(c6, 6, &d, &o, r);
	WRT_CHECK(o.resp_len == 24);
	c6[2] = 0xC8;
	run_ready(c6, 6, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x39, 0));
	/* a page we do not have, a subpage of the caching page */
	c6[2] = 0x1C;
	run_ready(c6, 6, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x24, 0));
	c6[2] = 0x08;
	c6[3] = 2;
	run_ready(c6, 6, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x24, 0));
	c6[3] = 0;
	/* allocation lengths: 4 (the header only), 0 (nothing) */
	c6[4] = 4;
	run_ready(c6, 6, &d, &o, r);
	WRT_CHECK(o.resp_len == 4 && r[0] == 23);
	c6[4] = 0;
	run_ready(c6, 6, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 0);
	c10[8] = 8;
	run_ready(c10, 10, &d, &o, r);
	WRT_CHECK(o.resp_len == 8);
	c10[7] = 1; /* 0x0108 = 264 */
	c10[8] = 8;
	run_ready(c10, 10, &d, &o, r);
	WRT_CHECK(o.resp_len == 28);
	/* the LUN is not there / not ready */
	run(c6, 6, NULL, WRB_LU_ABSENT, NULL, 0, 0, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x25, 0));
	run(c6, 6, &d, WRB_LU_NOT_READY, NULL, 0, 0, &o, r);
	WRT_CHECK(is_check(&o, 2, 0x04, 0x03));
}

static void test_read_capacity(void)
{
	WRB_SCSI_DISK d = mk_disk(512, 2048);
	WRB_SCSI_OUT o;
	uint8_t r[WRB_SCSI_RESP_MAX];
	uint8_t c10[10] = {0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0};
	uint8_t c16[16] = {0x9E, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0};

	run_ready(c10, 10, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 8);
	WRT_CHECK(r[0] == 0 && r[1] == 0 && r[2] == 0x07 && r[3] == 0xFF); /* last LBA 2047 */
	WRT_CHECK(r[4] == 0 && r[5] == 0 && r[6] == 0x02 && r[7] == 0x00); /* 512 */
	d = mk_disk(4096, 2048);
	run_ready(c10, 10, &d, &o, r);
	WRT_CHECK(r[6] == 0x10 && r[7] == 0x00);
	/* one block: last LBA 0 */
	d = mk_disk(512, 1);
	run_ready(c10, 10, &d, &o, r);
	WRT_CHECK(o.resp_len == 8 && r[3] == 0 && r[2] == 0);
	/* above 2 TiB: READ CAPACITY (10) saturates, (16) carries it */
	d = mk_disk(512, 0x500000000ull);
	run_ready(c10, 10, &d, &o, r);
	WRT_CHECK(r[0] == 0xFF && r[1] == 0xFF && r[2] == 0xFF && r[3] == 0xFF && r[6] == 0x02);
	run_ready(c16, 16, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 32);
	WRT_CHECK(r[0] == 0 && r[1] == 0 && r[2] == 0 && r[3] == 4 && r[4] == 0xFF && r[5] == 0xFF && r[6] == 0xFF && r[7] == 0xFF);
	WRT_CHECK(r[8] == 0 && r[9] == 0 && r[10] == 0x02 && r[11] == 0);
	WRT_CHECK(r[12] == 0 && r[13] == 0);   /* no protection, one logical block per physical block */
	WRT_CHECK(r[14] == 0xC0 && r[15] == 0); /* LBPME, LBPRZ; lowest aligned LBA 0 */
	{
		size_t i;

		for (i = 16; i < WRB_SCSI_RESP_MAX; i++)
			WRT_CHECK(r[i] == 0);
	}
	d.unmap_supported = 0;
	run_ready(c16, 16, &d, &o, r);
	WRT_CHECK(r[14] == 0);
	d.unmap_supported = 1;
	/* allocation length of (16): 12 bytes */
	c16[13] = 12;
	run_ready(c16, 16, &d, &o, r);
	WRT_CHECK(o.resp_len == 12);
	c16[13] = 0;
	run_ready(c16, 16, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 0);
	c16[13] = 32;
	/* another service action of 9Eh */
	c16[1] = 0x12;
	run_ready(c16, 16, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x24, 0));
	c16[1] = 0x10;
	/* PMI: the LBA must be zero without it; with it the LBA must be inside */
	d = mk_disk(512, 2048);
	c10[5] = 1;
	run_ready(c10, 10, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x24, 0));
	c10[8] = 1;
	run_ready(c10, 10, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && r[3] == 0xFF && r[2] == 0x07);
	put_be32(c10 + 2, 0xFFFFFFFFu);
	run_ready(c10, 10, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x21, 0) && o.info_valid && o.info == 0xFFFFFFFFu);
	put_be64(c16 + 2, 1);
	c16[14] = 0;
	run_ready(c16, 16, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x24, 0));
	c16[14] = 1;
	run_ready(c16, 16, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA);
	put_be64(c16 + 2, 2048); /* == block_count: past the last LBA */
	run_ready(c16, 16, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x21, 0) && o.info_valid && o.info == 2048);
	put_be64(c16 + 2, 0x500000000ull); /* does not fit INFORMATION: VALID stays 0 */
	run_ready(c16, 16, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x21, 0) && !o.info_valid);
	run(c16, 16, NULL, WRB_LU_ABSENT, NULL, 0, 0, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x25, 0));
	run(c10, 10, &d, WRB_LU_NOT_READY, NULL, 0, 0, &o, r);
	WRT_CHECK(is_check(&o, 2, 0x04, 0x03));
}

static void test_report_luns(void)
{
	WRB_SCSI_DISK d = mk_disk(512, 2048);
	WRB_SCSI_OUT o;
	uint8_t r[WRB_SCSI_RESP_MAX];
	uint8_t cdb[12] = {0xA0, 0, 0, 0, 0, 0, 0, 0, 0, 64, 0, 0};

	run_ready(cdb, 12, &d, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 16);
	WRT_CHECK(r[0] == 0 && r[1] == 0 && r[2] == 0 && r[3] == 8);
	{
		size_t i;

		for (i = 4; i < 16; i++)
			WRT_CHECK(r[i] == 0); /* LUN 0 */
	}
	/* before the open: none (and also for a disk that failed to open: the LUN never existed) */
	run(cdb, 12, NULL, WRB_LU_ABSENT, NULL, 0, 0, &o, r);
	WRT_CHECK(o.disposition == WRB_SCD_DATA && o.resp_len == 8 && r[3] == 0);
	/* a failed open disk still lists LUN 0 */
	run(cdb, 12, &d, WRB_LU_NOT_READY, NULL, 0, 0, &o, r);
	WRT_CHECK(o.resp_len == 16 && r[3] == 8);
	/* select report: 1 = well-known LUNs (none), 2 = all, above 2 refused */
	cdb[2] = 1;
	run_ready(cdb, 12, &d, &o, r);
	WRT_CHECK(o.resp_len == 8 && r[3] == 0);
	cdb[2] = 2;
	run_ready(cdb, 12, &d, &o, r);
	WRT_CHECK(o.resp_len == 16);
	cdb[2] = 3;
	run_ready(cdb, 12, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x24, 0));
	cdb[2] = 0;
	/* an allocation length below 16 is an error; 16 returns it all, 17 too */
	cdb[9] = 15;
	run_ready(cdb, 12, &d, &o, r);
	WRT_CHECK(is_check(&o, 5, 0x24, 0));
	cdb[9] = 16;
	run_ready(cdb, 12, &d, &o, r);
	WRT_CHECK(o.resp_len == 16);
	cdb[6] = 0xFF; /* a huge allocation length */
	run_ready(cdb, 12, &d, &o, r);
	WRT_CHECK(o.resp_len == 16);
}

int main(void)
{
	test_tur_states();
	test_other_noio();
	test_short_cdb();
	test_inquiry_std();
	test_vpd();
	test_mode_sense();
	test_read_capacity();
	test_report_luns();
	return wrt_finish();
}
