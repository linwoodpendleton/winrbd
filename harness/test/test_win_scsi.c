/* SPDX-License-Identifier: MIT */
/*
 * test_win_scsi.c - the SCSI path of the Windows driver as the miniport sees it: SRBs in (both flavours: the legacy SCSI_REQUEST_BLOCK
 * and the extended STORAGE_REQUEST_BLOCK), SRBs completed out, built on Linux against win_kshim.h. The decoder itself (wrb_scsi_*.c) has
 * its own byte-level tests (test_wrbscsi_*.c); this test is about everything around it that only exists with an SRB:
 *
 *   1. WrbSetSense(): the 18-byte fixed sense data, byte for byte (SPC-4), the INFORMATION field big-endian without touching its
 *      neighbours (the WNBD bug the function fixes), a short, absent or disabled sense buffer, a SCSI status the caller chose, both SRBs;
 *   2. SrbCdbGetRange() (the WNBD helper the driver keeps): the LBA and length of READ / WRITE / SYNCHRONIZE CACHE in every CDB size,
 *      against the bytes SBC-3 defines;
 *   3. design section 10: every row of the status table, from a core status to the sense data the requester reads, through the real
 *      WrbIoResultFromStatus -> WrbIoComplete -> Fill -> StorPortNotification chain (no spin lock held at the notification);
 *   4. WrbScsiExecute() over the real I/O pool and bounce buffers with a stand-in engine: the LUN absent / ready / failed answers, data
 *      clipped to the SRB (overrun), an unmapped buffer, reads and writes queued with the right byte range and completed with their data,
 *      a full pool (BUSY and recovery), an engine that refuses, a read-only disk, and that nothing leaks;
 *   5. what the review of the first version of this test added (docs/design/windows-driver.md 3.3, 3.5, 7.2, 9, 10):
 *        - the status table by an independent oracle over every code of the core's status list, by name, and every number between them;
 *        - every SRB is completed through StorPortNotification exactly once when it was queued and never when it was answered inline
 *          (srb_free checks it for every SRB of every test), nothing is allocated after attach, WrbScsiExecute runs at DISPATCH_LEVEL;
 *        - abort and reset through the SCSI layer with the SRBs and their buffers really freed in between (ASan), a core request that
 *          outlives its SRB, a stale SRB extension, a context completed twice, a reset between Arm and the engine's list;
 *        - range before zero length, READ(6) / WRITE(6) with a count of 0, FUA / DPO / protection bits, the direction an SRB states,
 *          UNMAP and WRITE SAME through the pool (a whole-disk discard needs no bounce slot), a parameter list cut off by the SRB;
 *        - a medium error above 2^32 blocks has no INFORMATION, READ CAPACITY (10) saturates; every engine state against every command;
 *        - the data of requests is gone from every block the pool frees (the shim searches freed blocks for watched patterns).
 */
#include "wrt.h"

#include "wrb_io.h"
#include "wrb_scsi.h"
#include "wrb_sense.h"
#include "wrb_srb_helper.h"

/* ---- the SRBs the tests make: exact-size heap blocks, so ASan sees any write or read outside them ------------------------------ */

typedef struct tsrb {
	int ext;                 /* 0 = SCSI_REQUEST_BLOCK, 1 = STORAGE_REQUEST_BLOCK with an SRBEX_DATA_SCSI_CDB16 */
	PVOID srb;
	UCHAR *sense;            /* exact size, NULL when sense_len is 0 */
	UCHAR sense_len;
	UCHAR *data;             /* exact size, NULL when data_len is 0 */
	ULONG data_len;
	WRB_SRB_EXT mp;          /* the miniport context (the SRB extension) */
	int queued;              /* the last WrbScsiExecute left it pending: the engine owes it exactly one completion */
} tsrb;

static void srb_make(tsrb *t, int ext, const uint8_t *cdb, size_t cdb_len, ULONG flags, ULONG data_len, UCHAR sense_len)
{
	memset(t, 0, sizeof(*t));
	t->ext = ext;
	t->sense_len = sense_len;
	t->data_len = data_len;
	if (sense_len != 0) {
		t->sense = (UCHAR *)malloc(sense_len);
		memset(t->sense, 0xCD, sense_len);
	}
	if (data_len != 0) {
		t->data = (UCHAR *)malloc(data_len);
		memset(t->data, 0xEE, data_len);
	}
	if (!ext) {
		PSCSI_REQUEST_BLOCK s = (PSCSI_REQUEST_BLOCK)calloc(1, sizeof(*s));

		s->Length = (USHORT)sizeof(*s);
		s->Function = SRB_FUNCTION_EXECUTE_SCSI;
		s->SrbFlags = flags;
		s->CdbLength = (UCHAR)cdb_len;
		s->SenseInfoBuffer = t->sense;
		s->SenseInfoBufferLength = sense_len;
		s->DataBuffer = t->data;
		s->DataTransferLength = data_len;
		s->SrbExtension = &t->mp;
		if (cdb_len != 0)
			memcpy(s->Cdb, cdb, cdb_len);
		t->srb = s;
	} else {
		const size_t total = sizeof(STORAGE_REQUEST_BLOCK) + sizeof(SRBEX_DATA_SCSI_CDB16);
		PSTORAGE_REQUEST_BLOCK s = (PSTORAGE_REQUEST_BLOCK)calloc(1, total);
		PSRBEX_DATA_SCSI_CDB16 d = (PSRBEX_DATA_SCSI_CDB16)((PUCHAR)s + sizeof(STORAGE_REQUEST_BLOCK));

		s->Length = (USHORT)total;
		s->Function = SRB_FUNCTION_STORAGE_REQUEST_BLOCK;
		s->Signature = SRB_SIGNATURE;
		s->Version = STORAGE_REQUEST_BLOCK_VERSION_1;
		s->SrbLength = (ULONG)total;
		s->SrbFunction = SRB_FUNCTION_EXECUTE_SCSI;
		s->SrbFlags = flags;
		s->NumSrbExData = 1;
		s->SrbExDataOffset[0] = (ULONG)sizeof(STORAGE_REQUEST_BLOCK);
		s->DataBuffer = t->data;
		s->DataTransferLength = data_len;
		s->MiniportContext = &t->mp;
		d->Type = SrbExDataTypeScsiCdb16;
		d->Length = (ULONG)SRBEX_DATA_SCSI_CDB16_LENGTH;
		d->CdbLength = (UCHAR)cdb_len;
		d->SenseInfoBuffer = t->sense;
		d->SenseInfoBufferLength = sense_len;
		if (cdb_len != 0)
			memcpy(d->Cdb, cdb, cdb_len);
		t->srb = s;
	}
}

/* An SRB leaves the test exactly as often as the miniport completed it: a queued one was completed through StorPortNotification ONCE (never
 * twice, never not at all), one that WrbScsiExecute answered by its return value was completed by that return value and never by a
 * notification. The shim records every StorPortNotification(RequestComplete); a freed SRB address that the allocator hands out again is a new one. */
static void srb_free(tsrb *t)
{
	if (t->srb != NULL) {
		const unsigned long n = win_kshim_take_completions(t->srb);

		if (n != (t->queued ? 1ul : 0ul))
			fprintf(stderr, "  (an SRB was completed %lu times through StorPortNotification, expected %d)\n", n, t->queued ? 1 : 0);
		WRT_CHECK_U64(n, t->queued ? 1 : 0);
	}
	free(t->srb);
	free(t->sense);
	free(t->data);
	memset(t, 0, sizeof(*t));
}

static int is_const(const UCHAR *p, size_t n, UCHAR v)
{
	size_t k;

	for (k = 0; k < n; k++)
		if (p[k] != v)
			return 0;
	return 1;
}

/* ---- 1. WrbSetSense ------------------------------------------------------------------------------------------------------------ */

/* The sense data a requester reads, byte for byte as SPC-4 4.5.3 lays out the fixed format. */
static void check_fixed_sense(const UCHAR *s, UCHAR sense_len, UCHAR key, UCHAR asc, UCHAR ascq, int info_valid, ULONG info)
{
	WRT_CHECK_U64(s[0], info_valid ? 0xF0 : 0x70); /* VALID | response code 70h (current, fixed) */
	WRT_CHECK_U64(s[1], 0);
	WRT_CHECK_U64(s[2], key);                      /* FILEMARK, EOM, ILI and the reserved bit are 0 */
	WRT_CHECK_U64(s[3], info_valid ? (info >> 24) & 0xff : 0);
	WRT_CHECK_U64(s[4], info_valid ? (info >> 16) & 0xff : 0);
	WRT_CHECK_U64(s[5], info_valid ? (info >> 8) & 0xff : 0);
	WRT_CHECK_U64(s[6], info_valid ? info & 0xff : 0);
	WRT_CHECK_U64(s[7], 10);                       /* additional sense length: bytes 8 .. 17 */
	WRT_CHECK(is_const(s + 8, 4, 0));              /* command-specific information: never touched by an INFORMATION write */
	WRT_CHECK_U64(s[12], asc);
	WRT_CHECK_U64(s[13], ascq);
	WRT_CHECK(is_const(s + 14, 4, 0));             /* FRU code and sense-key specific bytes */
	WRT_CHECK(is_const(s + 18, (size_t)sense_len - 18u, 0)); /* the rest of a larger buffer is cleared, not left as it was */
}

static void test_set_sense(void)
{
	static const struct {
		UCHAR key, asc, ascq;
		int info_valid;
		ULONG info;
	} rows[] = {
		{SCSI_SENSE_ILLEGAL_REQUEST, 0x21, 0x00, 1, 0x00000000}, /* LBA out of range, LBA 0 */
		{SCSI_SENSE_ILLEGAL_REQUEST, 0x21, 0x00, 1, 0x01020304},
		{SCSI_SENSE_ILLEGAL_REQUEST, 0x21, 0x00, 1, 0xFFFFFFFF},
		{SCSI_SENSE_ILLEGAL_REQUEST, 0x20, 0x00, 0, 0},           /* invalid opcode */
		{SCSI_SENSE_ILLEGAL_REQUEST, 0x24, 0x00, 0, 0},           /* invalid field in CDB */
		{SCSI_SENSE_ILLEGAL_REQUEST, 0x25, 0x00, 0, 0},           /* LUN not supported */
		{SCSI_SENSE_ILLEGAL_REQUEST, 0x26, 0x00, 0, 0},           /* invalid field in parameter list */
		{SCSI_SENSE_DATA_PROTECT, 0x27, 0x00, 0, 0},              /* write protected */
		{SCSI_SENSE_DATA_PROTECT, 0x27, 0x07, 0, 0},              /* space allocation failed write protect */
		{SCSI_SENSE_MEDIUM_ERROR, 0x11, 0x00, 1, 0x0000ABCD},    /* unrecovered read error */
		{SCSI_SENSE_MEDIUM_ERROR, 0x0C, 0x00, 1, 0x80000001},    /* write error */
		{SCSI_SENSE_NOT_READY, 0x08, 0x00, 0, 0},                 /* logical unit communication failure */
		{SCSI_SENSE_NOT_READY, 0x04, 0x03, 0, 0},                 /* manual intervention required */
		{SCSI_SENSE_HARDWARE_ERROR, 0x44, 0x00, 0, 0},            /* internal target failure */
	};
	static const UCHAR lens[] = {18, 19, 32, 252};
	size_t r, l;
	int ext;

	for (ext = 0; ext < 2; ext++)
		for (l = 0; l < sizeof(lens); l++)
			for (r = 0; r < sizeof(rows) / sizeof(rows[0]); r++) {
				tsrb t;
				const uint8_t cdb[10] = {SCSIOP_READ, 0, 0, 0, 0, 0, 0, 0, 8, 0};

				srb_make(&t, ext, cdb, sizeof(cdb), 0, 0, lens[l]);
				WrbSetSense(t.srb, SCSISTAT_GOOD, rows[r].key, rows[r].asc, rows[r].ascq, rows[r].info_valid ? TRUE : FALSE, rows[r].info);
				WRT_CHECK_U64(SrbGetScsiStatus(t.srb), SCSISTAT_CHECK_CONDITION); /* a good status becomes CHECK CONDITION */
				WRT_CHECK_U64(SrbGetSrbStatus(t.srb), SRB_STATUS_ERROR | SRB_STATUS_AUTOSENSE_VALID);
				check_fixed_sense(t.sense, lens[l], rows[r].key, rows[r].asc, rows[r].ascq, rows[r].info_valid, rows[r].info);
				srb_free(&t);
			}

	/* the same through the pool's own plumbing: the sense text the requester reads is what WrbSetSense wrote, and the INFORMATION field is
	 * four bytes in a sense buffer of exactly 18 (nothing is written past it: the buffer is an exact heap block) */
	{
		tsrb t;
		const uint8_t cdb[10] = {SCSIOP_READ, 0};
		WRB_IO_RESULT res;

		memset(&res, 0, sizeof(res));
		res.SrbStatus = SRB_STATUS_ERROR;
		res.ScsiStatus = SCSISTAT_CHECK_CONDITION;
		res.SenseKey = SCSI_SENSE_MEDIUM_ERROR;
		res.Asc = 0x11;
		res.InfoValid = TRUE;
		res.Information = 0x12345678;
		srb_make(&t, 0, cdb, sizeof(cdb), 0, 4096, 18);
		WrbIoStorportFill(NULL, t.srb, &res, 0);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_MEDIUM_ERROR, 0x11, 0, 1, 0x12345678);
		WRT_CHECK_U64(SrbGetDataTransferLength(t.srb), 0);
		srb_free(&t);
	}

	/* a success that moved no data bytes of its own (flush, UNMAP, WRITE SAME) leaves the transfer length the SRB carries: a data-out command that
	 * succeeded consumed its parameter list, and reporting 0 would tell Storport the transfer fell short. Anything that did not succeed moved nothing. */
	{
		tsrb t;
		const uint8_t cdb[10] = {0x42, 0}; /* UNMAP */
		WRB_IO_RESULT res;

		memset(&res, 0, sizeof(res));
		res.SrbStatus = SRB_STATUS_SUCCESS;
		srb_make(&t, 0, cdb, sizeof(cdb), SRB_FLAGS_DATA_OUT, 24, 18);
		WrbIoStorportFill(NULL, t.srb, &res, 0);
		WRT_CHECK_U64(SrbGetSrbStatus(t.srb), SRB_STATUS_SUCCESS);
		WRT_CHECK_U64(SrbGetScsiStatus(t.srb), SCSISTAT_GOOD);
		WRT_CHECK_U64(SrbGetDataTransferLength(t.srb), 24);
		res.SrbStatus = SRB_STATUS_ABORTED;
		WrbIoStorportFill(NULL, t.srb, &res, 0);
		WRT_CHECK_U64(SrbGetSrbStatus(t.srb), SRB_STATUS_ABORTED);
		WRT_CHECK_U64(SrbGetDataTransferLength(t.srb), 0);
		srb_free(&t);
	}
}

static void test_set_sense_no_sense_data(void)
{
	int ext;

	for (ext = 0; ext < 2; ext++) {
		const uint8_t cdb[10] = {SCSIOP_READ, 0};
		tsrb t;
		UCHAR canary[40];

		/* a buffer one byte too short: no sense is written (a partial sense is worse than none), the SRB still says ERROR */
		srb_make(&t, ext, cdb, sizeof(cdb), 0, 0, 17);
		WrbSetSense(t.srb, SCSISTAT_GOOD, SCSI_SENSE_ILLEGAL_REQUEST, 0x24, 0, FALSE, 0);
		WRT_CHECK(is_const(t.sense, 17, 0xCD));
		WRT_CHECK_U64(SrbGetSrbStatus(t.srb), SRB_STATUS_ERROR);
		WRT_CHECK_U64(SrbGetScsiStatus(t.srb), SCSISTAT_GOOD); /* the status the caller passed, untouched (there is nothing to explain it) */
		srb_free(&t);

		/* no buffer at all */
		srb_make(&t, ext, cdb, sizeof(cdb), 0, 0, 0);
		WrbSetSense(t.srb, SCSISTAT_CHECK_CONDITION, SCSI_SENSE_ILLEGAL_REQUEST, 0x24, 0, FALSE, 0);
		WRT_CHECK_U64(SrbGetSrbStatus(t.srb), SRB_STATUS_ERROR);
		WRT_CHECK_U64(SrbGetScsiStatus(t.srb), SCSISTAT_CHECK_CONDITION);
		srb_free(&t);

		/* autosense disabled by the requester: honoured */
		srb_make(&t, ext, cdb, sizeof(cdb), SRB_FLAGS_DISABLE_AUTOSENSE, 0, 32);
		WrbSetSense(t.srb, SCSISTAT_CHECK_CONDITION, SCSI_SENSE_ILLEGAL_REQUEST, 0x24, 0, FALSE, 0);
		WRT_CHECK(is_const(t.sense, 32, 0xCD));
		WRT_CHECK_U64(SrbGetSrbStatus(t.srb), SRB_STATUS_ERROR);
		srb_free(&t);

		/* a status the caller chose is kept (BUSY with sense stays BUSY), and the rest of the sense is the same */
		srb_make(&t, ext, cdb, sizeof(cdb), 0, 0, 18);
		WrbSetSense(t.srb, SCSISTAT_BUSY, SCSI_SENSE_NOT_READY, 0x04, 0x01, FALSE, 0);
		WRT_CHECK_U64(SrbGetScsiStatus(t.srb), SCSISTAT_BUSY);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_NOT_READY, 0x04, 0x01, 0, 0);
		srb_free(&t);

		/* bytes next to the buffer are not touched (the buffer sits in a canary block: write 18 bytes into the middle of 40) */
		memset(canary, 0xA5, sizeof(canary));
		srb_make(&t, ext, cdb, sizeof(cdb), 0, 0, 18);
		free(t.sense);
		t.sense = canary + 11;
		if (ext)
			((PSRBEX_DATA_SCSI_CDB16)((PUCHAR)t.srb + sizeof(STORAGE_REQUEST_BLOCK)))->SenseInfoBuffer = t.sense;
		else
			((PSCSI_REQUEST_BLOCK)t.srb)->SenseInfoBuffer = t.sense;
		WrbSetSense(t.srb, SCSISTAT_GOOD, SCSI_SENSE_MEDIUM_ERROR, 0x11, 0, TRUE, 0xAABBCCDD);
		WRT_CHECK(is_const(canary, 11, 0xA5) && is_const(canary + 29, 11, 0xA5));
		check_fixed_sense(canary + 11, 18, SCSI_SENSE_MEDIUM_ERROR, 0x11, 0, 1, 0xAABBCCDD);
		t.sense = NULL;
		srb_free(&t);
	}
}

/* ---- 2. SrbCdbGetRange ---------------------------------------------------------------------------------------------------------- */

static void test_cdb_range(void)
{
	CDB c;
	UINT64 off;
	UINT32 len, fua;

	/* READ(6) / WRITE(6): a 21-bit LBA (the top three bits of byte 1 are the old LUN field and are not address) and a count where 0 means 256 */
	memset(&c, 0, sizeof(c));
	c.AsByte[0] = SCSIOP_READ6;
	c.AsByte[1] = 0xE0 | 0x1F;
	c.AsByte[2] = 0xFF;
	c.AsByte[3] = 0xFE;
	c.AsByte[4] = 0;
	off = len = fua = 99;
	SrbCdbGetRange(&c, &off, &len, &fua);
	WRT_CHECK_U64(off, 0x1FFFFE);
	WRT_CHECK_U64(len, 256);
	WRT_CHECK_U64(fua, 0);
	c.AsByte[0] = SCSIOP_WRITE6;
	c.AsByte[4] = 7;
	SrbCdbGetRange(&c, &off, &len, &fua);
	WRT_CHECK_U64(len, 7);

	/* 10-byte: LBA bytes 2 .. 5, count bytes 7 .. 8, FUA is bit 3 of byte 1 */
	memset(&c, 0, sizeof(c));
	c.AsByte[0] = SCSIOP_READ;
	c.AsByte[1] = 0x08;
	c.AsByte[2] = 0x89;
	c.AsByte[3] = 0xAB;
	c.AsByte[4] = 0xCD;
	c.AsByte[5] = 0xEF;
	c.AsByte[7] = 0x12;
	c.AsByte[8] = 0x34;
	SrbCdbGetRange(&c, &off, &len, &fua);
	WRT_CHECK_U64(off, 0x89ABCDEFu);
	WRT_CHECK_U64(len, 0x1234);
	WRT_CHECK_U64(fua, 1);
	c.AsByte[1] = 0;
	SrbCdbGetRange(&c, &off, &len, &fua);
	WRT_CHECK_U64(fua, 0);
	c.AsByte[0] = SCSIOP_SYNCHRONIZE_CACHE;
	SrbCdbGetRange(&c, &off, &len, &fua);
	WRT_CHECK_U64(off, 0x89ABCDEFu);

	/* 12-byte: LBA bytes 2 .. 5, count bytes 6 .. 9 (32 bits) */
	memset(&c, 0, sizeof(c));
	c.AsByte[0] = SCSIOP_WRITE12;
	c.AsByte[1] = 0x08;
	c.AsByte[2] = 0xFF;
	c.AsByte[3] = 0xFF;
	c.AsByte[4] = 0xFF;
	c.AsByte[5] = 0xFF;
	c.AsByte[6] = 0x80;
	c.AsByte[9] = 0x01;
	SrbCdbGetRange(&c, &off, &len, &fua);
	WRT_CHECK_U64(off, 0xFFFFFFFFu);
	WRT_CHECK_U64(len, 0x80000001u);
	WRT_CHECK_U64(fua, 1);
	c.AsByte[0] = SCSIOP_READ12;
	SrbCdbGetRange(&c, &off, &len, &fua);
	WRT_CHECK_U64(off, 0xFFFFFFFFu);

	/* 16-byte: LBA bytes 2 .. 9 (64 bits), count bytes 10 .. 13, FUA bit 3 of byte 1; READ(16), WRITE(16) and SYNCHRONIZE CACHE(16) share it */
	{
		static const UCHAR ops[3] = {SCSIOP_READ16, SCSIOP_WRITE16, SCSIOP_SYNCHRONIZE_CACHE16};
		size_t k;

		for (k = 0; k < sizeof(ops); k++) {
			memset(&c, 0, sizeof(c));
			c.AsByte[0] = ops[k];
			c.AsByte[1] = 0x08;
			c.AsByte[2] = 0x80;
			c.AsByte[3] = 0x01;
			c.AsByte[4] = 0x02;
			c.AsByte[5] = 0x03;
			c.AsByte[6] = 0x04;
			c.AsByte[7] = 0x05;
			c.AsByte[8] = 0x06;
			c.AsByte[9] = 0x07;
			c.AsByte[10] = 0xFF;
			c.AsByte[11] = 0xFF;
			c.AsByte[12] = 0xFF;
			c.AsByte[13] = 0xFF;
			off = len = fua = 99;
			SrbCdbGetRange(&c, &off, &len, &fua);
			WRT_CHECK_U64(off, 0x8001020304050607ull);
			WRT_CHECK_U64(len, 0xFFFFFFFFu);
			WRT_CHECK_U64(fua, 1);
		}
	}

	/* an output the caller does not want may be NULL */
	SrbCdbGetRange(&c, NULL, &len, NULL);
	SrbCdbGetRange(&c, &off, NULL, &fua);
}

/* ---- the stand-in engine and a rig around the real pool -------------------------------------------------------------------------- */

struct WRB_ENGINE {
	WRB_ENGINE_STATE State;
	WRB_DISK_INFO Info;
	BOOLEAN HaveInfo;
	BOOLEAN Accept;          /* WrbEngineQueueIo's answer */
	BOOLEAN ResetOnQueue;    /* a bus reset lands inside WrbEngineQueueIo (between Arm and the engine's list): it completes the SRB, then the engine refuses */
	WRB_IO_POOL *Pool;
	WRB_IO *Queued[64];
	unsigned NQueued;
};

WRB_ENGINE_STATE WrbEngineState(const WRB_ENGINE *Eng)
{
	return Eng->State;
}

BOOLEAN WrbEngineDiskInfo(const WRB_ENGINE *Eng, WRB_DISK_INFO *Info)
{
	if (!Eng->HaveInfo)
		return FALSE;
	*Info = Eng->Info;
	return TRUE;
}

BOOLEAN WrbEngineQueueIo(WRB_ENGINE *Eng, WRB_IO *Io)
{
	if (Eng->ResetOnQueue) {
		WRB_IO_RESULT res;

		memset(&res, 0, sizeof(res));
		res.SrbStatus = SRB_STATUS_BUS_RESET;
		WRT_CHECK_U64(WrbIoOrphanAll(Eng->Pool, &res), 1);
		return FALSE;
	}
	if (!Eng->Accept)
		return FALSE;
	if (Eng->NQueued < sizeof(Eng->Queued) / sizeof(Eng->Queued[0]))
		Eng->Queued[Eng->NQueued++] = Io;
	return TRUE;
}

WRB_IO_POOL *WrbEnginePool(WRB_ENGINE *Eng)
{
	return Eng->Pool;
}

typedef struct rig {
	WRB_ENGINE eng;
} rig;

static ULONG g_bs = 512; /* the block size of the rig's disk (finish_io turns a byte offset back into an LBA with it) */
static unsigned long g_alloc_base; /* ExAllocatePool2 calls made by attach (the pool): none may follow, whatever the I/O does */

static void rig_init_bs(rig *r, ULONG contexts, ULONGLONG blocks_lo, int read_only, ULONG bs)
{
	WRB_IO_POOL_PARAMS pp;
	NTSTATUS st;

	win_kshim_reset();
	memset(r, 0, sizeof(*r));
	r->eng.State = WRB_ES_READY;
	r->eng.HaveInfo = TRUE;
	r->eng.Accept = TRUE;
	g_bs = bs;
	r->eng.Info.BlockSize = bs;
	r->eng.Info.BlockCount = blocks_lo;
	r->eng.Info.SizeBytes = (ULONGLONG)blocks_lo * bs;
	r->eng.Info.ObjectSize = 4u * 1024u * 1024u;
	r->eng.Info.MaxTransfer = 1024u * 1024u;
	r->eng.Info.ReadOnly = read_only ? TRUE : FALSE;
	r->eng.Info.UnmapSupported = TRUE;
	r->eng.Info.PoolId = 7;
	strcpy(r->eng.Info.ImageId, "10c3bc2f6a7e");

	memset(&pp, 0, sizeof(pp));
	pp.Contexts = contexts;
	pp.Bounce.SmallBytes = 64u * 1024u;
	pp.Bounce.SmallCount = contexts;
	pp.Bounce.LargeBytes = 1024u * 1024u;
	pp.Bounce.LargeCount = 2;
	pp.Host.Context = NULL;
	pp.Host.Fill = WrbIoStorportFill;
	pp.Host.Notify = WrbIoStorportNotify;
	st = WrbIoPoolCreate(&pp, &r->eng.Pool);
	WRT_CHECK(NT_SUCCESS(st));
	g_alloc_base = win_kshim_state_get()->alloc_calls;
}

static void rig_init(rig *r, ULONG contexts, ULONGLONG blocks_lo, int read_only)
{
	rig_init_bs(r, contexts, blocks_lo, read_only, 512);
}

static void rig_done_refused(rig *r, ULONGLONG refused)
{
	WRB_IO_STATS stats;

	WrbIoPoolGetStats(r->eng.Pool, &stats);
	WRT_CHECK_U64(stats.Free, stats.Contexts);        /* every context is back in the pool */
	WRT_CHECK_U64(stats.Bounce.SlotsInUse[1], 0);     /* ... and every bounce slot */
	WRT_CHECK_U64(stats.Bounce.SlotsInUse[2], 0);
	WRT_CHECK_U64(stats.Refused, refused);            /* no call was refused on a state error (a test that provokes refusals on purpose says how many) */
	WRT_CHECK_U64(win_kshim_state_get()->alloc_calls, g_alloc_base); /* design 3.4: nothing is allocated after attach, whatever the I/O did */
	WRT_CHECK_U64(win_kshim_state_get()->completed_overflow, 0);
	WRT_CHECK(WrbIoPoolDestroy(r->eng.Pool));
	WRT_CHECK_U64(win_kshim_state_get()->free_secret_hits, 0); /* design 9: the bounce slots held the data of the requests; none of it left in a freed block */
	WRT_CHECK_U64(win_kshim_state_get()->bytes_live, 0); /* the pool gave back everything it took */
	WRT_CHECK_U64(win_kshim_state_get()->spin_held, 0);
	WRT_CHECK_U64(win_kshim_state_get()->completions_with_lock, 0); /* design 3.3: never a notification with a lock held */
	WRT_CHECK_U64(win_kshim_state_get()->irql, PASSIVE_LEVEL);
	/* nothing was logged: the pool and the scsi layer say something only when a call was refused or a slot misused (a refusal is one line) */
	if (win_kshim_state_get()->dbg_prints != (unsigned long)refused)
		fprintf(stderr, "  (the driver logged: %s)\n", win_kshim_state_get()->dbg_all);
	WRT_CHECK_U64(win_kshim_state_get()->dbg_prints, refused);
	WRT_CHECK_U64(win_kshim_state_get()->dbg_dropped, 0);
	WRT_CHECK_U64(win_kshim_state_get()->watch_hits, 0);
}

static void rig_done(rig *r)
{
	rig_done_refused(r, 0);
}

/* run one SRB through the miniport entry the way HwStartIo does */
static UCHAR run_srb(rig *r, tsrb *t, int with_engine, BOOLEAN *pending)
{
	win_kshim_state *k = win_kshim_state_get();
	UCHAR st;

	/* HwStartIo of a virtual miniport runs at up to DISPATCH_LEVEL with no lock held (design 3.1): everything the SCSI layer does with it runs at
	 * DISPATCH_LEVEL here, so a wait, a PASSIVE_LEVEL-only call or an allocation on that path stops the test (the shim asserts them). */
	k->irql = DISPATCH_LEVEL;
	st = WrbScsiExecute(with_engine ? &r->eng : NULL, t->srb, pending);
	k->irql = PASSIVE_LEVEL;
	WRT_CHECK_U64(k->spin_held, 0); /* no lock is held across the return */
	t->queued = *pending ? 1 : 0;
	return st;
}

/* The engine's side of one queued request: admit it (write data is copied into the bounce buffer), let the "core" do its part, complete it. */
static WRB_COMPLETE finish_io(WRB_IO *Io, wr_status core_st, const uint8_t *read_data, ULONG read_len)
{
	WRB_IO_RESULT res;
	WRB_ADMIT a = WrbIoAdmit(Io, 1000);
	const int is_write = Io->Kind != WRB_IOK_READ;
	const ULONGLONG lba = Io->Offset / g_bs;

	WRT_CHECK(a == WRB_ADMIT_OK);
	if (a != WRB_ADMIT_OK)
		return WRB_COMPLETE_REFUSED;
	if (Io->Kind == WRB_IOK_READ && core_st == WR_OK && read_data != NULL && Io->Bounce != NULL)
		memcpy(Io->Bounce, read_data, read_len);
	WrbIoResultFromStatus(core_st, is_write ? TRUE : FALSE, lba, &res);
	return WrbIoComplete(Io, &res);
}

static void cdb_rw10(uint8_t *c, UCHAR op, ULONG lba, USHORT n)
{
	memset(c, 0, 10);
	c[0] = op;
	c[2] = (uint8_t)(lba >> 24);
	c[3] = (uint8_t)(lba >> 16);
	c[4] = (uint8_t)(lba >> 8);
	c[5] = (uint8_t)lba;
	c[7] = (uint8_t)(n >> 8);
	c[8] = (uint8_t)n;
}

/* ---- 3. section 10, end to end -------------------------------------------------------------------------------------------------- */

typedef struct srow {
	wr_status st;
	int is_write;
	UCHAR srb_status;   /* SRB_STATUS_* of the completed SRB (ERROR | AUTOSENSE_VALID for a CHECK CONDITION) */
	UCHAR scsi_status;
	UCHAR key, asc, ascq;
	int info_valid;
} srow;

static void test_status_table(void)
{
#define CC SCSISTAT_CHECK_CONDITION
#define ER (SRB_STATUS_ERROR | SRB_STATUS_AUTOSENSE_VALID)
	static const srow rows[] = {
		{WR_OK, 0, SRB_STATUS_SUCCESS, SCSISTAT_GOOD, 0, 0, 0, 0},
		{WR_E_RANGE, 0, ER, CC, SCSI_SENSE_ILLEGAL_REQUEST, 0x21, 0x00, 1},
		{WR_E_RBD_READONLY, 1, ER, CC, SCSI_SENSE_DATA_PROTECT, 0x27, 0x00, 0},
		{WR_E_CANCELLED, 0, SRB_STATUS_ABORTED, SCSISTAT_GOOD, 0, 0, 0, 0},
		{WR_E_TIMEOUT, 0, SRB_STATUS_TIMEOUT, SCSISTAT_GOOD, 0, 0, 0, 0},
		{WR_E_OSD_MAP_STALE, 1, SRB_STATUS_TIMEOUT, SCSISTAT_GOOD, 0, 0, 0, 0},
		{WR_E_NET_CONNECT, 0, ER, CC, SCSI_SENSE_NOT_READY, 0x08, 0x00, 0},
		{WR_E_NET_CLOSED, 1, ER, CC, SCSI_SENSE_NOT_READY, 0x08, 0x00, 0},
		{WR_E_MON_UNREACHABLE, 0, ER, CC, SCSI_SENSE_NOT_READY, 0x08, 0x00, 0},
		{WR_E_OSD_NOSPC, 1, ER, CC, SCSI_SENSE_DATA_PROTECT, 0x27, 0x07, 0},
		{WR_E_OSD_IO, 0, ER, CC, SCSI_SENSE_MEDIUM_ERROR, 0x11, 0x00, 1}, /* a read: unrecovered read error */
		{WR_E_OSD_IO, 1, ER, CC, SCSI_SENSE_MEDIUM_ERROR, 0x0C, 0x00, 1}, /* a write: write error */
		{WR_E_OSD_ERRNO, 0, ER, CC, SCSI_SENSE_MEDIUM_ERROR, 0x11, 0x00, 1},
		{WR_E_OSD_PROTO, 1, ER, CC, SCSI_SENSE_MEDIUM_ERROR, 0x0C, 0x00, 1},
		{WR_E_CRYPTO_MAC, 0, ER, CC, SCSI_SENSE_MEDIUM_ERROR, 0x11, 0x00, 1},
		{WR_E_AUTH_DENIED, 0, ER, CC, SCSI_SENSE_NOT_READY, 0x04, 0x03, 0},
		{WR_E_OSD_PERM, 1, ER, CC, SCSI_SENSE_NOT_READY, 0x04, 0x03, 0},
		{WR_E_OSD_BLOCKLISTED, 1, ER, CC, SCSI_SENSE_NOT_READY, 0x04, 0x03, 0},
		{WR_E_RBD_NOT_FOUND, 0, ER, CC, SCSI_SENSE_NOT_READY, 0x04, 0x03, 0},
		{WR_E_RBD_LOCKED, 1, ER, CC, SCSI_SENSE_NOT_READY, 0x04, 0x03, 0},
		/* any other value: HARDWARE ERROR, internal target failure (a number the table has never seen, a positive one) */
		{(wr_status)-9999, 0, ER, CC, SCSI_SENSE_HARDWARE_ERROR, 0x44, 0x00, 0},
		{(wr_status)-1000000, 1, ER, CC, SCSI_SENSE_HARDWARE_ERROR, 0x44, 0x00, 0},
		{(wr_status)1, 0, ER, CC, SCSI_SENSE_HARDWARE_ERROR, 0x44, 0x00, 0},
		{(wr_status)2147483647, 1, ER, CC, SCSI_SENSE_HARDWARE_ERROR, 0x44, 0x00, 0},
	};
#undef CC
#undef ER
	size_t k;
	int ext;

	for (ext = 0; ext < 2; ext++)
		for (k = 0; k < sizeof(rows) / sizeof(rows[0]); k++) {
			rig r;
			tsrb t;
			uint8_t cdb[10];
			BOOLEAN pending = FALSE;
			UCHAR st;
			const ULONG lba = 0x1234u + 8u;
			const ULONG bytes = 4096u;

			rig_init(&r, 4, 1u << 20, 0);
			cdb_rw10(cdb, rows[k].is_write ? SCSIOP_WRITE : SCSIOP_READ, lba, 8);
			srb_make(&t, ext, cdb, sizeof(cdb), rows[k].is_write ? SRB_FLAGS_DATA_OUT : SRB_FLAGS_DATA_IN, bytes, 32);
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(pending && st == SRB_STATUS_PENDING && r.eng.NQueued == 1);
			if (r.eng.NQueued == 1) {
				const uint8_t data[4096] = {0x5A};

				WRT_CHECK(finish_io(r.eng.Queued[0], rows[k].st, data, sizeof(data)) == WRB_COMPLETE_DONE);
				WRT_CHECK_U64(win_kshim_state_get()->completions, 1);
				WRT_CHECK(win_kshim_state_get()->completed[0] == t.srb);
				if (SrbGetSrbStatus(t.srb) != rows[k].srb_status)
					fprintf(stderr, "  (status %d, %s, flavour %d)\n", (int)rows[k].st, rows[k].is_write ? "write" : "read", ext);
				WRT_CHECK_U64(SrbGetSrbStatus(t.srb), rows[k].srb_status);
				WRT_CHECK_U64(SrbGetScsiStatus(t.srb), rows[k].scsi_status);
				if (rows[k].scsi_status == SCSISTAT_CHECK_CONDITION) {
					/* the first LBA of the request is the INFORMATION field of a range or medium error, when it fits four bytes */
					check_fixed_sense(t.sense, 32, rows[k].key, rows[k].asc, rows[k].ascq, rows[k].info_valid, rows[k].info_valid ? lba : 0);
					WRT_CHECK_U64(SrbGetDataTransferLength(t.srb), 0);
				} else if (rows[k].srb_status == SRB_STATUS_SUCCESS) {
					WRT_CHECK_U64(SrbGetDataTransferLength(t.srb), bytes);
				}
			}
			srb_free(&t);
			rig_done(&r);
		}
}

/* ---- 4. WrbScsiExecute ---------------------------------------------------------------------------------------------------------- */

static void test_absent_and_failed_lun(void)
{
	int ext;

	for (ext = 0; ext < 2; ext++) {
		rig r;
		tsrb t;
		BOOLEAN pending = TRUE;
		UCHAR st;
		static const uint8_t inq[6] = {SCSIOP_INQUIRY, 0, 0, 0, 36, 0};
		static const uint8_t tur[6] = {SCSIOP_TEST_UNIT_READY};
		static const uint8_t rd[10] = {SCSIOP_READ, 0, 0, 0, 0, 0, 0, 0, 1, 0};
		static const uint8_t luns[12] = {SCSIOP_REPORT_LUNS, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0};

		rig_init(&r, 4, 1000, 0);

		/* no engine at all (nothing attached): INQUIRY says "no device on this LUN" (qualifier 011b, type 1Fh), everything else is
		 * ILLEGAL REQUEST / 25h:00h, and no I/O is ever queued */
		srb_make(&t, ext, inq, sizeof(inq), SRB_FLAGS_DATA_IN, 36, 18);
		st = run_srb(&r, &t, 0, &pending);
		WRT_CHECK(!pending && st == SRB_STATUS_SUCCESS);
		WRT_CHECK_U64(t.data[0], 0x7F);
		WRT_CHECK_U64(SrbGetDataTransferLength(t.srb), 36);
		srb_free(&t);
		srb_make(&t, ext, tur, sizeof(tur), 0, 0, 18);
		st = run_srb(&r, &t, 0, &pending);
		WRT_CHECK(!pending && (st & SRB_STATUS_AUTOSENSE_VALID) != 0 && SRB_STATUS(st) == SRB_STATUS_ERROR);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x25, 0x00, 0, 0);
		srb_free(&t);
		srb_make(&t, ext, rd, sizeof(rd), SRB_FLAGS_DATA_IN, 512, 18);
		st = run_srb(&r, &t, 0, &pending);
		WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x25, 0x00, 0, 0);
		srb_free(&t);
		srb_make(&t, ext, luns, sizeof(luns), SRB_FLAGS_DATA_IN, 32, 18);
		st = run_srb(&r, &t, 0, &pending);
		WRT_CHECK(!pending && st == SRB_STATUS_SUCCESS);
		WRT_CHECK_U64(t.data[3], 0); /* LUN LIST LENGTH 0: no LUN until the image is open */
		srb_free(&t);

		/* an engine that is still starting has no LUN either (design 3.2) */
		r.eng.State = WRB_ES_STARTING;
		r.eng.HaveInfo = FALSE;
		srb_make(&t, ext, tur, sizeof(tur), 0, 0, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x25, 0x00, 0, 0);
		srb_free(&t);

		/* an open disk that failed: NOT READY, manual intervention required, for every command that needs the disk */
		r.eng.State = WRB_ES_FAILED;
		r.eng.HaveInfo = TRUE;
		srb_make(&t, ext, tur, sizeof(tur), 0, 0, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_NOT_READY, 0x04, 0x03, 0, 0);
		srb_free(&t);
		srb_make(&t, ext, rd, sizeof(rd), SRB_FLAGS_DATA_IN, 512, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR && r.eng.NQueued == 0);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_NOT_READY, 0x04, 0x03, 0, 0);
		srb_free(&t);

		/* a failed open: no disk information at all, so no LUN */
		r.eng.HaveInfo = FALSE;
		srb_make(&t, ext, tur, sizeof(tur), 0, 0, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x25, 0x00, 0, 0);
		srb_free(&t);
		rig_done(&r);
	}
}

static void test_ready_answers(void)
{
	int ext;

	for (ext = 0; ext < 2; ext++) {
		rig r;
		tsrb t;
		BOOLEAN pending = TRUE;
		UCHAR st;
		static const uint8_t inq[6] = {SCSIOP_INQUIRY, 0, 0, 0, 255, 0};
		static const uint8_t tur[6] = {SCSIOP_TEST_UNIT_READY};
		static const uint8_t cap10[10] = {SCSIOP_READ_CAPACITY};
		static const uint8_t cap16[16] = {SCSIOP_READ_CAPACITY16, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0};
		static const uint8_t luns[12] = {SCSIOP_REPORT_LUNS, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0};
		static const uint8_t ms6[6] = {SCSIOP_MODE_SENSE, 0x08, 0x08, 0, 255, 0};
		static const uint8_t unknown[6] = {0xFF};
		static const uint8_t start[6] = {SCSIOP_START_STOP_UNIT, 0, 0, 0, 1, 0};

		rig_init(&r, 4, 1000, 0);

		srb_make(&t, ext, tur, sizeof(tur), 0, 0, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && st == SRB_STATUS_SUCCESS && SrbGetScsiStatus(t.srb) == SCSISTAT_GOOD);
		srb_free(&t);
		srb_make(&t, ext, start, sizeof(start), 0, 0, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && st == SRB_STATUS_SUCCESS);
		srb_free(&t);

		/* standard INQUIRY: a direct-access device, WINRBD / RBD DISK; the answer is as long as the SRB's buffer lets it be */
		srb_make(&t, ext, inq, sizeof(inq), SRB_FLAGS_DATA_IN, 96, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && st == SRB_STATUS_SUCCESS);
		WRT_CHECK_U64(t.data[0], 0x00);
		WRT_CHECK_U64(t.data[1] & 0x80, 0); /* not removable */
		WRT_CHECK(memcmp(t.data + 8, "WINRBD  ", 8) == 0 && memcmp(t.data + 16, "RBD DISK", 8) == 0);
		WRT_CHECK(SrbGetDataTransferLength(t.srb) >= 36 && SrbGetDataTransferLength(t.srb) <= 96);
		srb_free(&t);

		/* a buffer shorter than the answer: DATA OVERRUN with the length set, and not a byte written past the buffer (exact heap block) */
		srb_make(&t, ext, inq, sizeof(inq), SRB_FLAGS_DATA_IN, 20, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && st == SRB_STATUS_DATA_OVERRUN);
		WRT_CHECK_U64(SrbGetDataTransferLength(t.srb), 20);
		WRT_CHECK(memcmp(t.data + 8, "WINRBD  ", 8) == 0);
		srb_free(&t);

		/* an INQUIRY whose allocation length is below the buffer: the allocation length wins, the rest of the buffer is not touched */
		{
			static const uint8_t inq8[6] = {SCSIOP_INQUIRY, 0, 0, 0, 8, 0};

			srb_make(&t, ext, inq8, sizeof(inq8), SRB_FLAGS_DATA_IN, 96, 18);
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(st == SRB_STATUS_SUCCESS);
			WRT_CHECK_U64(SrbGetDataTransferLength(t.srb), 8);
			WRT_CHECK(is_const(t.data + 8, 88, 0xEE));
			srb_free(&t);
		}

		/* READ CAPACITY (10): last LBA 999, block length 512 */
		srb_make(&t, ext, cap10, sizeof(cap10), SRB_FLAGS_DATA_IN, 8, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(st == SRB_STATUS_SUCCESS && SrbGetDataTransferLength(t.srb) == 8);
		WRT_CHECK_U64(((ULONG)t.data[0] << 24) | (t.data[1] << 16) | (t.data[2] << 8) | t.data[3], 999);
		WRT_CHECK_U64(((ULONG)t.data[4] << 24) | (t.data[5] << 16) | (t.data[6] << 8) | t.data[7], 512);
		srb_free(&t);

		/* READ CAPACITY (16): the same, plus thin provisioning with zeroes on read (LBPME, LBPRZ) */
		srb_make(&t, ext, cap16, sizeof(cap16), SRB_FLAGS_DATA_IN, 32, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(st == SRB_STATUS_SUCCESS && SrbGetDataTransferLength(t.srb) == 32);
		WRT_CHECK(is_const(t.data, 6, 0) && t.data[6] == 0x03 && t.data[7] == 0xE7); /* last LBA 999 = 0x3E7 */
		WRT_CHECK_U64(((ULONG)t.data[8] << 24) | (t.data[9] << 16) | (t.data[10] << 8) | t.data[11], 512);
		WRT_CHECK((t.data[14] & 0x80) != 0 && (t.data[14] & 0x40) != 0);
		srb_free(&t);

		srb_make(&t, ext, luns, sizeof(luns), SRB_FLAGS_DATA_IN, 32, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(st == SRB_STATUS_SUCCESS);
		WRT_CHECK_U64(t.data[3], 8); /* LUN LIST LENGTH: one LUN, LUN 0 */
		WRT_CHECK(is_const(t.data + 8, 8, 0));
		srb_free(&t);

		/* MODE SENSE (6), caching page: the write cache is off (design 7.4); not write protected */
		srb_make(&t, ext, ms6, sizeof(ms6), SRB_FLAGS_DATA_IN, 64, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(st == SRB_STATUS_SUCCESS && SrbGetDataTransferLength(t.srb) >= 4 + 20);
		WRT_CHECK_U64(t.data[0] + 1u, SrbGetDataTransferLength(t.srb)); /* MODE DATA LENGTH counts the bytes after itself */
		WRT_CHECK_U64(t.data[2] & 0x80, 0);
		WRT_CHECK_U64(t.data[4] & 0x3F, 0x08);
		WRT_CHECK_U64(t.data[6] & 0x04, 0); /* WCE */
		WRT_CHECK_U64(t.data[6] & 0x01, 0); /* RCD */
		srb_free(&t);

		/* an opcode the driver does not have */
		srb_make(&t, ext, unknown, sizeof(unknown), 0, 0, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x20, 0x00, 0, 0);
		srb_free(&t);

		/* a CDB shorter than its opcode's group: INVALID FIELD IN CDB, nothing read past it */
		srb_make(&t, ext, cap10, 6, SRB_FLAGS_DATA_IN, 8, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x24, 0x00, 0, 0);
		srb_free(&t);

		/* no CDB at all: an invalid request (an extended SRB with CdbLength 0 has no CDB to read) */
		srb_make(&t, ext, tur, 0, 0, 0, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && st == SRB_STATUS_INVALID_REQUEST);
		srb_free(&t);

		WRT_CHECK_U64(r.eng.NQueued, 0);
		rig_done(&r);
	}
}

static void test_io(void)
{
	int ext;

	for (ext = 0; ext < 2; ext++) {
		rig r;
		tsrb t;
		BOOLEAN pending = FALSE;
		UCHAR st;
		uint8_t cdb[16];
		uint8_t pattern[8192];
		size_t k;
		WRB_IO *io;

		for (k = 0; k < sizeof(pattern); k++)
			pattern[k] = (uint8_t)(k * 7u + 3u);
		rig_init(&r, 4, 1000, 0);
		/* the data of the write below passes through a bounce slot, and the read pattern through another: none of it may be in a block the pool
		 * frees at the end (rig_done checks) */
		win_kshim_watch_mem("winrbd-write-pattern", 20);
		win_kshim_watch_mem(pattern, 16);

		/* READ(10) of 8 blocks at LBA 100: queued with byte offset 51200 and length 4096; the SRB is the engine's now */
		cdb_rw10(cdb, SCSIOP_READ, 100, 8);
		srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_IN, 4096, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(pending && st == SRB_STATUS_PENDING && r.eng.NQueued == 1);
		io = r.eng.Queued[0];
		WRT_CHECK(io != NULL && io->Kind == WRB_IOK_READ && io->Offset == 100u * 512u && io->Length == 4096u);
		WRT_CHECK(t.mp.Io == io); /* the SRB extension names the context, so a reset can find it */
		WRT_CHECK(finish_io(io, WR_OK, pattern, 4096) == WRB_COMPLETE_DONE);
		WRT_CHECK_U64(SrbGetSrbStatus(t.srb), SRB_STATUS_SUCCESS);
		WRT_CHECK_U64(SrbGetScsiStatus(t.srb), SCSISTAT_GOOD);
		WRT_CHECK_U64(SrbGetDataTransferLength(t.srb), 4096);
		WRT_CHECK(memcmp(t.data, pattern, 4096) == 0);
		srb_free(&t);

		/* a failed READ must not hand stale bounce-buffer bytes to the requester (the 0xEE fill of the SRB buffer survives) */
		r.eng.NQueued = 0;
		cdb_rw10(cdb, SCSIOP_READ, 0, 8);
		srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_IN, 4096, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(pending && r.eng.NQueued == 1);
		WRT_CHECK(finish_io(r.eng.Queued[0], WR_E_OSD_IO, pattern, 4096) == WRB_COMPLETE_DONE);
		WRT_CHECK_U64(SrbGetScsiStatus(t.srb), SCSISTAT_CHECK_CONDITION);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_MEDIUM_ERROR, 0x11, 0x00, 1, 0);
		WRT_CHECK(is_const(t.data, 4096, 0xEE));
		srb_free(&t);

		/* WRITE(10): the data is copied into the bounce buffer when the engine admits the request (what the core will send) */
		r.eng.NQueued = 0;
		cdb_rw10(cdb, SCSIOP_WRITE, 2000 - 16, 16); /* the last 16 blocks of a 1000-block disk are 984 .. 999: 2000 is out of range */
		srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_OUT, 8192, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR && r.eng.NQueued == 0);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x21, 0x00, 1, 1984);
		srb_free(&t);

		cdb_rw10(cdb, SCSIOP_WRITE, 984, 16);
		memcpy(pattern + 0, "winrbd-write-pattern", 20);
		srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_OUT, 8192, 18);
		memcpy(t.data, pattern, 8192);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(pending && r.eng.NQueued == 1);
		io = r.eng.Queued[0];
		WRT_CHECK(io->Kind == WRB_IOK_WRITE && io->Offset == 984u * 512u && io->Length == 8192u);
		{
			WRB_ADMIT a = WrbIoAdmit(io, 1000);
			WRB_IO_RESULT res;

			WRT_CHECK(a == WRB_ADMIT_OK);
			WRT_CHECK(io->Bounce != NULL && io->Req.kind == WR_IO_WRITE && io->Req.offset == 984u * 512u && io->Req.length == 8192u);
			WRT_CHECK(io->Req.buf == io->Bounce && io->Req.user == io && io->Req.timeout_ms == 1000);
			WRT_CHECK(memcmp(io->Bounce, pattern, 8192) == 0);
			memset(t.data, 0x11, 8192); /* the requester's buffer is of no further use to the core: the copy is what is sent */
			WRT_CHECK(memcmp(io->Bounce, pattern, 8192) == 0);
			WrbIoResultFromStatus(WR_OK, TRUE, 984, &res);
			WRT_CHECK(WrbIoComplete(io, &res) == WRB_COMPLETE_DONE);
		}
		WRT_CHECK_U64(SrbGetSrbStatus(t.srb), SRB_STATUS_SUCCESS);
		WRT_CHECK_U64(SrbGetDataTransferLength(t.srb), 8192);
		srb_free(&t);

		/* the transfer length of the SRB must equal blocks * block size: a mismatch is refused before the engine sees it */
		r.eng.NQueued = 0;
		cdb_rw10(cdb, SCSIOP_READ, 0, 8);
		srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_IN, 2048, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && r.eng.NQueued == 0 && (SRB_STATUS(st) == SRB_STATUS_ERROR || st == SRB_STATUS_DATA_OVERRUN));
		srb_free(&t);

		/* SYNCHRONIZE CACHE (10): a flush barrier, no data */
		cdb_rw10(cdb, SCSIOP_SYNCHRONIZE_CACHE, 0, 0);
		srb_make(&t, ext, cdb, 10, 0, 0, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(pending && r.eng.NQueued == 1 && r.eng.Queued[0]->Kind == WRB_IOK_FLUSH);
		WRT_CHECK(finish_io(r.eng.Queued[0], WR_OK, NULL, 0) == WRB_COMPLETE_DONE);
		WRT_CHECK_U64(SrbGetSrbStatus(t.srb), SRB_STATUS_SUCCESS);
		srb_free(&t);

		/* READ(16) and WRITE(16) with a 64-bit LBA far outside the disk: refused by the range check with no wrap of a 32-bit field */
		r.eng.NQueued = 0;
		memset(cdb, 0, sizeof(cdb));
		cdb[0] = SCSIOP_READ16;
		cdb[2] = 0xFF;
		cdb[9] = 0x01;
		cdb[13] = 0x08;
		srb_make(&t, ext, cdb, 16, SRB_FLAGS_DATA_IN, 4096, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && r.eng.NQueued == 0 && SRB_STATUS(st) == SRB_STATUS_ERROR);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x21, 0x00, 0, 0); /* more than 32 bits: INFORMATION is not valid */
		srb_free(&t);

		/* a transfer of zero blocks inside the disk is good, and costs the engine nothing */
		cdb_rw10(cdb, SCSIOP_READ, 10, 0);
		srb_make(&t, ext, cdb, 10, 0, 0, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && st == SRB_STATUS_SUCCESS && r.eng.NQueued == 0);
		srb_free(&t);

		rig_done(&r);
	}
}

static void test_read_only_disk(void)
{
	rig r;
	tsrb t;
	BOOLEAN pending = TRUE;
	uint8_t cdb[10];
	UCHAR st;
	static const uint8_t ms6[6] = {SCSIOP_MODE_SENSE, 0x08, 0x08, 0, 255, 0};

	rig_init(&r, 4, 1000, 1);
	cdb_rw10(cdb, SCSIOP_WRITE, 0, 8);
	srb_make(&t, 0, cdb, 10, SRB_FLAGS_DATA_OUT, 4096, 18);
	st = run_srb(&r, &t, 1, &pending);
	WRT_CHECK(!pending && r.eng.NQueued == 0 && SRB_STATUS(st) == SRB_STATUS_ERROR);
	check_fixed_sense(t.sense, 18, SCSI_SENSE_DATA_PROTECT, 0x27, 0x00, 0, 0);
	srb_free(&t);

	/* reads are fine, and the mode parameter header says write protected */
	cdb_rw10(cdb, SCSIOP_READ, 0, 8);
	srb_make(&t, 0, cdb, 10, SRB_FLAGS_DATA_IN, 4096, 18);
	st = run_srb(&r, &t, 1, &pending);
	WRT_CHECK(pending && r.eng.NQueued == 1);
	WRT_CHECK(finish_io(r.eng.Queued[0], WR_OK, NULL, 0) == WRB_COMPLETE_DONE);
	srb_free(&t);
	srb_make(&t, 0, ms6, sizeof(ms6), SRB_FLAGS_DATA_IN, 64, 18);
	st = run_srb(&r, &t, 1, &pending);
	WRT_CHECK(st == SRB_STATUS_SUCCESS && (t.data[2] & 0x80) != 0);
	srb_free(&t);
	rig_done(&r);
}

static void test_pool_and_engine_limits(void)
{
	int ext;

	for (ext = 0; ext < 2; ext++) {
		rig r;
		tsrb t[3];
		tsrb tq;
		BOOLEAN pending = FALSE;
		uint8_t cdb[10];
		UCHAR st;
		size_t k;

		/* a pool of two contexts: the third request is answered BUSY (storport retries it), and the pool recovers when one completes */
		rig_init(&r, 2, 1000, 0);
		cdb_rw10(cdb, SCSIOP_READ, 0, 8);
		for (k = 0; k < 3; k++)
			srb_make(&t[k], ext, cdb, 10, SRB_FLAGS_DATA_IN, 4096, 18);
		st = run_srb(&r, &t[0], 1, &pending);
		WRT_CHECK(pending && st == SRB_STATUS_PENDING);
		st = run_srb(&r, &t[1], 1, &pending);
		WRT_CHECK(pending && st == SRB_STATUS_PENDING);
		pending = TRUE;
		st = run_srb(&r, &t[2], 1, &pending);
		WRT_CHECK(!pending && st == SRB_STATUS_BUSY);
		WRT_CHECK(is_const(t[2].data, 4096, 0xEE));
		WRT_CHECK(finish_io(r.eng.Queued[0], WR_OK, NULL, 0) == WRB_COMPLETE_DONE);
		st = run_srb(&r, &t[2], 1, &pending);
		WRT_CHECK(pending && st == SRB_STATUS_PENDING);
		WRT_CHECK(finish_io(r.eng.Queued[1], WR_OK, NULL, 0) == WRB_COMPLETE_DONE);
		WRT_CHECK(finish_io(r.eng.Queued[2], WR_OK, NULL, 0) == WRB_COMPLETE_DONE);
		for (k = 0; k < 3; k++)
			srb_free(&t[k]);
		rig_done(&r);

		/* the engine refuses the request (it is stopping): the SRB is ours to fail, and the context goes back */
		rig_init(&r, 2, 1000, 0);
		r.eng.Accept = FALSE;
		srb_make(&tq, ext, cdb, 10, SRB_FLAGS_DATA_IN, 4096, 18);
		pending = TRUE;
		st = run_srb(&r, &tq, 1, &pending);
		WRT_CHECK(!pending && st == SRB_STATUS_NO_DEVICE);
		srb_free(&tq);
		rig_done(&r);

		/* storport could not map the data buffer (low memory): BUSY, length 0, nothing queued, nothing leaked */
		rig_init(&r, 2, 1000, 0);
		srb_make(&tq, ext, cdb, 10, SRB_FLAGS_DATA_IN, 4096, 18);
		free(tq.data);
		tq.data = NULL;
		if (ext)
			((PSTORAGE_REQUEST_BLOCK)tq.srb)->DataBuffer = NULL;
		else
			((PSCSI_REQUEST_BLOCK)tq.srb)->DataBuffer = NULL;
		pending = TRUE;
		st = run_srb(&r, &tq, 1, &pending);
		WRT_CHECK(!pending && st == SRB_STATUS_BUSY && r.eng.NQueued == 0);
		WRT_CHECK_U64(SrbGetDataTransferLength(tq.srb), 0);
		srb_free(&tq);
		rig_done(&r);

		/* the disk information promises more than one bounce slot holds (an engine / profile mismatch): refused once, with a status that is
		 * not retried, never BUSY (storport would re-queue that until its own timer fires a reset); nothing queued, nothing leaked */
		rig_init(&r, 2, 1u << 20, 0);
		r.eng.Info.MaxTransfer = 2u * 1024u * 1024u; /* the pool's large slot is 1 MiB */
		cdb_rw10(cdb, SCSIOP_READ, 0, 4096);         /* 4096 blocks of 512 bytes = 2 MiB */
		srb_make(&tq, ext, cdb, 10, SRB_FLAGS_DATA_IN, 2u * 1024u * 1024u, 18);
		pending = TRUE;
		st = run_srb(&r, &tq, 1, &pending);
		WRT_CHECK(!pending && st == SRB_STATUS_INVALID_REQUEST && r.eng.NQueued == 0);
		WRT_CHECK_U64(SrbGetDataTransferLength(tq.srb), 0);
		WRT_CHECK(is_const(tq.data, 2u * 1024u * 1024u, 0xEE));
		srb_free(&tq);
		cdb_rw10(cdb, SCSIOP_WRITE, 0, 4096);
		srb_make(&tq, ext, cdb, 10, SRB_FLAGS_DATA_OUT, 2u * 1024u * 1024u, 18);
		pending = TRUE;
		st = run_srb(&r, &tq, 1, &pending);
		WRT_CHECK(!pending && st == SRB_STATUS_INVALID_REQUEST && r.eng.NQueued == 0);
		srb_free(&tq);
		rig_done(&r);
	}
}

/* 512 and 4096 (design 7.3): the same commands on a disk of either block size, the byte range from blocks * block size in 64 bits, and the
 * limits: a transfer of exactly MaxTransfer is served, one block more is not, a block count or an LBA that would wrap a multiplication is
 * refused before the engine sees it. */
static void test_block_sizes(void)
{
	static const ULONG sizes[2] = {512, 4096};
	size_t b;

	for (b = 0; b < 2; b++) {
		const ULONG bs = sizes[b];
		const ULONG max_blocks = (1024u * 1024u) / bs; /* MaxTransfer of the rig is 1 MiB */
		int ext;

		for (ext = 0; ext < 2; ext++) {
			rig r;
			tsrb t;
			BOOLEAN pending = FALSE;
			uint8_t cdb[16];
			UCHAR st;
			ULONG blocks = 1u << 20; /* 512 MiB or 4 GiB: the disk is bigger than any transfer */

			rig_init_bs(&r, 4, blocks, 0, bs);

			/* READ CAPACITY: the last LBA and the block length, in both sizes of the command */
			{
				static const uint8_t cap10[10] = {SCSIOP_READ_CAPACITY};
				static const uint8_t cap16[16] = {SCSIOP_READ_CAPACITY16, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0};

				srb_make(&t, ext, cap10, sizeof(cap10), SRB_FLAGS_DATA_IN, 8, 18);
				st = run_srb(&r, &t, 1, &pending);
				WRT_CHECK(st == SRB_STATUS_SUCCESS);
				WRT_CHECK_U64(((ULONG)t.data[0] << 24) | (t.data[1] << 16) | (t.data[2] << 8) | t.data[3], blocks - 1);
				WRT_CHECK_U64(((ULONG)t.data[4] << 24) | (t.data[5] << 16) | (t.data[6] << 8) | t.data[7], bs);
				srb_free(&t);
				srb_make(&t, ext, cap16, sizeof(cap16), SRB_FLAGS_DATA_IN, 32, 18);
				st = run_srb(&r, &t, 1, &pending);
				WRT_CHECK(st == SRB_STATUS_SUCCESS);
				WRT_CHECK_U64(((ULONG)t.data[4] << 24) | (t.data[5] << 16) | (t.data[6] << 8) | t.data[7], blocks - 1);
				WRT_CHECK_U64(((ULONG)t.data[8] << 24) | (t.data[9] << 16) | (t.data[10] << 8) | t.data[11], bs);
				srb_free(&t);
			}

			/* a two-block read in the middle: byte offset and length are blocks * block size */
			cdb_rw10(cdb, SCSIOP_READ, 1000, 2);
			srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_IN, 2 * bs, 18);
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(pending && r.eng.NQueued == 1);
			if (r.eng.NQueued == 1) {
				WRT_CHECK(r.eng.Queued[0]->Offset == (ULONGLONG)1000 * bs && r.eng.Queued[0]->Length == (ULONGLONG)2 * bs);
				WRT_CHECK(finish_io(r.eng.Queued[0], WR_OK, NULL, 0) == WRB_COMPLETE_DONE);
			}
			srb_free(&t);

			/* the SRB's transfer length must be blocks * block size: the other block size's idea of it is refused, nothing is queued */
			r.eng.NQueued = 0;
			cdb_rw10(cdb, SCSIOP_READ, 1000, 2);
			srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_IN, 2 * (bs == 512 ? 4096u : 512u), 18);
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(!pending && r.eng.NQueued == 0 && (SRB_STATUS(st) == SRB_STATUS_ERROR || st == SRB_STATUS_DATA_OVERRUN));
			WRT_CHECK(is_const(t.data, t.data_len, 0xEE));
			srb_free(&t);
			cdb_rw10(cdb, SCSIOP_WRITE, 1000, 2);
			srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_OUT, 2 * bs - 1, 18); /* one byte short */
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(!pending && r.eng.NQueued == 0);
			srb_free(&t);

			/* exactly MaxTransfer is served; one block more is not (it would not fit a bounce slot) */
			cdb_rw10(cdb, SCSIOP_WRITE, 0, (USHORT)max_blocks);
			srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_OUT, max_blocks * bs, 18);
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(pending && r.eng.NQueued == 1);
			if (r.eng.NQueued == 1)
				WRT_CHECK(finish_io(r.eng.Queued[0], WR_OK, NULL, 0) == WRB_COMPLETE_DONE);
			srb_free(&t);
			r.eng.NQueued = 0;
			cdb_rw10(cdb, SCSIOP_WRITE, 0, (USHORT)(max_blocks + 1));
			srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_OUT, (max_blocks + 1) * bs, 18);
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(!pending && r.eng.NQueued == 0 && SRB_STATUS(st) != SRB_STATUS_SUCCESS);
			srb_free(&t);

			/* the last block of the disk is reachable, one past it is not, and a range that ends past it is not (the sum is checked without a wrap) */
			cdb_rw10(cdb, SCSIOP_READ, blocks - 1, 1);
			srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_IN, bs, 18);
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(pending);
			if (pending)
				WRT_CHECK(finish_io(r.eng.Queued[r.eng.NQueued - 1], WR_OK, NULL, 0) == WRB_COMPLETE_DONE);
			srb_free(&t);
			r.eng.NQueued = 0;
			cdb_rw10(cdb, SCSIOP_READ, blocks - 1, 2);
			srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_IN, 2 * bs, 18);
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR);
			check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x21, 0x00, 1, blocks - 1);
			srb_free(&t);
			cdb_rw10(cdb, SCSIOP_READ, blocks, 1);
			srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_IN, bs, 18);
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR && r.eng.NQueued == 0);
			srb_free(&t);

			/* READ(16): an LBA whose byte offset wraps 64 bits (2^64 / block size) is out of range, not offset 0; a block count that wraps
			 * a 32-bit length (0xFFFFFFFF blocks) is refused; neither reaches the engine */
			{
				const uint64_t wrap_lba = (uint64_t)1 << (bs == 512 ? 55 : 52);
				const uint32_t counts[3] = {1u, 0xFFFFFFFFu, 0x80000000u};
				size_t c;

				for (c = 0; c < 3; c++) {
					size_t i;

					memset(cdb, 0, sizeof(cdb));
					cdb[0] = SCSIOP_READ16;
					for (i = 0; i < 8; i++)
						cdb[2 + i] = (uint8_t)(wrap_lba >> (56 - 8 * i));
					cdb[10] = (uint8_t)(counts[c] >> 24);
					cdb[11] = (uint8_t)(counts[c] >> 16);
					cdb[12] = (uint8_t)(counts[c] >> 8);
					cdb[13] = (uint8_t)counts[c];
					srb_make(&t, ext, cdb, 16, SRB_FLAGS_DATA_IN, bs, 18);
					st = run_srb(&r, &t, 1, &pending);
					WRT_CHECK(!pending && r.eng.NQueued == 0 && SRB_STATUS(st) == SRB_STATUS_ERROR);
					srb_free(&t);
					/* the same block counts from LBA 0: too long for the transfer limit, so refused too */
					cdb[2] = cdb[3] = cdb[4] = cdb[5] = cdb[6] = cdb[7] = cdb[8] = cdb[9] = 0;
					if (counts[c] > max_blocks) {
						srb_make(&t, ext, cdb, 16, SRB_FLAGS_DATA_IN, bs, 18);
						st = run_srb(&r, &t, 1, &pending);
						WRT_CHECK(!pending && r.eng.NQueued == 0 && SRB_STATUS(st) != SRB_STATUS_SUCCESS);
						srb_free(&t);
					}
				}
			}
			rig_done(&r);
		}
	}
}


/* ---- 5. adversarial additions ------------------------------------------------------------------------------------------------------ */

/* An independent oracle for design section 10, written from the TABLE and the names of the core's status list (wr_err.h), not from the numeric
 * ranges the driver uses: a code is mapped by what it is called. A new code in an existing block (a new WR_E_M2_*, WR_E_AUTH_*, WR_E_RBD_*) is
 * decided by its prefix, a code in no row of the table is HARDWARE ERROR, and every number that is not a code at all is too. */
static int has_prefix(const char *name, const char *prefix)
{
	return strncmp(name, prefix, strlen(prefix)) == 0;
}

static void oracle_section10(const char *name, wr_status st, int is_write, ULONGLONG lba, WRB_IO_RESULT *e)
{
	UCHAR key = 0, asc = 0, ascq = 0;
	int with_lba = 0;
	UCHAR srb = 0;

	memset(e, 0, sizeof(*e));
	e->ScsiStatus = SCSISTAT_GOOD;
	if (st == WR_OK) {
		e->SrbStatus = SRB_STATUS_SUCCESS;
		return;
	}
	if (strcmp(name, "WR_E_RANGE") == 0) {
		key = SCSI_SENSE_ILLEGAL_REQUEST;
		asc = 0x21;
		with_lba = 1;
	} else if (strcmp(name, "WR_E_RBD_READONLY") == 0) {
		key = SCSI_SENSE_DATA_PROTECT;
		asc = 0x27;
	} else if (strcmp(name, "WR_E_CANCELLED") == 0) {
		srb = SRB_STATUS_ABORTED;
	} else if (strcmp(name, "WR_E_TIMEOUT") == 0 || strcmp(name, "WR_E_OSD_MAP_STALE") == 0) {
		srb = SRB_STATUS_TIMEOUT;
	} else if (strcmp(name, "WR_E_NET_CONNECT") == 0 || strcmp(name, "WR_E_NET_CLOSED") == 0 || strcmp(name, "WR_E_MON_UNREACHABLE") == 0 ||
		   has_prefix(name, "WR_E_M2_")) {
		key = SCSI_SENSE_NOT_READY;
		asc = 0x08;
	} else if (strcmp(name, "WR_E_OSD_NOSPC") == 0) {
		key = SCSI_SENSE_DATA_PROTECT;
		asc = 0x27;
		ascq = 0x07;
	} else if (strcmp(name, "WR_E_OSD_IO") == 0 || strcmp(name, "WR_E_OSD_ERRNO") == 0 || strcmp(name, "WR_E_OSD_PROTO") == 0 ||
		   strcmp(name, "WR_E_OSD_NOENT") == 0 || strcmp(name, "WR_E_CRYPTO_MAC") == 0) {
		key = SCSI_SENSE_MEDIUM_ERROR;
		asc = is_write ? 0x0C : 0x11;
		with_lba = 1;
	} else if (strcmp(name, "WR_E_OSD_PERM") == 0 || strcmp(name, "WR_E_OSD_BLOCKLISTED") == 0 || has_prefix(name, "WR_E_AUTH_") ||
		   has_prefix(name, "WR_E_RBD_")) {
		key = SCSI_SENSE_NOT_READY;
		asc = 0x04;
		ascq = 0x03;
	} else {
		key = SCSI_SENSE_HARDWARE_ERROR;
		asc = 0x44;
	}
	if (srb != 0) {
		e->SrbStatus = srb;
		return;
	}
	e->SrbStatus = SRB_STATUS_ERROR;
	e->ScsiStatus = SCSISTAT_CHECK_CONDITION;
	e->SenseKey = key;
	e->Asc = asc;
	e->Ascq = ascq;
	if (with_lba && lba <= 0xFFFFFFFFull) {
		e->InfoValid = TRUE;
		e->Information = (ULONG)lba;
	}
}

static void check_status_row(const char *name, wr_status st)
{
	static const ULONGLONG lbas[] = {0, 1, 0xFFFFFFFFull, 0x100000000ull, 0xFFFFFFFFFFFFFFFFull};
	size_t l;
	int w;

	for (w = 0; w < 2; w++)
		for (l = 0; l < sizeof(lbas) / sizeof(lbas[0]); l++) {
			WRB_IO_RESULT want, got;

			oracle_section10(name, st, w, lbas[l], &want);
			memset(&got, 0xA5, sizeof(got));
			WrbIoResultFromStatus(st, w ? TRUE : FALSE, lbas[l], &got);
			if (got.SrbStatus != want.SrbStatus || got.ScsiStatus != want.ScsiStatus || got.SenseKey != want.SenseKey || got.Asc != want.Asc ||
			    got.Ascq != want.Ascq || got.InfoValid != want.InfoValid || got.Information != want.Information)
				fprintf(stderr, "  (status %d %s, %s, lba %llu: got srb %02x scsi %02x sense %x/%02x/%02x info %d/%08x, want srb %02x scsi %02x sense %x/%02x/%02x info %d/%08x)\n",
					(int)st, name, w ? "write" : "read", (unsigned long long)lbas[l], got.SrbStatus, got.ScsiStatus, got.SenseKey, got.Asc, got.Ascq,
					got.InfoValid, got.Information, want.SrbStatus, want.ScsiStatus, want.SenseKey, want.Asc, want.Ascq, want.InfoValid, want.Information);
			WRT_CHECK_U64(got.SrbStatus, want.SrbStatus);
			WRT_CHECK_U64(got.ScsiStatus, want.ScsiStatus);
			WRT_CHECK_U64(got.SenseKey, want.SenseKey);
			WRT_CHECK_U64(got.Asc, want.Asc);
			WRT_CHECK_U64(got.Ascq, want.Ascq);
			WRT_CHECK_U64(got.InfoValid, want.InfoValid);
			WRT_CHECK_U64(got.Information, want.Information);
		}
}

/* Every code of the core's list, by name, and every number around and between them: the table of section 10 with no gap (a code that no row names
 * is HARDWARE ERROR, never a success, never "retry"). */
static void test_status_sweep(void)
{
	static const struct {
		const char *name;
		wr_status st;
	} all[] = {
#define WRT_X(name, code, text) {#name, name},
		WR_STATUS_LIST(WRT_X)
#undef WRT_X
	};
	size_t k;
	int n;
	size_t listed = 0;

	WRT_CHECK(sizeof(all) / sizeof(all[0]) > 100); /* the list is not empty (a macro that stopped expanding would pass an empty loop) */
	check_status_row("WR_OK", WR_OK);
	for (k = 0; k < sizeof(all) / sizeof(all[0]); k++) {
		WRT_CHECK(strcmp(wr_status_name(all[k].st), all[k].name) == 0);
		check_status_row(all[k].name, all[k].st);
		listed++;
	}
	/* numbers that are no code: -400 .. +400 minus the listed ones, and the extremes */
	for (n = -400; n <= 400; n++) {
		int is_listed = 0;

		for (k = 0; k < sizeof(all) / sizeof(all[0]); k++)
			if (all[k].st == (wr_status)n)
				is_listed = 1;
		if (is_listed || n == 0)
			continue;
		check_status_row("WR_E_UNKNOWN", (wr_status)n);
	}
	check_status_row("WR_E_UNKNOWN", (wr_status)INT32_MIN);
	check_status_row("WR_E_UNKNOWN", (wr_status)INT32_MAX);
	check_status_row("WR_E_UNKNOWN", (wr_status)(INT32_MIN + 1));
	WRT_CHECK(listed == sizeof(all) / sizeof(all[0]));
}

/* The same table through the SRB: the sense data a requester reads when the medium error is at an LBA that does not fit the four INFORMATION
 * bytes (a disk above 2 TiB at 512): VALID is 0 and the field is zero, not the low 32 bits of the LBA. */
static void test_big_lba_medium_error(void)
{
	int ext;

	for (ext = 0; ext < 2; ext++) {
		rig r;
		tsrb t;
		uint8_t cdb[16];
		BOOLEAN pending = FALSE;
		UCHAR st;
		const ULONGLONG lba = 1ull << 33;

		rig_init_bs(&r, 4, 1ull << 34, 0, 512);
		size_t i;

		memset(cdb, 0, sizeof(cdb));
		cdb[0] = SCSIOP_READ16;
		for (i = 0; i < 8; i++)
			cdb[2 + i] = (uint8_t)(lba >> (56 - 8 * i)); /* bytes 2 .. 9: the 64-bit LBA */
		cdb[13] = 8;
		srb_make(&t, ext, cdb, 16, SRB_FLAGS_DATA_IN, 4096, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(pending && st == SRB_STATUS_PENDING && r.eng.NQueued == 1);
		if (r.eng.NQueued == 1) {
			WRT_CHECK(r.eng.Queued[0]->Offset == lba * 512u && r.eng.Queued[0]->Length == 4096u);
			WRT_CHECK(finish_io(r.eng.Queued[0], WR_E_OSD_IO, NULL, 0) == WRB_COMPLETE_DONE);
			check_fixed_sense(t.sense, 18, SCSI_SENSE_MEDIUM_ERROR, 0x11, 0x00, 0, 0);
			WRT_CHECK_U64(SrbGetScsiStatus(t.srb), SCSISTAT_CHECK_CONDITION);
		}
		srb_free(&t);

		/* READ CAPACITY (10) of a disk above 2^32 blocks saturates at 0xFFFFFFFF (the host then asks (16)); (16) is exact */
		{
			static const uint8_t cap10[10] = {SCSIOP_READ_CAPACITY};
			static const uint8_t cap16[16] = {SCSIOP_READ_CAPACITY16, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0};

			srb_make(&t, ext, cap10, sizeof(cap10), SRB_FLAGS_DATA_IN, 8, 18);
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(st == SRB_STATUS_SUCCESS && SrbGetDataTransferLength(t.srb) == 8);
			WRT_CHECK(is_const(t.data, 4, 0xFF));
			WRT_CHECK_U64(((ULONG)t.data[4] << 24) | (t.data[5] << 16) | (t.data[6] << 8) | t.data[7], 512);
			srb_free(&t);
			srb_make(&t, ext, cap16, sizeof(cap16), SRB_FLAGS_DATA_IN, 32, 18);
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(st == SRB_STATUS_SUCCESS && SrbGetDataTransferLength(t.srb) == 32);
			WRT_CHECK(is_const(t.data, 3, 0) && t.data[3] == 0x03 && t.data[4] == 0xFF && t.data[5] == 0xFF && t.data[6] == 0xFF && t.data[7] == 0xFF);
			srb_free(&t);
		}
		rig_done(&r);
	}
}

/* Design 7.2 rule 2 comes BEFORE rule 3: an out-of-range LBA is an error even for a transfer of zero blocks; an LBA equal to the block count with
 * zero blocks is the one past-the-end position that is allowed. READ(6) / WRITE(6) with a count of 0 is 256 blocks, never "nothing". */
static void test_range_order_and_rw6(void)
{
	int ext;

	for (ext = 0; ext < 2; ext++) {
		rig r;
		tsrb t;
		uint8_t cdb[10];
		BOOLEAN pending = FALSE;
		UCHAR st;

		rig_init(&r, 4, 1000, 0);

		cdb_rw10(cdb, SCSIOP_READ, 1001, 0);
		srb_make(&t, ext, cdb, 10, 0, 0, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR && r.eng.NQueued == 0);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x21, 0x00, 1, 1001);
		srb_free(&t);
		cdb_rw10(cdb, SCSIOP_WRITE, 0xFFFFFFFFu, 0);
		srb_make(&t, ext, cdb, 10, 0, 0, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x21, 0x00, 1, 0xFFFFFFFFu);
		srb_free(&t);
		cdb_rw10(cdb, SCSIOP_READ, 1000, 0); /* LBA == block count, zero blocks: the last legal position */
		srb_make(&t, ext, cdb, 10, 0, 0, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && st == SRB_STATUS_SUCCESS && r.eng.NQueued == 0);
		srb_free(&t);
		cdb_rw10(cdb, SCSIOP_READ, 1000, 1);
		srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_IN, 512, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR && r.eng.NQueued == 0);
		srb_free(&t);

		/* READ(6): count 0 = 256 blocks = 131072 bytes; a buffer of one block is a mismatch, not a one-block read */
		memset(cdb, 0, sizeof(cdb));
		cdb[0] = SCSIOP_READ6;
		cdb[1] = 0x00;
		cdb[2] = 0x00;
		cdb[3] = 0x10; /* LBA 16 */
		cdb[4] = 0;    /* count 0 -> 256 */
		srb_make(&t, ext, cdb, 6, SRB_FLAGS_DATA_IN, 512, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && r.eng.NQueued == 0 && (SRB_STATUS(st) == SRB_STATUS_ERROR || st == SRB_STATUS_DATA_OVERRUN));
		srb_free(&t);
		srb_make(&t, ext, cdb, 6, SRB_FLAGS_DATA_IN, 256u * 512u, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(pending && r.eng.NQueued == 1);
		if (r.eng.NQueued == 1) {
			WRT_CHECK(r.eng.Queued[0]->Offset == 16u * 512u && r.eng.Queued[0]->Length == 256u * 512u);
			WRT_CHECK(finish_io(r.eng.Queued[0], WR_OK, NULL, 0) == WRB_COMPLETE_DONE);
		}
		srb_free(&t);
		/* WRITE(6) of the last 256 blocks that fit: 1000 - 256 = 744, and one more block out of range */
		r.eng.NQueued = 0;
		cdb[0] = SCSIOP_WRITE6;
		cdb[2] = 0x02;
		cdb[3] = 0xE8; /* LBA 744 */
		srb_make(&t, ext, cdb, 6, SRB_FLAGS_DATA_OUT, 256u * 512u, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(pending && r.eng.NQueued == 1);
		if (r.eng.NQueued == 1)
			WRT_CHECK(finish_io(r.eng.Queued[0], WR_OK, NULL, 0) == WRB_COMPLETE_DONE);
		srb_free(&t);
		r.eng.NQueued = 0;
		cdb[3] = 0xE9; /* LBA 745: 745 + 256 > 1000 */
		srb_make(&t, ext, cdb, 6, SRB_FLAGS_DATA_OUT, 256u * 512u, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR && r.eng.NQueued == 0);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x21, 0x00, 1, 745);
		srb_free(&t);

		/* FUA and DPO are accepted (a completed write is durable, 7.4); protection information bits are not (none is formatted) */
		cdb_rw10(cdb, SCSIOP_WRITE, 8, 8);
		cdb[1] = 0x18; /* DPO | FUA */
		srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_OUT, 4096, 18);
		r.eng.NQueued = 0;
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(pending && r.eng.NQueued == 1);
		if (r.eng.NQueued == 1)
			WRT_CHECK(finish_io(r.eng.Queued[0], WR_OK, NULL, 0) == WRB_COMPLETE_DONE);
		srb_free(&t);
		cdb[1] = 0x20; /* WRPROTECT = 1 */
		srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_OUT, 4096, 18);
		r.eng.NQueued = 0;
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && r.eng.NQueued == 0 && SRB_STATUS(st) == SRB_STATUS_ERROR);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x24, 0x00, 0, 0);
		srb_free(&t);

		/* the direction the SRB states must agree with the command: a READ that says data-out only, a WRITE that says data-in only */
		cdb_rw10(cdb, SCSIOP_READ, 0, 8);
		srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_OUT, 4096, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && r.eng.NQueued == 0 && st == SRB_STATUS_INVALID_REQUEST);
		WRT_CHECK(is_const(t.data, 4096, 0xEE));
		srb_free(&t);
		cdb_rw10(cdb, SCSIOP_WRITE, 0, 8);
		srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_IN, 4096, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && r.eng.NQueued == 0 && st == SRB_STATUS_INVALID_REQUEST);
		srb_free(&t);

		rig_done(&r);
	}
}

/* A buffer storport could not map is NULL with a length: commands that return data must not write through it (BUSY, retried), and a command
 * without data must not care. */
static void test_null_buffers(void)
{
	int ext;

	for (ext = 0; ext < 2; ext++) {
		rig r;
		tsrb t;
		BOOLEAN pending = TRUE;
		UCHAR st;
		static const uint8_t inq[6] = {SCSIOP_INQUIRY, 0, 0, 0, 36, 0};
		static const uint8_t cap16[16] = {SCSIOP_READ_CAPACITY16, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0};
		static const uint8_t unmap[10] = {SCSIOP_UNMAP, 0, 0, 0, 0, 0, 0, 0, 24, 0};
		static const uint8_t tur[6] = {SCSIOP_TEST_UNIT_READY};
		const uint8_t *cmds[3] = {inq, cap16, unmap};
		const size_t lens[3] = {sizeof(inq), sizeof(cap16), sizeof(unmap)};
		const ULONG dlen[3] = {36, 32, 24};
		size_t k;

		rig_init(&r, 4, 1000, 0);
		for (k = 0; k < 3; k++) {
			srb_make(&t, ext, cmds[k], lens[k], k == 2 ? SRB_FLAGS_DATA_OUT : SRB_FLAGS_DATA_IN, dlen[k], 18);
			free(t.data);
			t.data = NULL;
			if (ext)
				((PSTORAGE_REQUEST_BLOCK)t.srb)->DataBuffer = NULL;
			else
				((PSCSI_REQUEST_BLOCK)t.srb)->DataBuffer = NULL;
			pending = TRUE;
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(!pending && st == SRB_STATUS_BUSY && r.eng.NQueued == 0);
			WRT_CHECK_U64(SrbGetDataTransferLength(t.srb), 0);
			srb_free(&t);
		}
		srb_make(&t, ext, tur, sizeof(tur), 0, 0, 18); /* no data, no buffer: nothing to map */
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && st == SRB_STATUS_SUCCESS);
		srb_free(&t);
		rig_done(&r);
	}
}

/* An UNMAP parameter list (SBC-3 5.30): 8 header bytes, then ndesc descriptors of 16 (LBA, block count, 4 reserved); only one fits plist[24]. */
static void unmap_list(uint8_t *plist24, unsigned ndesc, ULONGLONG lba, ULONG blocks)
{
	size_t i;

	memset(plist24, 0, 24);
	plist24[1] = (uint8_t)(6 + 16 * ndesc); /* UNMAP DATA LENGTH: the bytes after this field */
	plist24[3] = (uint8_t)(16 * ndesc);     /* BLOCK DESCRIPTOR DATA LENGTH */
	for (i = 0; i < 8; i++)
		plist24[8 + i] = (uint8_t)(lba >> (56 - 8 * i));
	plist24[16] = (uint8_t)(blocks >> 24);
	plist24[17] = (uint8_t)(blocks >> 16);
	plist24[18] = (uint8_t)(blocks >> 8);
	plist24[19] = (uint8_t)blocks;
}

/* UNMAP and WRITE SAME through the whole chain (decoder, pool, admit): the engine sees the right core request (a discard of the whole disk is far
 * above any bounce slot and needs none), the parameter list is user-controlled bytes. */
static void test_unmap_and_write_same(void)
{
	int ext;

	for (ext = 0; ext < 2; ext++) {
		rig r;
		tsrb t;
		BOOLEAN pending = FALSE;
		UCHAR st;
		uint8_t cdb[16];
		uint8_t plist[24];
		const ULONG blocks = 1u << 20;

		rig_init(&r, 4, blocks, 0);

		/* UNMAP of the whole disk: one descriptor, no bounce buffer, byte range 0 .. 512 MiB */
		memset(cdb, 0, sizeof(cdb));
		cdb[0] = SCSIOP_UNMAP;
		cdb[8] = 24;
		unmap_list(plist, 1, 0, blocks);
		srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_OUT, sizeof(plist), 18);
		memcpy(t.data, plist, sizeof(plist));
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(pending && st == SRB_STATUS_PENDING && r.eng.NQueued == 1);
		if (r.eng.NQueued == 1) {
			WRB_IO *io = r.eng.Queued[0];

			WRT_CHECK(io->Kind == WRB_IOK_UNMAP && io->Offset == 0 && io->Length == (ULONGLONG)blocks * 512u);
			WRT_CHECK(WrbIoAdmit(io, 500) == WRB_ADMIT_OK);
			WRT_CHECK(io->Bounce == NULL && io->Req.kind == WR_IO_DISCARD && io->Req.offset == 0 && io->Req.length == (ULONGLONG)blocks * 512u);
			WRT_CHECK(io->Req.buf == NULL && io->Req.timeout_ms == 500);
			{
				WRB_IO_RESULT res;

				WrbIoResultFromStatus(WR_OK, TRUE, 0, &res);
				WRT_CHECK(WrbIoComplete(io, &res) == WRB_COMPLETE_DONE);
			}
			WRT_CHECK_U64(SrbGetSrbStatus(t.srb), SRB_STATUS_SUCCESS);
		}
		srb_free(&t);

		/* two descriptors, the list as long as its length fields say: more than the block-limits page promised (one) */
		r.eng.NQueued = 0;
		{
			uint8_t two[40];

			memset(two, 0, sizeof(two));
			two[1] = 38;
			two[3] = 32;
			cdb[8] = 40;
			srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_OUT, sizeof(two), 18);
			memcpy(t.data, two, sizeof(two));
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(!pending && r.eng.NQueued == 0 && SRB_STATUS(st) == SRB_STATUS_ERROR);
			check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x26, 0x00, 0, 0); /* invalid field in parameter list */
			srb_free(&t);
			/* the CDB promises 40 bytes and the SRB owns 24 (the header it holds claims two descriptors): a parameter list length error, not a
			 * parse of a list that is cut off */
			srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_OUT, 24, 18);
			memcpy(t.data, two, 24);
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(!pending && r.eng.NQueued == 0 && SRB_STATUS(st) == SRB_STATUS_ERROR);
			check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x1A, 0x00, 0, 0);
			srb_free(&t);
			/* a block descriptor data length that claims more than the list holds */
			memset(plist, 0, sizeof(plist));
			plist[3] = 0xFF;
			cdb[8] = 24;
			srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_OUT, sizeof(plist), 18);
			memcpy(t.data, plist, sizeof(plist));
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(!pending && r.eng.NQueued == 0 && SRB_STATUS(st) == SRB_STATUS_ERROR);
			check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x1A, 0x00, 0, 0);
			srb_free(&t);
		}

		/* a descriptor that ends past the disk: LBA out of range, with the descriptor's LBA as INFORMATION */
		unmap_list(plist, 1, 1, blocks); /* from LBA 1, blocks long: one past the end */
		srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_OUT, sizeof(plist), 18);
		memcpy(t.data, plist, sizeof(plist));
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && r.eng.NQueued == 0 && SRB_STATUS(st) == SRB_STATUS_ERROR);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x21, 0x00, 1, 1);
		srb_free(&t);

		/* WRITE SAME (16) of one zero block, unmap bit clear: a core WRITE_ZEROES over 8 blocks; a non-zero block is refused */
		r.eng.NQueued = 0;
		memset(cdb, 0, sizeof(cdb));
		cdb[0] = SCSIOP_WRITE_SAME16;
		cdb[9] = 16; /* LBA 16 */
		cdb[13] = 8;
		srb_make(&t, ext, cdb, 16, SRB_FLAGS_DATA_OUT, 512, 18);
		memset(t.data, 0, 512);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(pending && r.eng.NQueued == 1);
		if (r.eng.NQueued == 1) {
			WRB_IO *io = r.eng.Queued[0];

			WRT_CHECK(io->Kind == WRB_IOK_WRITE_SAME && io->Offset == 16u * 512u && io->Length == 8u * 512u);
			WRT_CHECK(WrbIoAdmit(io, 500) == WRB_ADMIT_OK && io->Req.kind == WR_IO_WRITE_ZEROES && io->Req.buf == NULL);
			{
				WRB_IO_RESULT res;

				WrbIoResultFromStatus(WR_OK, TRUE, 16, &res);
				WRT_CHECK(WrbIoComplete(io, &res) == WRB_COMPLETE_DONE);
			}
		}
		srb_free(&t);
		r.eng.NQueued = 0;
		srb_make(&t, ext, cdb, 16, SRB_FLAGS_DATA_OUT, 512, 18);
		memset(t.data, 0, 512);
		t.data[511] = 1; /* the last byte of the block is not zero */
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && r.eng.NQueued == 0 && SRB_STATUS(st) == SRB_STATUS_ERROR);
		check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x24, 0x00, 0, 0);
		srb_free(&t);
		/* the payload is one block: an SRB that owns fewer bytes is refused before one byte of it is read (exact heap block: ASan watches) */
		srb_make(&t, ext, cdb, 16, SRB_FLAGS_DATA_OUT, 511, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && r.eng.NQueued == 0 && st != SRB_STATUS_SUCCESS && st != SRB_STATUS_PENDING);
		srb_free(&t);
		/* more blocks than MaxTransfer / BlockSize (the bound the VPD page advertises): refused */
		cdb[13] = 0;
		cdb[12] = 0x08; /* 2048 blocks = 1 MiB: allowed */
		srb_make(&t, ext, cdb, 16, SRB_FLAGS_DATA_OUT, 512, 18);
		memset(t.data, 0, 512);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(pending && r.eng.NQueued == 1);
		if (r.eng.NQueued == 1)
			WRT_CHECK(finish_io(r.eng.Queued[0], WR_OK, NULL, 0) == WRB_COMPLETE_DONE);
		srb_free(&t);
		r.eng.NQueued = 0;
		cdb[13] = 1; /* 2049 blocks */
		srb_make(&t, ext, cdb, 16, SRB_FLAGS_DATA_OUT, 512, 18);
		memset(t.data, 0, 512);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(!pending && r.eng.NQueued == 0 && SRB_STATUS(st) == SRB_STATUS_ERROR);
		srb_free(&t);
		rig_done(&r);
	}
}

/* Abort and reset against the pool through the SCSI layer, with the SRBs and their buffers really freed in between (ASan finds any touch of an
 * SRB after storport got it back): every SRB completed exactly once (srb_free checks it for each), the core request that outlives its SRB ends
 * without a write into the freed buffer or a second completion, and a stale SRB extension is detected, not followed (design 3.3 and 3.5). */
static void test_abort_reset_lifecycle(void)
{
	int ext;

	for (ext = 0; ext < 2; ext++) {
		rig r;
		tsrb rd, wr, wr2, one;
		BOOLEAN pending = FALSE;
		uint8_t cdb[10];
		WRB_IO_RESULT res;
		WRB_IO *io_rd, *io_wr, *io_wr2;
		WRB_IO_STATS stats;
		WRB_SRB_EXT stale;
		PVOID dangling;
		UCHAR st;

		rig_init(&r, 8, 1000, 0);
		memset(&res, 0, sizeof(res));
		res.SrbStatus = SRB_STATUS_BUS_RESET;

		/* four requests: a read and a write the engine submitted, a write still waiting on the engine's list, a read that is aborted alone */
		cdb_rw10(cdb, SCSIOP_READ, 0, 8);
		srb_make(&rd, ext, cdb, 10, SRB_FLAGS_DATA_IN, 4096, 18);
		st = run_srb(&r, &rd, 1, &pending);
		WRT_CHECK(pending && st == SRB_STATUS_PENDING);
		cdb_rw10(cdb, SCSIOP_WRITE, 8, 8);
		srb_make(&wr, ext, cdb, 10, SRB_FLAGS_DATA_OUT, 4096, 18);
		memset(wr.data, 0x77, 4096);
		st = run_srb(&r, &wr, 1, &pending);
		WRT_CHECK(pending && st == SRB_STATUS_PENDING);
		cdb_rw10(cdb, SCSIOP_WRITE, 16, 8);
		srb_make(&wr2, ext, cdb, 10, SRB_FLAGS_DATA_OUT, 4096, 18);
		memset(wr2.data, 0x88, 4096);
		st = run_srb(&r, &wr2, 1, &pending);
		WRT_CHECK(pending && st == SRB_STATUS_PENDING);
		cdb_rw10(cdb, SCSIOP_READ, 24, 8);
		srb_make(&one, ext, cdb, 10, SRB_FLAGS_DATA_IN, 4096, 18);
		st = run_srb(&r, &one, 1, &pending);
		WRT_CHECK(pending && st == SRB_STATUS_PENDING && r.eng.NQueued == 4);
		if (r.eng.NQueued != 4) {
			srb_free(&rd);
			srb_free(&wr);
			srb_free(&wr2);
			srb_free(&one);
			rig_done(&r);
			continue;
		}
		io_rd = r.eng.Queued[0];
		io_wr = r.eng.Queued[1];
		io_wr2 = r.eng.Queued[2];
		WRT_CHECK(WrbIoAdmit(io_rd, 1000) == WRB_ADMIT_OK && !WrbIoMarkInCore(io_rd)); /* submitted: the core holds it */
		WRT_CHECK(WrbIoAdmit(io_wr, 1000) == WRB_ADMIT_OK && !WrbIoMarkInCore(io_wr));
		/* io_wr2 stays QUEUED (the engine has not got to it) */

		/* the SRB extension names the context while the request lives */
		WRT_CHECK(WrbIoFromExt(r.eng.Pool, &rd.mp) == io_rd);
		WRT_CHECK(WrbIoFromExt(r.eng.Pool, &wr2.mp) == io_wr2);
		stale = rd.mp; /* kept after the SRB is gone */

		/* SRB_FUNCTION_ABORT_COMMAND for one request: found by pointer, completed once; a second abort of the same target finds nothing, and a
		 * target that was freed long ago (its address is only compared) finds nothing either */
		win_kshim_state_get()->irql = DISPATCH_LEVEL;
		res.SrbStatus = SRB_STATUS_ABORTED;
		WRT_CHECK(WrbIoAbortSrb(r.eng.Pool, one.srb, &res));
		WRT_CHECK(!WrbIoAbortSrb(r.eng.Pool, one.srb, &res));
		WRT_CHECK(!WrbIoAbortSrb(r.eng.Pool, NULL, &res));
		dangling = (PVOID)(uintptr_t)0x1000;
		WRT_CHECK(!WrbIoAbortSrb(r.eng.Pool, dangling, &res));
		win_kshim_state_get()->irql = PASSIVE_LEVEL;
		WRT_CHECK_U64(win_kshim_state_get()->completions, 1);
		WRT_CHECK_U64(SrbGetSrbStatus(one.srb), SRB_STATUS_ABORTED);
		srb_free(&one); /* storport has it back: gone for good */

		/* HwResetBus at DISPATCH_LEVEL: the three left are completed in the call, once each; a second reset completes nothing again */
		res.SrbStatus = SRB_STATUS_BUS_RESET;
		win_kshim_state_get()->irql = DISPATCH_LEVEL;
		WRT_CHECK_U64(WrbIoOrphanAll(r.eng.Pool, &res), 3);
		WRT_CHECK_U64(WrbIoOrphanAll(r.eng.Pool, &res), 0);
		win_kshim_state_get()->irql = PASSIVE_LEVEL;
		WRT_CHECK_U64(win_kshim_state_get()->completions, 4);
		WRT_CHECK_U64(SrbGetSrbStatus(rd.srb), SRB_STATUS_BUS_RESET);
		WRT_CHECK_U64(SrbGetSrbStatus(wr.srb), SRB_STATUS_BUS_RESET);
		WRT_CHECK_U64(SrbGetSrbStatus(wr2.srb), SRB_STATUS_BUS_RESET);
		WRT_CHECK_U64(SrbGetDataTransferLength(rd.srb), 0);
		WRT_CHECK(WrbIoFromExt(r.eng.Pool, &stale) == io_rd); /* an orphan keeps its generation until the engine releases it */

		/* storport has its SRBs back and may free them and their buffers at once */
		srb_free(&rd);
		srb_free(&wr);
		srb_free(&wr2);

		/* the engine: it finds the two orphans the core holds (the third never reached the core), cancels them, and when the core hands them back
		 * (with data, or cancelled) the contexts are released without a byte going to a freed SRB buffer and without a second completion */
		{
			ULONG cur = 0;
			WRB_IO *c;
			unsigned seen = 0;

			while ((c = WrbIoNextToCancel(r.eng.Pool, &cur)) != NULL) {
				WRT_CHECK(c == io_rd || c == io_wr);
				c->CancelSent = TRUE;
				seen++;
			}
			WRT_CHECK_U64(seen, 2);
		}
		{
			WRB_IO_RESULT ok;

			memset(io_rd->Bounce, 0x5A, 4096); /* the core delivered the data before the cancel got there */
			WrbIoResultFromStatus(WR_OK, FALSE, 0, &ok);
			WRT_CHECK(WrbIoComplete(io_rd, &ok) == WRB_COMPLETE_ORPHAN); /* data for a freed buffer: dropped */
			WrbIoResultFromStatus(WR_E_CANCELLED, TRUE, 8, &ok);
			WRT_CHECK(WrbIoComplete(io_wr, &ok) == WRB_COMPLETE_ORPHAN);
		}
		/* the two that were never admitted (one aborted alone, one reset): the engine finds them ORPHAN, copies nothing from the freed SRB
		 * buffers, and the contexts go back */
		WRT_CHECK(WrbIoAdmit(io_wr2, 1000) == WRB_ADMIT_DEAD);
		WRT_CHECK(WrbIoAdmit(r.eng.Queued[3], 1000) == WRB_ADMIT_DEAD);
		WRT_CHECK_U64(win_kshim_state_get()->completions, 4); /* nothing completed a fifth time */

		WrbIoPoolGetStats(r.eng.Pool, &stats);
		WRT_CHECK_U64(stats.Free, stats.Contexts);
		WRT_CHECK_U64(stats.Orphaned, 4);
		WRT_CHECK_U64(stats.Refused, 0);
		WRT_CHECK_U64(stats.Bounce.SlotsInUse[1], 0);
		WRT_CHECK_U64(stats.Bounce.SlotsInUse[2], 0);

		/* contexts are reused (the pool is LIFO): the old SRB extension must not name a context any more, wherever the new request landed */
		{
			tsrb n;
			WRB_IO *io;

			cdb_rw10(cdb, SCSIOP_READ, 0, 8);
			srb_make(&n, ext, cdb, 10, SRB_FLAGS_DATA_IN, 4096, 18);
			st = run_srb(&r, &n, 1, &pending);
			WRT_CHECK(pending);
			WRT_CHECK(WrbIoFromExt(r.eng.Pool, &stale) == NULL); /* refused: counted, and one line in the log */
			io = r.eng.Queued[4];
			WRT_CHECK(WrbIoAdmit(io, 1000) == WRB_ADMIT_OK);
			WrbIoResultFromStatus(WR_OK, FALSE, 0, &res);
			WRT_CHECK(WrbIoComplete(io, &res) == WRB_COMPLETE_DONE);
			/* the core returned the same request twice: refused, and no second notification (the SRB is not touched again) */
			WRT_CHECK(WrbIoComplete(io, &res) == WRB_COMPLETE_REFUSED);
			srb_free(&n);
		}
		WRT_CHECK_U64(win_kshim_state_get()->completions, 5);
		rig_done_refused(&r, 2); /* the stale extension and the double completion, both provoked on purpose */
	}
}

/* Design 3.2, 6.3 and 7.1 for every state of the engine, with and without disk information: which states have a LUN at all (INQUIRY qualifier,
 * REPORT LUNS), which serve commands (TEST UNIT READY, READ), which answer NOT READY. STALLED holds requests, it does not refuse them. */
static void test_lu_states(void)
{
	static const struct {
		WRB_ENGINE_STATE state;
		int info;
		int lun;        /* the LUN exists: REPORT LUNS lists it, INQUIRY says "connected" */
		int serves;     /* TEST UNIT READY is good and a READ is queued */
		int not_ready;  /* the LUN exists but answers NOT READY, manual intervention */
	} rows[] = {
		{WRB_ES_NEW, 0, 0, 0, 0},      {WRB_ES_NEW, 1, 0, 0, 0},      {WRB_ES_STARTING, 0, 0, 0, 0}, {WRB_ES_STARTING, 1, 0, 0, 0},
		{WRB_ES_READY, 1, 1, 1, 0},    {WRB_ES_STALLED, 1, 1, 1, 0},  {WRB_ES_FAILED, 1, 1, 0, 1},   {WRB_ES_FAILED, 0, 0, 0, 0},
		{WRB_ES_STOPPING, 0, 0, 0, 0}, {WRB_ES_STOPPING, 1, 0, 0, 0},
	};
	size_t k;
	int ext;

	for (ext = 0; ext < 2; ext++)
		for (k = 0; k < sizeof(rows) / sizeof(rows[0]); k++) {
			static const uint8_t inq[6] = {SCSIOP_INQUIRY, 0, 0, 0, 255, 0};
			static const uint8_t tur[6] = {SCSIOP_TEST_UNIT_READY};
			static const uint8_t luns[12] = {SCSIOP_REPORT_LUNS, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0};
			rig r;
			tsrb t;
			uint8_t cdb[10];
			BOOLEAN pending = FALSE;
			UCHAR st;

			rig_init(&r, 4, 1000, 0);
			r.eng.State = rows[k].state;
			r.eng.HaveInfo = rows[k].info ? TRUE : FALSE;

			srb_make(&t, ext, inq, sizeof(inq), SRB_FLAGS_DATA_IN, 96, 18);
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(!pending && st == SRB_STATUS_SUCCESS);
			WRT_CHECK_U64(t.data[0], rows[k].lun ? 0x00 : 0x7F);
			srb_free(&t);

			srb_make(&t, ext, luns, sizeof(luns), SRB_FLAGS_DATA_IN, 32, 18);
			st = run_srb(&r, &t, 1, &pending);
			WRT_CHECK(!pending && st == SRB_STATUS_SUCCESS);
			WRT_CHECK_U64(t.data[3], rows[k].lun ? 8 : 0);
			srb_free(&t);

			srb_make(&t, ext, tur, sizeof(tur), 0, 0, 18);
			st = run_srb(&r, &t, 1, &pending);
			if (rows[k].serves) {
				WRT_CHECK(!pending && st == SRB_STATUS_SUCCESS);
			} else {
				WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR && (st & SRB_STATUS_AUTOSENSE_VALID) != 0);
				if (rows[k].not_ready)
					check_fixed_sense(t.sense, 18, SCSI_SENSE_NOT_READY, 0x04, 0x03, 0, 0);
				else
					check_fixed_sense(t.sense, 18, SCSI_SENSE_ILLEGAL_REQUEST, 0x25, 0x00, 0, 0);
			}
			srb_free(&t);

			cdb_rw10(cdb, SCSIOP_READ, 0, 8);
			srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_IN, 4096, 18);
			st = run_srb(&r, &t, 1, &pending);
			if (rows[k].serves) {
				WRT_CHECK(pending && st == SRB_STATUS_PENDING && r.eng.NQueued == 1);
				if (r.eng.NQueued == 1)
					WRT_CHECK(finish_io(r.eng.Queued[0], WR_OK, NULL, 0) == WRB_COMPLETE_DONE);
			} else {
				WRT_CHECK(!pending && r.eng.NQueued == 0 && SRB_STATUS(st) == SRB_STATUS_ERROR);
				WRT_CHECK(is_const(t.data, 4096, 0xEE));
			}
			srb_free(&t);
			rig_done(&r);
		}
}

/* Attach-time allocation failure: the pool is allocated once, at attach, from several blocks; whichever allocation the system refuses, the create
 * fails with STATUS_INSUFFICIENT_RESOURCES, leaves no pointer and no block behind (design 3.4), and the same parameters work when memory is back. */
static void test_pool_create_failures(void)
{
	unsigned long n;
	int succeeded = 0;

	for (n = 1; n <= 16 && !succeeded; n++) {
		WRB_IO_POOL_PARAMS pp;
		WRB_IO_POOL *pool = (WRB_IO_POOL *)(uintptr_t)0x1;
		NTSTATUS st;

		win_kshim_reset();
		memset(&pp, 0, sizeof(pp));
		pp.Contexts = 8;
		pp.Bounce.SmallBytes = 64u * 1024u;
		pp.Bounce.SmallCount = 4;
		pp.Bounce.LargeBytes = 1024u * 1024u;
		pp.Bounce.LargeCount = 2;
		pp.Host.Fill = WrbIoStorportFill;
		pp.Host.Notify = WrbIoStorportNotify;
		win_kshim_fail_alloc_in(n);
		st = WrbIoPoolCreate(&pp, &pool);
		if (NT_SUCCESS(st)) {
			WRT_CHECK(pool != NULL && win_kshim_state_get()->alloc_calls < n);
			WRT_CHECK(WrbIoPoolDestroy(pool));
			succeeded = 1;
		} else {
			WRT_CHECK(st == STATUS_INSUFFICIENT_RESOURCES);
			WRT_CHECK(pool == NULL);
		}
		WRT_CHECK_U64(win_kshim_state_get()->bytes_live, 0);
		WRT_CHECK_U64(win_kshim_state_get()->allocs, win_kshim_state_get()->frees);
	}
	WRT_CHECK(succeeded); /* it needs only a few allocations: the loop must have reached a create that nothing refused */
	WRT_CHECK(n > 2);     /* ... and the first ones did fail */
}

/* A randomised differential test of the READ / WRITE decision (design 7.2) against a reference written here from the rules, with 128-bit arithmetic
 * (so a wrap in the driver's 64-bit checks cannot also be a wrap in the reference): every opcode and CDB size, 512 and 4096, disks from one block to
 * 2^40, LBAs and counts at every edge of 32 and 64 bits, SRB lengths right and wrong, protection bits, read-only disks. The outcome of each trial is
 * compared whole: queued with the right byte range, good, a CHECK CONDITION with its sense bytes, or a plain SRB status. */
__extension__ typedef unsigned __int128 wrt_u128;

static uint64_t g_rs = 0x2545F4914F6CDD1Dull;

static uint64_t rnd64(void)
{
	g_rs ^= g_rs << 13;
	g_rs ^= g_rs >> 7;
	g_rs ^= g_rs << 17;
	return g_rs;
}

/* A disk size: a few blocks, or up to 2^40 (one call per random draw, in a fixed order: the stream must not depend on the compiler's choice of
 * evaluation order, so that a failing trial is the same trial in every build). */
static uint64_t rnd_count(void)
{
	const uint64_t a = rnd64();
	const uint64_t b = rnd64();
	const uint64_t c = rnd64();

	if ((a & 3) == 0)
		return 1 + (b % 3);
	return 1 + (b >> 24) % (1ull << ((c % 40) + 1));
}

static uint64_t pick_edge(uint64_t count)
{
	static const uint64_t fixed[] = {0, 1, 2, 255, 256, 511, 512, 4095, 4096, 0xFFFF, 0x10000, 0x1FFFFF, 0x200000, 0xFFFFFFFFull, 0x100000000ull,
					 0x7FFFFFFFFFFFFFFFull, 0x8000000000000000ull, 0xFFFFFFFFFFFFFFFFull, 0xFFFFFFFFFFFFFFFEull};
	const uint64_t r = rnd64();

	switch (r % 6) {
	case 0:
		return fixed[(r >> 8) % (sizeof(fixed) / sizeof(fixed[0]))];
	case 1:
		return count - 1 + (r >> 8) % 3; /* count - 1, count, count + 1 */
	case 2:
		return count > 8 ? count - (r >> 8) % 8 : (r >> 8) % 4;
	case 3:
		return (rnd64() >> 8) % (count + 1);
	case 4:
		return rnd64();
	default:
		return (r >> 8) % 4096;
	}
}

static void test_random_rw(void)
{
	static const UCHAR rops[4] = {SCSIOP_READ6, SCSIOP_READ, SCSIOP_READ12, SCSIOP_READ16};
	static const UCHAR wops[4] = {SCSIOP_WRITE6, SCSIOP_WRITE, SCSIOP_WRITE12, SCSIOP_WRITE16};
	static const size_t clen[4] = {6, 10, 12, 16};
	rig r;
	unsigned trial;
	unsigned queued = 0, good = 0, check = 0, plain = 0;

	rig_init(&r, 4, 1000, 0);
	for (trial = 0; trial < 40000; trial++) {
		const ULONG bs = (rnd64() & 1) ? 4096u : 512u;
		const ULONGLONG count = rnd_count();
		const int is_write = (int)(rnd64() & 1);
		const int ro = (rnd64() % 5) == 0;
		const unsigned form = (unsigned)(rnd64() & 3);
		const UCHAR op = is_write ? wops[form] : rops[form];
		uint8_t cdb[16];
		uint64_t lba = pick_edge(count);
		uint64_t blocks = pick_edge(count);
		const unsigned b1 = (rnd64() % 8) == 0 ? (unsigned)(rnd64() & 0xFF) : ((rnd64() & 1) ? 0x18u : 0u);
		wrt_u128 bytes;
		ULONG data_len;
		tsrb t;
		BOOLEAN pending = FALSE;
		UCHAR st;
		int ext = (int)(trial & 1);
		/* the reference */
		enum { R_QUEUE, R_GOOD, R_CHECK, R_PLAIN } want;
		UCHAR want_key = 0, want_asc = 0, want_plain = 0;
		int want_info_valid = 0;
		uint64_t want_info = 0;
		size_t i;

		memset(cdb, 0, sizeof(cdb));
		cdb[0] = op;
		cdb[1] = (uint8_t)b1;
		switch (form) {
		case 0: /* the six-byte forms: a 21-bit LBA, an 8-bit count where 0 means 256 */
			lba &= 0x1FFFFF;
			blocks &= 0xFF;
			cdb[1] = (uint8_t)((b1 & 0xE0u) | (unsigned)((lba >> 16) & 0x1F));
			cdb[2] = (uint8_t)(lba >> 8);
			cdb[3] = (uint8_t)lba;
			cdb[4] = (uint8_t)blocks;
			if (blocks == 0)
				blocks = 256;
			break;
		case 1:
			lba &= 0xFFFFFFFFull;
			blocks &= 0xFFFF;
			for (i = 0; i < 4; i++)
				cdb[2 + i] = (uint8_t)(lba >> (24 - 8 * i));
			cdb[7] = (uint8_t)(blocks >> 8);
			cdb[8] = (uint8_t)blocks;
			break;
		case 2:
			lba &= 0xFFFFFFFFull;
			blocks &= 0xFFFFFFFFull;
			for (i = 0; i < 4; i++) {
				cdb[2 + i] = (uint8_t)(lba >> (24 - 8 * i));
				cdb[6 + i] = (uint8_t)(blocks >> (24 - 8 * i));
			}
			break;
		default:
			blocks &= 0xFFFFFFFFull;
			for (i = 0; i < 8; i++)
				cdb[2 + i] = (uint8_t)(lba >> (56 - 8 * i));
			for (i = 0; i < 4; i++)
				cdb[10 + i] = (uint8_t)(blocks >> (24 - 8 * i));
			break;
		}
		bytes = (wrt_u128)blocks * bs;
		/* the SRB owns the right number of bytes when the request fits a bounce slot, mostly; sometimes one that is wrong */
		data_len = (bytes <= 1024u * 1024u) ? (ULONG)bytes : 4096u;
		if ((rnd64() % 7) == 0 && blocks != 0)
			data_len = (ULONG)((rnd64() % (1024u * 1024u)) + 1u);
		if (blocks == 0)
			data_len = 0;

		if (form != 0 && (b1 >> 5) != 0) {
			want = R_CHECK;
			want_key = SCSI_SENSE_ILLEGAL_REQUEST;
			want_asc = 0x24;
		} else if ((wrt_u128)lba > count || (wrt_u128)lba + blocks > count) {
			want = R_CHECK;
			want_key = SCSI_SENSE_ILLEGAL_REQUEST;
			want_asc = 0x21;
			want_info_valid = lba <= 0xFFFFFFFFull;
			want_info = lba;
		} else if (blocks == 0) {
			want = R_GOOD;
		} else if (bytes > 1024u * 1024u) {
			want = R_PLAIN;
			want_plain = SRB_STATUS_INVALID_REQUEST;
		} else if (data_len != (ULONG)bytes) {
			want = R_PLAIN;
			want_plain = SRB_STATUS_DATA_OVERRUN;
		} else if (is_write && ro) {
			want = R_CHECK;
			want_key = SCSI_SENSE_DATA_PROTECT;
			want_asc = 0x27;
		} else {
			want = R_QUEUE;
		}

		r.eng.Info.BlockSize = bs;
		r.eng.Info.BlockCount = count;
		r.eng.Info.SizeBytes = count * bs;
		r.eng.Info.ReadOnly = ro ? TRUE : FALSE;
		g_bs = bs;
		r.eng.NQueued = 0;
		srb_make(&t, ext, cdb, clen[form], is_write ? SRB_FLAGS_DATA_OUT : SRB_FLAGS_DATA_IN, data_len, 18);
		st = run_srb(&r, &t, 1, &pending);
		switch (want) {
		case R_QUEUE:
			queued++;
			WRT_CHECK(pending && st == SRB_STATUS_PENDING && r.eng.NQueued == 1);
			if (pending && r.eng.NQueued == 1) {
				WRT_CHECK(r.eng.Queued[0]->Offset == (ULONGLONG)lba * bs && r.eng.Queued[0]->Length == (ULONGLONG)blocks * bs);
				WRT_CHECK(r.eng.Queued[0]->Kind == (is_write ? WRB_IOK_WRITE : WRB_IOK_READ));
				WRT_CHECK(finish_io(r.eng.Queued[0], WR_OK, NULL, 0) == WRB_COMPLETE_DONE);
			}
			break;
		case R_GOOD:
			good++;
			WRT_CHECK(!pending && st == SRB_STATUS_SUCCESS && r.eng.NQueued == 0);
			break;
		case R_PLAIN:
			plain++;
			WRT_CHECK(!pending && st == want_plain && r.eng.NQueued == 0);
			break;
		default:
			check++;
			WRT_CHECK(!pending && SRB_STATUS(st) == SRB_STATUS_ERROR && (st & SRB_STATUS_AUTOSENSE_VALID) != 0 && r.eng.NQueued == 0);
			WRT_CHECK(SrbGetScsiStatus(t.srb) == SCSISTAT_CHECK_CONDITION);
			WRT_CHECK((t.sense[2] & 0x0F) == want_key && t.sense[12] == want_asc && t.sense[13] == 0);
			WRT_CHECK(((t.sense[0] & 0x80) != 0) == (want_info_valid != 0));
			if (want_info_valid)
				WRT_CHECK(((ULONG)t.sense[3] << 24 | (ULONG)t.sense[4] << 16 | (ULONG)t.sense[5] << 8 | t.sense[6]) == (ULONG)want_info);
			break;
		}
		if (wrt_failures != 0) {
			fprintf(stderr, "  (trial %u: op %02x bs %u count %llu lba %llu blocks %llu data_len %u ro %d ext %d b1 %02x want %d st %02x)\n", trial, op, bs,
				(unsigned long long)count, (unsigned long long)lba, (unsigned long long)blocks, data_len, ro, ext, b1, (int)want, st);
			srb_free(&t);
			break;
		}
		srb_free(&t);
		win_kshim_state_get()->completions = 0; /* the shim records the first 256 completions: one trial at a time */
	}
	/* every class of outcome was exercised (a generator that never reaches one is no test of it) */
	WRT_CHECK(queued > 1000 && good > 100 && check > 5000 && plain > 100);
	rig_done(&r);
}

/* A reset that lands while StartIo has the context armed but the engine has not taken it yet: the reset completes the SRB, the engine then
 * refuses the context. The SRB is the reset's: the SCSI layer must report "pending" (do not touch it) and must not complete it a second time. */
static void test_reset_between_arm_and_queue(void)
{
	int ext;

	for (ext = 0; ext < 2; ext++) {
		rig r;
		tsrb t;
		BOOLEAN pending = FALSE;
		uint8_t cdb[10];
		UCHAR st;

		rig_init(&r, 4, 1000, 0);
		r.eng.ResetOnQueue = TRUE;
		cdb_rw10(cdb, SCSIOP_READ, 0, 8);
		srb_make(&t, ext, cdb, 10, SRB_FLAGS_DATA_IN, 4096, 18);
		st = run_srb(&r, &t, 1, &pending);
		WRT_CHECK(pending && st == SRB_STATUS_PENDING);
		WRT_CHECK_U64(win_kshim_state_get()->completions, 1);
		WRT_CHECK_U64(SrbGetSrbStatus(t.srb), SRB_STATUS_BUS_RESET);
		WRT_CHECK(is_const(t.data, 4096, 0xEE));
		srb_free(&t);
		rig_done(&r); /* the context is back in the pool, the bounce slots untouched */
	}
}

int main(void)
{
	test_set_sense();
	test_set_sense_no_sense_data();
	test_cdb_range();
	test_status_table();
	test_absent_and_failed_lun();
	test_ready_answers();
	test_io();
	test_read_only_disk();
	test_pool_and_engine_limits();
	test_block_sizes();
	test_status_sweep();
	test_big_lba_medium_error();
	test_range_order_and_rw6();
	test_null_buffers();
	test_unmap_and_write_same();
	test_abort_reset_lifecycle();
	test_reset_between_arm_and_queue();
	test_lu_states();
	test_pool_create_failures();
	test_random_rw();
	return wrt_finish();
}
