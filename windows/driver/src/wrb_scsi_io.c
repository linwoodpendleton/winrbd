/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_scsi_io.c - the commands that touch the medium: READ and WRITE (6, 10, 12, 16), SYNCHRONIZE CACHE (10, 16), UNMAP, WRITE SAME (16),
 * VERIFY (10, 16), with the length and range rules of design section 7.2. Pure (wrb_scsi_fmt.h): the decision is made here, the
 * queueing is wrb_scsi.c's.
 *
 * Order of the checks, per command (first failure decides; nothing is queued before all passed):
 *   1. the CDB is as long as its opcode says (the caller, WrbScsiDecode)
 *   2. reserved and unsupported fields of the CDB (protection information, anchor, BYTCHK, ...): INVALID FIELD IN CDB
 *   3. the range in blocks, 64-bit, no wrap: lba <= block_count and blocks <= block_count - lba (LBA OUT OF RANGE, INFORMATION = lba);
 *      before the zero-length shortcut
 *   4. zero blocks: success, no I/O
 *   5. byte offset and length with overflow checked; length <= MaxTransfer; for READ / WRITE length == the SRB's transfer length
 *   6. a write on a read-only disk: DATA PROTECT 27h:00h
 */
#include "wrb_scsi_fmt.h"

int WrbScsiIsIoOp(uint8_t op)
{
	switch (op) {
	case WRB_OP_READ6:
	case WRB_OP_READ10:
	case WRB_OP_READ12:
	case WRB_OP_READ16:
	case WRB_OP_WRITE6:
	case WRB_OP_WRITE10:
	case WRB_OP_WRITE12:
	case WRB_OP_WRITE16:
	case WRB_OP_SYNC_CACHE10:
	case WRB_OP_SYNC_CACHE16:
	case WRB_OP_UNMAP:
	case WRB_OP_WRITE_SAME16:
	case WRB_OP_VERIFY10:
	case WRB_OP_VERIFY16:
		return 1;
	default:
		return 0;
	}
}

/* Is lba / blocks inside the disk? No wrap: the subtraction is done only after lba <= block_count held. */
static int range_ok(const WRB_SCSI_DISK *d, uint64_t lba, uint64_t blocks)
{
	return lba <= d->block_count && blocks <= d->block_count - lba;
}

uint32_t WrbScsiObjectBytes(const WRB_SCSI_DISK *d)
{
	return d->object_size != 0 ? d->object_size : WRB_UNMAP_DEFAULT_OBJECT_BYTES;
}

uint64_t WrbScsiUnmapMaxBlocks(const WRB_SCSI_DISK *d)
{
	uint64_t bs = d->block_size != 0 ? d->block_size : 512u;
	uint64_t obj = WrbScsiObjectBytes(d);
	uint64_t n = ((uint64_t)WRB_UNMAP_MAX_OBJECTS * obj) / bs; /* 256 x a 32-bit object size cannot overflow 64 bits */

	if (n > 0xFFFFFFFFu) {
		n = 0xFFFFFFFFu;
	}
	if (n > d->block_count) {
		n = d->block_count;
	}
	return n != 0 ? n : 1u;
}

static void out_of_range(WRB_SCSI_OUT *out, uint64_t lba)
{
	WrbScsiCheckInfo(out, WRB_SK_ILLEGAL_REQUEST, WRB_ASC_LBA_OUT_OF_RANGE, 0, lba);
}

static void io_invalid_cdb(WRB_SCSI_OUT *out)
{
	WrbScsiCheck(out, WRB_SK_ILLEGAL_REQUEST, WRB_ASC_INVALID_FIELD_CDB, 0);
}

static void write_protected(WRB_SCSI_OUT *out)
{
	WrbScsiCheck(out, WRB_SK_DATA_PROTECT, WRB_ASC_WRITE_PROTECTED, 0);
}

/* lba * bs and blocks * bs, 64-bit, overflow checked. Returns 1 on success. */
static int to_bytes(const WRB_SCSI_DISK *d, uint64_t lba, uint64_t blocks, uint64_t *off, uint64_t *len)
{
	uint64_t bs = d->block_size;

	if (lba > UINT64_MAX / bs || blocks > UINT64_MAX / bs) {
		return 0;
	}
	*off = lba * bs;
	*len = blocks * bs;
	return 1;
}

static void queue_io(WRB_SCSI_OUT *out, uint32_t kind, uint64_t lba, uint64_t off, uint64_t len)
{
	out->disposition = WRB_SCD_IO;
	out->io_kind = kind;
	out->lba = lba;
	out->offset = off;
	out->length = len;
}

/* A READ must not state "data out" only, a WRITE must not state "data in" only. "Both" and "neither" are unspecified: allowed. */
static int dir_conflict(const WRB_SCSI_IN *in, int is_write)
{
	return is_write ? (in->dir == WRB_DIR_IN) : (in->dir == WRB_DIR_OUT);
}

/* ---- READ / WRITE ------------------------------------------------------------------------------------------------------------ */

static void decode_rw(const WRB_SCSI_IN *in, const WRB_SCSI_DISK *d, WRB_SCSI_OUT *out)
{
	const uint8_t *c = in->cdb;
	uint8_t op = c[0];
	int is_write = (op == WRB_OP_WRITE6 || op == WRB_OP_WRITE10 || op == WRB_OP_WRITE12 || op == WRB_OP_WRITE16);
	uint64_t lba;
	uint64_t blocks;
	uint64_t off;
	uint64_t len;

	switch (op) {
	case WRB_OP_READ6:
	case WRB_OP_WRITE6:
		lba = ((uint64_t)(c[1] & 0x1Fu) << 16) | ((uint64_t)c[2] << 8) | (uint64_t)c[3];
		blocks = c[4] != 0 ? (uint64_t)c[4] : 256u; /* a count of zero means 256 blocks in the six-byte forms */
		break;
	case WRB_OP_READ10:
	case WRB_OP_WRITE10:
		lba = WrbScsiBe32(c + 2);
		blocks = WrbScsiBe16(c + 7);
		break;
	case WRB_OP_READ12:
	case WRB_OP_WRITE12:
		lba = WrbScsiBe32(c + 2);
		blocks = WrbScsiBe32(c + 6);
		break;
	default: /* READ(16), WRITE(16) */
		lba = WrbScsiBe64(c + 2);
		blocks = WrbScsiBe32(c + 10);
		break;
	}
	/* RDPROTECT / WRPROTECT (byte 1, bits 7..5): no protection information is formatted on this disk. FUA and DPO need no handling: a
	 * completed write is durable (7.4), and there is no cache to bypass. */
	if (op != WRB_OP_READ6 && op != WRB_OP_WRITE6 && (c[1] >> 5) != 0) {
		io_invalid_cdb(out);
		return;
	}
	if (!range_ok(d, lba, blocks)) {
		out_of_range(out, lba);
		return;
	}
	if (blocks == 0) {
		return; /* disposition GOOD */
	}
	if (!to_bytes(d, lba, blocks, &off, &len) || len > d->max_transfer || dir_conflict(in, is_write)) {
		WrbScsiSrbCode(out, WRB_SCS_INVALID_REQUEST);
		return;
	}
	if (in->data_len != len) {
		/* The check WNBD's `||` defeated: the driver never moves more (or fewer) bytes than the SRB says it owns. */
		WrbScsiSrbCode(out, WRB_SCS_DATA_OVERRUN);
		return;
	}
	if (is_write && d->read_only) {
		write_protected(out);
		return;
	}
	queue_io(out, is_write ? WRB_SCIO_WRITE : WRB_SCIO_READ, lba, off, len);
}

/* ---- SYNCHRONIZE CACHE, VERIFY ----------------------------------------------------------------------------------------------- */

static void decode_sync(const WRB_SCSI_IN *in, const WRB_SCSI_DISK *d, WRB_SCSI_OUT *out)
{
	const uint8_t *c = in->cdb;
	uint64_t lba;
	uint64_t blocks;

	if (c[0] == WRB_OP_SYNC_CACHE10) {
		lba = WrbScsiBe32(c + 2);
		blocks = WrbScsiBe16(c + 7);
	} else {
		lba = WrbScsiBe64(c + 2);
		blocks = WrbScsiBe32(c + 10);
	}
	/* A count of zero means "to the end of the medium": it is no shortcut here, and the LBA is still checked. */
	if (lba > d->block_count || (blocks != 0 && blocks > d->block_count - lba)) {
		out_of_range(out, lba);
		return;
	}
	if (d->read_only) {
		return; /* nothing can be dirty on a read-only disk */
	}
	/* The range is ignored: a barrier is always the whole disk (7.1). */
	queue_io(out, WRB_SCIO_FLUSH, 0, 0, 0);
}

static void decode_verify(const WRB_SCSI_IN *in, const WRB_SCSI_DISK *d, WRB_SCSI_OUT *out)
{
	const uint8_t *c = in->cdb;
	uint64_t lba;
	uint64_t blocks;

	/* BYTCHK (byte 1, bits 2..1) would ask for a comparison with data the requester sends: not supported. */
	if (((c[1] >> 1) & 0x3u) != 0 || (c[1] >> 5) != 0) {
		io_invalid_cdb(out);
		return;
	}
	if (c[0] == WRB_OP_VERIFY10) {
		lba = WrbScsiBe32(c + 2);
		blocks = WrbScsiBe16(c + 7);
	} else {
		lba = WrbScsiBe64(c + 2);
		blocks = WrbScsiBe32(c + 10);
	}
	if (!range_ok(d, lba, blocks)) {
		out_of_range(out, lba);
	}
	/* Otherwise good, no I/O (WNBD does the same): the cluster checks its own data. */
}

/* ---- UNMAP ------------------------------------------------------------------------------------------------------------------- */

/*
 * The parameter list is user-controlled bytes (IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES, from any caller that may open the disk), so
 * the lengths are validated against what the SRB really holds before one descriptor is read: header 8 bytes, one descriptor of 16.
 * The VPD block-limits page promises exactly one descriptor, so a list of more is refused (INVALID FIELD IN PARAMETER LIST).
 */
static void decode_unmap(const WRB_SCSI_IN *in, const WRB_SCSI_DISK *d, WRB_SCSI_OUT *out)
{
	const uint8_t *c = in->cdb;
	const uint8_t *p;
	uint32_t plen = WrbScsiBe16(c + 7);
	uint32_t bddl;
	uint64_t lba;
	uint64_t blocks;
	uint64_t off;
	uint64_t len;

	if ((c[1] & 0x01u) != 0) { /* ANCHOR: not supported (anchored LBAs are a provisioning concept this disk does not have) */
		io_invalid_cdb(out);
		return;
	}
	if (!d->unmap_supported) {
		WrbScsiCheck(out, WRB_SK_ILLEGAL_REQUEST, WRB_ASC_INVALID_OPCODE, 0);
		return;
	}
	if (plen == 0) {
		return; /* no data to transfer is not an error */
	}
	if (d->read_only) {
		write_protected(out);
		return;
	}
	if (dir_conflict(in, 1)) {
		WrbScsiSrbCode(out, WRB_SCS_INVALID_REQUEST);
		return;
	}
	if (plen < 8u || in->data == NULL || in->data_len < plen) {
		WrbScsiCheck(out, WRB_SK_ILLEGAL_REQUEST, WRB_ASC_PARAM_LIST_LENGTH, 0);
		return;
	}
	p = in->data;
	bddl = WrbScsiBe16(p + 2);
	if (bddl > plen - 8u) {
		WrbScsiCheck(out, WRB_SK_ILLEGAL_REQUEST, WRB_ASC_PARAM_LIST_LENGTH, 0);
		return;
	}
	if (bddl == 0) {
		return; /* an empty list: nothing to unmap */
	}
	if (bddl != 16u) { /* not a whole descriptor, or more than one */
		WrbScsiCheck(out, WRB_SK_ILLEGAL_REQUEST, WRB_ASC_INVALID_FIELD_PARAM, 0);
		return;
	}
	lba = WrbScsiBe64(p + 8);
	blocks = WrbScsiBe32(p + 16);
	if (!range_ok(d, lba, blocks)) {
		out_of_range(out, lba);
		return;
	}
	if (blocks == 0) {
		return;
	}
	if (blocks > WrbScsiUnmapMaxBlocks(d)) { /* SBC-3: more than MAXIMUM UNMAP LBA COUNT is INVALID FIELD IN PARAMETER LIST (the page promised this bound) */
		WrbScsiCheck(out, WRB_SK_ILLEGAL_REQUEST, WRB_ASC_INVALID_FIELD_PARAM, 0);
		return;
	}
	if (!to_bytes(d, lba, blocks, &off, &len)) {
		WrbScsiSrbCode(out, WRB_SCS_INVALID_REQUEST);
		return;
	}
	queue_io(out, WRB_SCIO_DISCARD, lba, off, len);
}

/* ---- WRITE SAME (16) --------------------------------------------------------------------------------------------------------- */

static int all_zero(const uint8_t *p, uint32_t n)
{
	uint32_t i;

	for (i = 0; i < n; i++) {
		if (p[i] != 0) {
			return 0;
		}
	}
	return 1;
}

/*
 * Unmap or zero only: with the UNMAP bit the range is discarded (reads back as zeros, LBPRZ), without it a block of zeros is written
 * over the range. The payload is one block and is read only after the SRB is known to hold one; any non-zero pattern is refused
 * (INVALID FIELD IN CDB: writing an arbitrary pattern is not supported in Phase 3). A count of zero is refused (the block-limits page
 * says WSNZ) and so is a count above MaxTransfer / BlockSize, the bound the same page advertises: zeroing a large range is many commands.
 */
static void decode_write_same(const WRB_SCSI_IN *in, const WRB_SCSI_DISK *d, WRB_SCSI_OUT *out)
{
	const uint8_t *c = in->cdb;
	int unmap = (c[1] & 0x08u) != 0;
	uint64_t lba = WrbScsiBe64(c + 2);
	uint64_t blocks = WrbScsiBe32(c + 10);
	uint64_t off;
	uint64_t len;

	/* WRPROTECT (bits 7..5), ANCHOR (4), PBDATA (2), LBDATA (1): none supported (mask F6h; bit 3 is UNMAP). */
	if ((c[1] & 0xF6u) != 0 || (unmap && !d->unmap_supported) || blocks == 0 || blocks > d->max_transfer / d->block_size) {
		io_invalid_cdb(out);
		return;
	}
	if (!range_ok(d, lba, blocks)) {
		out_of_range(out, lba);
		return;
	}
	if (d->read_only) {
		write_protected(out);
		return;
	}
	if (dir_conflict(in, 1)) {
		WrbScsiSrbCode(out, WRB_SCS_INVALID_REQUEST);
		return;
	}
	if (in->data == NULL || in->data_len < d->block_size) {
		WrbScsiSrbCode(out, WRB_SCS_DATA_OVERRUN);
		return;
	}
	if (!all_zero(in->data, d->block_size)) {
		io_invalid_cdb(out);
		return;
	}
	if (!to_bytes(d, lba, blocks, &off, &len)) {
		WrbScsiSrbCode(out, WRB_SCS_INVALID_REQUEST);
		return;
	}
	queue_io(out, unmap ? WRB_SCIO_DISCARD : WRB_SCIO_WRITE_ZEROES, lba, off, len);
}

void WrbScsiDecodeIo(const WRB_SCSI_IN *in, const WRB_SCSI_DISK *disk, WRB_SCSI_OUT *out)
{
	switch (in->cdb[0]) {
	case WRB_OP_SYNC_CACHE10:
	case WRB_OP_SYNC_CACHE16:
		decode_sync(in, disk, out);
		break;
	case WRB_OP_VERIFY10:
	case WRB_OP_VERIFY16:
		decode_verify(in, disk, out);
		break;
	case WRB_OP_UNMAP:
		decode_unmap(in, disk, out);
		break;
	case WRB_OP_WRITE_SAME16:
		decode_write_same(in, disk, out);
		break;
	default:
		decode_rw(in, disk, out);
		break;
	}
}
