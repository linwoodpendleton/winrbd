/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_scsi_cmd.c - WrbScsiDecode: the command table of design section 7.1, and the commands that need no I/O. Pure (wrb_scsi_fmt.h).
 *
 * What a command gets, in order:
 *   - an opcode this driver does not know: CHECK CONDITION, ILLEGAL REQUEST, INVALID COMMAND OPERATION CODE (20h:00h), whatever the state
 *   - a CDB shorter than its opcode's group: INVALID FIELD IN CDB (24h:00h)
 *   - INQUIRY and REPORT LUNS are answered in every state (SPC-4: they work for a LUN that is not ready, and they are how the LUN is found)
 *   - every other command needs the open disk: LUN absent -> ILLEGAL REQUEST 25h:00h; failed after an open -> NOT READY 04h:03h
 */
#include "wrb_scsi_fmt.h"

uint32_t WrbScsiCdbSize(uint8_t op)
{
	switch (op >> 5) {
	case 0:
		return 6;
	case 1:
	case 2:
		return 10;
	case 4:
		return 16;
	case 5:
		return 12;
	default:
		return 0; /* group 3 is reserved, 6 and 7 are vendor specific */
	}
}

void WrbScsiCheck(WRB_SCSI_OUT *out, uint8_t key, uint8_t asc, uint8_t ascq)
{
	out->disposition = WRB_SCD_CHECK;
	out->key = key;
	out->asc = asc;
	out->ascq = ascq;
	out->info_valid = 0;
	out->info = 0;
}

/* INFORMATION is four bytes in the fixed sense format: an LBA above 32 bits is simply not reported (VALID stays 0). */
void WrbScsiCheckInfo(WRB_SCSI_OUT *out, uint8_t key, uint8_t asc, uint8_t ascq, uint64_t info)
{
	WrbScsiCheck(out, key, asc, ascq);
	if (info <= 0xFFFFFFFFu) {
		out->info_valid = 1;
		out->info = (uint32_t)info;
	}
}

void WrbScsiSrbCode(WRB_SCSI_OUT *out, uint32_t srb_code)
{
	out->disposition = WRB_SCD_SRB;
	out->srb_code = srb_code;
}

static void invalid_cdb(WRB_SCSI_OUT *out)
{
	WrbScsiCheck(out, WRB_SK_ILLEGAL_REQUEST, WRB_ASC_INVALID_FIELD_CDB, 0);
}

static void give(WRB_SCSI_OUT *out, uint32_t built, uint32_t alloc)
{
	out->disposition = WRB_SCD_DATA;
	out->resp_len = built < alloc ? built : alloc; /* an allocation length of zero returns nothing, and is not an error */
}

static int is_known(uint8_t op)
{
	switch (op) {
	case WRB_OP_TEST_UNIT_READY:
	case WRB_OP_INQUIRY:
	case WRB_OP_MODE_SENSE6:
	case WRB_OP_MODE_SENSE10:
	case WRB_OP_START_STOP:
	case WRB_OP_PREVENT_ALLOW:
	case WRB_OP_READ_CAPACITY10:
	case WRB_OP_SERVICE_ACTION_IN16:
	case WRB_OP_REPORT_LUNS:
		return 1;
	default:
		return WrbScsiIsIoOp(op);
	}
}

/* ---- INQUIRY ----------------------------------------------------------------------------------------------------------------- */

static void do_inquiry(const WRB_SCSI_IN *in, WRB_SCSI_OUT *out, uint8_t *resp)
{
	const uint8_t *c = in->cdb;
	int evpd = (c[1] & 0x01u) != 0;
	int cmddt = (c[1] & 0x02u) != 0;
	uint8_t page = c[2];
	uint32_t alloc = WrbScsiBe16(c + 3);
	uint32_t n;

	if (cmddt || (!evpd && page != 0)) { /* CMDDT is obsolete; a page code needs EVPD */
		invalid_cdb(out);
		return;
	}
	if (in->lu_state == WRB_LU_ABSENT) {
		if (evpd) {
			WrbScsiCheck(out, WRB_SK_ILLEGAL_REQUEST, WRB_ASC_LUN_NOT_SUPPORTED, 0);
			return;
		}
		n = WrbScsiInquiryStd(NULL, 1, resp, WRB_SCSI_RESP_MAX);
	} else if (!evpd) {
		n = WrbScsiInquiryStd(in->disk, 0, resp, WRB_SCSI_RESP_MAX);
	} else if (page == 0x00) {
		n = WrbScsiVpdPage(NULL, page, resp, WRB_SCSI_RESP_MAX); /* the list of pages needs no disk */
	} else if (page != 0x80 && page != 0x83 && page != 0xB0 && page != 0xB1 && page != 0xB2) {
		invalid_cdb(out);
		return;
	} else if (in->disk == NULL) {
		WrbScsiCheck(out, WRB_SK_NOT_READY, WRB_ASC_LUN_NOT_READY, WRB_ASCQ_MANUAL_INTERVENTION);
		return;
	} else {
		n = WrbScsiVpdPage(in->disk, page, resp, WRB_SCSI_RESP_MAX);
	}
	if (n == 0) {
		WrbScsiCheck(out, WRB_SK_HARDWARE_ERROR, WRB_ASC_INTERNAL_TARGET_FAILURE, 0);
		return;
	}
	give(out, n, alloc);
}

/* ---- MODE SENSE, READ CAPACITY, REPORT LUNS ---------------------------------------------------------------------------------- */

static void do_mode_sense(const WRB_SCSI_IN *in, WRB_SCSI_OUT *out, uint8_t *resp)
{
	const uint8_t *c = in->cdb;
	int cdb10 = (c[0] == WRB_OP_MODE_SENSE10);
	uint8_t pc = (uint8_t)(c[2] >> 6);
	uint8_t page = (uint8_t)(c[2] & 0x3Fu);
	uint8_t sub = c[3];
	uint32_t alloc = cdb10 ? WrbScsiBe16(c + 7) : (uint32_t)c[4];
	uint32_t n;

	if (pc == 3) {
		WrbScsiCheck(out, WRB_SK_ILLEGAL_REQUEST, WRB_ASC_SAVING_NOT_SUPPORTED, 0);
		return;
	}
	/* The caching page, or "all pages" (which is the caching page): subpage 0, or 0FFh with "all pages". */
	if (!((page == 0x08 && sub == 0) || (page == 0x3F && (sub == 0 || sub == 0xFF)))) {
		invalid_cdb(out);
		return;
	}
	n = WrbScsiModeSense(in->disk, cdb10, pc, resp, WRB_SCSI_RESP_MAX);
	if (n == 0) {
		WrbScsiCheck(out, WRB_SK_HARDWARE_ERROR, WRB_ASC_INTERNAL_TARGET_FAILURE, 0);
		return;
	}
	give(out, n, alloc);
}

static void do_read_capacity(const WRB_SCSI_IN *in, WRB_SCSI_OUT *out, uint8_t *resp)
{
	const uint8_t *c = in->cdb;
	const WRB_SCSI_DISK *d = in->disk;
	int is16 = (c[0] == WRB_OP_SERVICE_ACTION_IN16);
	uint64_t lba;
	int pmi;
	uint32_t alloc;
	uint32_t n;

	if (is16) {
		if ((c[1] & 0x1Fu) != 0x10u) { /* READ CAPACITY (16); the other service actions (GET LBA STATUS, ...) are not supported */
			invalid_cdb(out);
			return;
		}
		lba = WrbScsiBe64(c + 2);
		alloc = WrbScsiBe32(c + 10);
		pmi = (c[14] & 0x01u) != 0;
	} else {
		lba = WrbScsiBe32(c + 2);
		alloc = 8;
		pmi = (c[8] & 0x01u) != 0;
	}
	if (!pmi && lba != 0) { /* the LBA field must be zero unless PMI is set */
		invalid_cdb(out);
		return;
	}
	if (pmi && lba >= d->block_count) {
		WrbScsiCheckInfo(out, WRB_SK_ILLEGAL_REQUEST, WRB_ASC_LBA_OUT_OF_RANGE, 0, lba);
		return;
	}
	n = is16 ? WrbScsiReadCapacity16(d, resp, WRB_SCSI_RESP_MAX) : WrbScsiReadCapacity10(d, resp, WRB_SCSI_RESP_MAX);
	give(out, n, alloc);
}

static void do_report_luns(const WRB_SCSI_IN *in, WRB_SCSI_OUT *out, uint8_t *resp)
{
	const uint8_t *c = in->cdb;
	uint8_t select = c[2];
	uint32_t alloc = WrbScsiBe32(c + 6);
	uint32_t n;

	if (alloc < 16u || select > 2u) { /* SPC-4: an allocation length below 16 is an error */
		invalid_cdb(out);
		return;
	}
	/* SELECT REPORT 1 = well-known LUNs only: there are none. LUN 0 exists once the image is open (or has been, and failed). */
	n = WrbScsiReportLuns(in->lu_state != WRB_LU_ABSENT && select != 1u, resp, WRB_SCSI_RESP_MAX);
	give(out, n, alloc);
}

/* ---- the table --------------------------------------------------------------------------------------------------------------- */

void WrbScsiDecode(const WRB_SCSI_IN *in, WRB_SCSI_OUT *out, uint8_t *resp)
{
	const WRB_SCSI_DISK *d = in->disk;
	uint8_t op;
	uint32_t i;

	for (i = 0; i < WRB_SCSI_RESP_MAX; i++) {
		resp[i] = 0;
	}
	out->disposition = WRB_SCD_GOOD;
	out->srb_code = 0;
	out->key = out->asc = out->ascq = 0;
	out->info_valid = 0;
	out->info = 0;
	out->resp_len = 0;
	out->io_kind = WRB_SCIO_NONE;
	out->offset = out->length = out->lba = 0;

	if (in->cdb == NULL || in->cdb_len == 0) {
		WrbScsiSrbCode(out, WRB_SCS_INVALID_REQUEST);
		return;
	}
	op = in->cdb[0];
	if (!is_known(op)) {
		WrbScsiCheck(out, WRB_SK_ILLEGAL_REQUEST, WRB_ASC_INVALID_OPCODE, 0);
		return;
	}
	if (in->cdb_len < WrbScsiCdbSize(op)) { /* design 7.2 rule 1: nothing is read beyond the CDB the SRB carries */
		invalid_cdb(out);
		return;
	}

	if (op == WRB_OP_INQUIRY) {
		do_inquiry(in, out, resp);
		return;
	}
	if (op == WRB_OP_REPORT_LUNS) {
		do_report_luns(in, out, resp);
		return;
	}

	/* Everything else needs the open disk. A disk without a block or without a block size cannot be served (and would divide by zero). */
	if (in->lu_state == WRB_LU_ABSENT) {
		WrbScsiCheck(out, WRB_SK_ILLEGAL_REQUEST, WRB_ASC_LUN_NOT_SUPPORTED, 0);
		return;
	}
	if (in->lu_state != WRB_LU_READY || d == NULL || d->block_count == 0 || d->block_size == 0) {
		WrbScsiCheck(out, WRB_SK_NOT_READY, WRB_ASC_LUN_NOT_READY, WRB_ASCQ_MANUAL_INTERVENTION);
		return;
	}

	switch (op) {
	case WRB_OP_TEST_UNIT_READY:
	case WRB_OP_START_STOP:      /* a fixed disk: nothing to start, stop or eject */
	case WRB_OP_PREVENT_ALLOW:   /* nothing to lock */
		break;                /* GOOD */
	case WRB_OP_MODE_SENSE6:
	case WRB_OP_MODE_SENSE10:
		do_mode_sense(in, out, resp);
		break;
	case WRB_OP_READ_CAPACITY10:
	case WRB_OP_SERVICE_ACTION_IN16:
		do_read_capacity(in, out, resp);
		break;
	default:
		WrbScsiDecodeIo(in, d, out);
		break;
	}
}
