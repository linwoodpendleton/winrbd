/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_sense_map.c - design section 10: a core status (wr_err.h) becomes an SRB status and, for a CHECK CONDITION, a sense triple.
 *
 * WrbMapStatus is pure (no kernel type) and unit-tested on Linux; WrbIoResultFromStatus, the one function the engine calls to turn the status of a request
 * that came back from the core into the outcome the I/O pool completes the SRB with, is the kernel half and is left out of the host test build (WRB_HOST_TEST).
 *
 * The retry behaviour of the class driver for each SRB status is unverified (part B observes it with fault injection): the table is the
 * intended mapping, one row per line of section 10, and the default arm (HARDWARE ERROR 44h:00h) catches every status the table has not
 * listed, including numbers the core may add later. WR_OK is the only success.
 */
#include "wrb_scsi_fmt.h"

static void set_check(WRB_STATUS_MAP *m, uint8_t key, uint8_t asc, uint8_t ascq)
{
	m->cls = WRB_MAPC_CHECK;
	m->key = key;
	m->asc = asc;
	m->ascq = ascq;
}

/* Is st one of the codes of a block of wr_err.h (the codes are negative: -first .. -last)? */
static int in_block(wr_status st, int first, int last)
{
	return st <= -first && st >= -last;
}

int WrbStatusAuthClass(wr_status st)
{
	if (in_block(st, 80, 87)) {
		return WRB_AUTH_CREDENTIALS;
	}
	if (st == WR_E_M2_SIGNATURE) {
		return WRB_AUTH_SERVER_PROOF; /* not "the cluster rejected your key": the proof the server gave did not check out */
	}
	if (st == WR_E_M2_BAD_METHOD || st == WR_E_M2_MODE) {
		return WRB_AUTH_MODE;
	}
	return WRB_AUTH_NONE;
}

void WrbMapStatus(wr_status st, int is_write, uint64_t lba, WRB_STATUS_MAP *out)
{
	int with_lba = 0; /* the row carries the first LBA of the request in INFORMATION */

	out->cls = WRB_MAPC_SUCCESS;
	out->key = out->asc = out->ascq = 0;
	out->info_valid = 0;
	out->info = 0;

	if (st == WR_OK) {
		return;
	}
	switch (st) {
	case WR_E_RANGE: /* the driver checks the range first (7.2): this is the backstop */
		set_check(out, WRB_SK_ILLEGAL_REQUEST, WRB_ASC_LBA_OUT_OF_RANGE, 0);
		with_lba = 1;
		break;
	case WR_E_RBD_READONLY:
		set_check(out, WRB_SK_DATA_PROTECT, WRB_ASC_WRITE_PROTECTED, 0);
		return;
	case WR_E_CANCELLED:
		out->cls = WRB_MAPC_ABORTED;
		return;
	case WR_E_TIMEOUT:
	case WR_E_OSD_MAP_STALE:
		out->cls = WRB_MAPC_TIMEOUT;
		return;
	case WR_E_NET_CONNECT:
	case WR_E_NET_CLOSED:
	case WR_E_MON_UNREACHABLE:
		set_check(out, WRB_SK_NOT_READY, WRB_ASC_LU_COMM_FAILURE, 0);
		return;
	case WR_E_OSD_NOSPC:
		set_check(out, WRB_SK_DATA_PROTECT, WRB_ASC_WRITE_PROTECTED, WRB_ASCQ_SPACE_ALLOC_FAILED);
		return;
	case WR_E_OSD_IO:
	case WR_E_OSD_ERRNO:
	case WR_E_OSD_PROTO:
	case WR_E_OSD_NOENT:
	case WR_E_CRYPTO_MAC:
		/* A medium error on purpose: classpnp and NTFS read it as "this block is bad", not as "retry for ever". */
		if (is_write) {
			set_check(out, WRB_SK_MEDIUM_ERROR, WRB_ASC_WRITE_ERROR, 0);
		} else {
			set_check(out, WRB_SK_MEDIUM_ERROR, WRB_ASC_UNRECOVERED_READ, 0);
		}
		with_lba = 1;
		break;
	case WR_E_OSD_PERM:
	case WR_E_OSD_BLOCKLISTED:
		set_check(out, WRB_SK_NOT_READY, WRB_ASC_LUN_NOT_READY, WRB_ASCQ_MANUAL_INTERVENTION);
		return;
	default:
		if (in_block(st, 40, 62)) { /* msgr2 */
			set_check(out, WRB_SK_NOT_READY, WRB_ASC_LU_COMM_FAILURE, 0);
			return;
		}
		if (in_block(st, 80, 87) || in_block(st, 220, 232)) { /* cephx, and the RBD image's open errors: the administrator must act */
			set_check(out, WRB_SK_NOT_READY, WRB_ASC_LUN_NOT_READY, WRB_ASCQ_MANUAL_INTERVENTION);
			return;
		}
		/* Any other value: negative codes the table has never seen, zero-with-a-flag, positive numbers. */
		set_check(out, WRB_SK_HARDWARE_ERROR, WRB_ASC_INTERNAL_TARGET_FAILURE, 0);
		return;
	}
	/* INFORMATION is four bytes in the fixed format: an LBA above 32 bits is not reported (VALID stays 0). */
	if (with_lba && lba <= 0xFFFFFFFFu) {
		out->info_valid = 1;
		out->info = (uint32_t)lba;
	}
}

#ifndef WRB_HOST_TEST

#include "wrb_io.h"
#include "wrb_sense.h"

_Use_decl_annotations_ VOID WrbIoResultFromStatus(wr_status St, BOOLEAN IsWrite, ULONGLONG Lba, WRB_IO_RESULT *Out)
{
	WRB_STATUS_MAP M;

	WrbMapStatus(St, IsWrite ? 1 : 0, Lba, &M);
	RtlZeroMemory(Out, sizeof(*Out));
	Out->ScsiStatus = SCSISTAT_GOOD;
	switch (M.cls) {
	case WRB_MAPC_SUCCESS:
		Out->SrbStatus = SRB_STATUS_SUCCESS;
		break;
	case WRB_MAPC_CHECK:
		/* The SRB status ERROR is a placeholder: WrbSetSense (the pool's Fill) sets ERROR + AUTOSENSE_VALID itself. */
		Out->SrbStatus = SRB_STATUS_ERROR;
		Out->ScsiStatus = SCSISTAT_CHECK_CONDITION;
		Out->SenseKey = M.key;
		Out->Asc = M.asc;
		Out->Ascq = M.ascq;
		Out->InfoValid = M.info_valid ? TRUE : FALSE;
		Out->Information = M.info;
		break;
	case WRB_MAPC_ABORTED:
		Out->SrbStatus = SRB_STATUS_ABORTED;
		break;
	default: /* WRB_MAPC_TIMEOUT */
		Out->SrbStatus = SRB_STATUS_TIMEOUT;
		break;
	}
}

#endif /* !WRB_HOST_TEST */
