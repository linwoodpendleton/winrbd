/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_scsi_fmt.h - the pure half of the SCSI emulation: what a command means, with no kernel type in sight.
 *
 * Everything declared here takes plain C99 types (stdint.h, no Windows header, no allocation, no global) and is built twice: into
 * the driver, and, on Linux, into the harness (harness/test/test_wrbscsi_*.c include the .c files directly). So the whole command
 * table of docs/design/windows-driver.md section 7 and the status table of section 10 are unit-tested without a Windows guest:
 *
 *   WrbScsiDecode()   one CDB (and the SRB's data-out bytes, if any) in -> one decision out: good, a data block, a CHECK
 *                     CONDITION, a plain SRB status, or "queue this I/O to the engine" with its byte range
 *   WrbMapStatus()    a core status -> SRB class + sense triple (section 10)
 *
 * The kernel half (wrb_scsi.c, wrb_sense.c) only moves bytes between the SRB and these functions.
 *
 * Files: wrb_scsi_cmd.c (WrbScsiDecode and the commands that need no I/O), wrb_scsi_vpd.c (the page builders), wrb_scsi_io.c (READ,
 * WRITE, SYNCHRONIZE CACHE, UNMAP, WRITE SAME, VERIFY and their length / range rules), wrb_sense_map.c (WrbMapStatus).
 */
#ifndef WRB_SCSI_FMT_H
#define WRB_SCSI_FMT_H

/* In the driver the WDK headers come first: ntintsafe.h defines the INT*_MAX macros that the kernel's own stdint.h (src/km) also defines,
 * and the second definition after the first is a C4005 error under /WX. The host test (WRB_HOST_TEST) has no kernel header. */
#ifndef WRB_HOST_TEST
#include "wrb_common.h"
#endif

#include <stddef.h>
#include <stdint.h>

#include "winrbd/wr_err.h"

/* One UNMAP command may name at most this many RBD objects' worth of blocks (design 7.6): a discard becomes one object operation per object, so the
 * bound is what keeps one command inside the I/O timeout. The block-limits page advertises it as MAXIMUM UNMAP LBA COUNT and the decoder enforces it. */
#define WRB_UNMAP_MAX_OBJECTS 256u
#define WRB_UNMAP_DEFAULT_OBJECT_BYTES (4u * 1024u * 1024u) /* the object size assumed when the disk information has none */

/* The largest answer to a command that returns data: VPD 0x83 is the longest (8 + 1 + 20 + 1 + 63 + 1 + 32 + 4 header bytes). */
#define WRB_SCSI_RESP_MAX 256u

/* Operation codes (SPC-4 / SBC-3). */
#define WRB_OP_TEST_UNIT_READY 0x00u
#define WRB_OP_READ6 0x08u
#define WRB_OP_WRITE6 0x0Au
#define WRB_OP_INQUIRY 0x12u
#define WRB_OP_MODE_SENSE6 0x1Au
#define WRB_OP_START_STOP 0x1Bu
#define WRB_OP_PREVENT_ALLOW 0x1Eu
#define WRB_OP_READ_CAPACITY10 0x25u
#define WRB_OP_READ10 0x28u
#define WRB_OP_WRITE10 0x2Au
#define WRB_OP_VERIFY10 0x2Fu
#define WRB_OP_SYNC_CACHE10 0x35u
#define WRB_OP_UNMAP 0x42u
#define WRB_OP_MODE_SENSE10 0x5Au
#define WRB_OP_READ16 0x88u
#define WRB_OP_WRITE16 0x8Au
#define WRB_OP_VERIFY16 0x8Fu
#define WRB_OP_SYNC_CACHE16 0x91u
#define WRB_OP_WRITE_SAME16 0x93u
#define WRB_OP_SERVICE_ACTION_IN16 0x9Eu
#define WRB_OP_REPORT_LUNS 0xA0u
#define WRB_OP_READ12 0xA8u
#define WRB_OP_WRITE12 0xAAu

/* Sense keys, additional sense codes and qualifiers (SPC-4 annex). */
#define WRB_SK_NO_SENSE 0x00u
#define WRB_SK_NOT_READY 0x02u
#define WRB_SK_MEDIUM_ERROR 0x03u
#define WRB_SK_HARDWARE_ERROR 0x04u
#define WRB_SK_ILLEGAL_REQUEST 0x05u
#define WRB_SK_DATA_PROTECT 0x07u

#define WRB_ASC_WRITE_ERROR 0x0Cu            /* 0C:00 */
#define WRB_ASC_UNRECOVERED_READ 0x11u       /* 11:00 */
#define WRB_ASC_PARAM_LIST_LENGTH 0x1Au      /* 1A:00 */
#define WRB_ASC_INVALID_OPCODE 0x20u         /* 20:00 */
#define WRB_ASC_LBA_OUT_OF_RANGE 0x21u       /* 21:00 */
#define WRB_ASC_INVALID_FIELD_CDB 0x24u      /* 24:00 */
#define WRB_ASC_LUN_NOT_SUPPORTED 0x25u      /* 25:00 */
#define WRB_ASC_INVALID_FIELD_PARAM 0x26u    /* 26:00 */
#define WRB_ASC_WRITE_PROTECTED 0x27u        /* 27:00, 27:07 space allocation failed */
#define WRB_ASC_SAVING_NOT_SUPPORTED 0x39u   /* 39:00 */
#define WRB_ASC_INTERNAL_TARGET_FAILURE 0x44u /* 44:00 */
#define WRB_ASC_LUN_NOT_READY 0x04u          /* 04:03 manual intervention required */
#define WRB_ASCQ_MANUAL_INTERVENTION 0x03u
#define WRB_ASC_LU_COMM_FAILURE 0x08u        /* 08:00 */
#define WRB_ASCQ_SPACE_ALLOC_FAILED 0x07u

/* What the builders and the decoder need to know about the open disk (copied by the kernel half out of WRB_DISK_INFO). */
typedef struct WRB_SCSI_DISK {
	uint64_t block_count;    /* >= 1 */
	uint32_t block_size;     /* 512 or 4096 (any non-zero value works here) */
	uint32_t object_size;    /* RBD object size, bytes; 0 = unknown */
	uint32_t max_transfer;   /* bytes, a multiple of block_size */
	uint8_t read_only;
	uint8_t unmap_supported;
	uint8_t fsid_known;
	uint8_t reserved8;
	int64_t pool_id;
	uint8_t fsid[16];
	char image_id[64];       /* NUL terminated */
} WRB_SCSI_DISK;

typedef enum WRB_LU_STATE {
	WRB_LU_ABSENT = 0,       /* no image has been opened (yet): the LUN does not exist (design 3.2) */
	WRB_LU_NOT_READY = 1,    /* an open disk that has failed: NOT READY, manual intervention (design 6.3) */
	WRB_LU_READY = 2         /* READY or STALLED: commands are served (a stalled disk holds its requests) */
} WRB_LU_STATE;

/* SRB data direction as the SRB's flags state it (SRB_FLAGS_DATA_IN = 0x40, SRB_FLAGS_DATA_OUT = 0x80; both = unspecified). */
#define WRB_DIR_IN 0x1u
#define WRB_DIR_OUT 0x2u

typedef struct WRB_SCSI_IN {
	const uint8_t *cdb;
	uint32_t cdb_len;        /* the SRB's CdbLength */
	const uint8_t *data;     /* the SRB's mapped data buffer; NULL when it has none (data_len is then not read) */
	uint32_t data_len;       /* the SRB's DataTransferLength: for a data-out command the bytes the requester sent */
	uint32_t dir;            /* WRB_DIR_* bits of the SRB flags, 0 when it states none */
	uint32_t lu_state;       /* WRB_LU_STATE */
	const WRB_SCSI_DISK *disk; /* NULL when the engine has no disk information (absent, or an open that never succeeded) */
} WRB_SCSI_IN;

typedef enum WRB_SC_DISP {
	WRB_SCD_GOOD = 0,        /* complete with SUCCESS, no data */
	WRB_SCD_DATA = 1,        /* complete with SUCCESS and resp[0 .. resp_len): the caller clips to the SRB's length (overrun = it did not fit) */
	WRB_SCD_CHECK = 2,       /* CHECK CONDITION with key / asc / ascq (and the INFORMATION field when info_valid) */
	WRB_SCD_SRB = 3,         /* a plain SRB status, no sense data: srb_code */
	WRB_SCD_IO = 4           /* queue the I/O below to the engine; the engine completes the SRB */
} WRB_SC_DISP;

typedef enum WRB_SC_SRB_CODE {
	WRB_SCS_INVALID_REQUEST = 1,
	WRB_SCS_DATA_OVERRUN = 2
} WRB_SC_SRB_CODE;

/* The I/O kinds; the numbers are the ones of wr_io_kind (core) and WRB_IO_KIND (wrb_io.h), which the kernel half maps explicitly. */
typedef enum WRB_SC_IO_KIND {
	WRB_SCIO_NONE = 0,
	WRB_SCIO_READ = 1,
	WRB_SCIO_WRITE = 2,
	WRB_SCIO_FLUSH = 3,
	WRB_SCIO_DISCARD = 4,    /* UNMAP, and WRITE SAME with the UNMAP bit */
	WRB_SCIO_WRITE_ZEROES = 5 /* WRITE SAME of a zero block */
} WRB_SC_IO_KIND;

typedef struct WRB_SCSI_OUT {
	uint32_t disposition;    /* WRB_SC_DISP */
	uint32_t srb_code;       /* WRB_SCD_SRB: WRB_SC_SRB_CODE */
	uint8_t key, asc, ascq;  /* WRB_SCD_CHECK */
	uint8_t info_valid;
	uint32_t info;           /* INFORMATION (the LBA of an out-of-range request), when info_valid */
	uint32_t resp_len;       /* WRB_SCD_DATA: bytes of resp the command returns (already cut to its allocation length) */
	uint32_t io_kind;        /* WRB_SCD_IO: WRB_SC_IO_KIND */
	uint64_t offset;         /* WRB_SCD_IO: byte offset and length of the I/O (length 0 for a flush) */
	uint64_t length;
	uint64_t lba;            /* WRB_SCD_IO: first LBA (for the sense data of a medium error) */
} WRB_SCSI_OUT;

/*
 * Decide one command. Pure: no state, no allocation, no blocking. resp must hold WRB_SCSI_RESP_MAX bytes; it is zeroed first, so no
 * byte of the caller's stack reaches a requester. The CDB length is checked against the opcode's group first (design 7.2 rule 1);
 * nothing is read from in->cdb beyond cdb_len, nothing from in->data beyond data_len.
 */
void WrbScsiDecode(const WRB_SCSI_IN *in, WRB_SCSI_OUT *out, uint8_t *resp);

/* ---- the pieces, exported for the unit tests and for the three files of the decoder ---------------------------------------------- */

/* Standard INQUIRY data (74 bytes: the 36 bytes of SPC plus the version descriptors). disk == NULL builds the "no such LUN" answer
 * (peripheral qualifier 011b, type 1Fh) of an absent LUN. Returns the length. */
uint32_t WrbScsiInquiryStd(const WRB_SCSI_DISK *disk, int lun_absent, uint8_t *out, size_t cap);
/* One VPD page (0x00, 0x80, 0x83, 0xB0, 0xB1, 0xB2). Returns the length, 0 for a page this driver does not have. */
uint32_t WrbScsiVpdPage(const WRB_SCSI_DISK *disk, uint8_t page, uint8_t *out, size_t cap);
/* MODE SENSE data: cdb10 selects the 8-byte header, pc the page control (0 current, 1 changeable, 2 default). Caching page only. */
uint32_t WrbScsiModeSense(const WRB_SCSI_DISK *disk, int cdb10, uint8_t pc, uint8_t *out, size_t cap);
/* READ CAPACITY (10) and (16) data (8 and 32 bytes). */
uint32_t WrbScsiReadCapacity10(const WRB_SCSI_DISK *disk, uint8_t *out, size_t cap);
uint32_t WrbScsiReadCapacity16(const WRB_SCSI_DISK *disk, uint8_t *out, size_t cap);
/* REPORT LUNS data: one LUN (0), or none. */
uint32_t WrbScsiReportLuns(int have_lun, uint8_t *out, size_t cap);

/* Big-endian readers over a CDB or a parameter list. */
uint32_t WrbScsiBe16(const uint8_t *p);
uint32_t WrbScsiBe32(const uint8_t *p);
uint64_t WrbScsiBe64(const uint8_t *p);

/* Sets a CHECK CONDITION result. */
void WrbScsiCheck(WRB_SCSI_OUT *out, uint8_t key, uint8_t asc, uint8_t ascq);
void WrbScsiCheckInfo(WRB_SCSI_OUT *out, uint8_t key, uint8_t asc, uint8_t ascq, uint64_t info);
void WrbScsiSrbCode(WRB_SCSI_OUT *out, uint32_t srb_code);

/* The commands of wrb_scsi_io.c: op is the opcode already known to be one of READ / WRITE (6, 10, 12, 16), SYNCHRONIZE CACHE (10, 16),
 * UNMAP, WRITE SAME (16), VERIFY (10, 16). The CDB length has been checked by the caller. The disk is the open one. */
int WrbScsiIsIoOp(uint8_t op);
void WrbScsiDecodeIo(const WRB_SCSI_IN *in, const WRB_SCSI_DISK *disk, WRB_SCSI_OUT *out);

/* MAXIMUM UNMAP LBA COUNT: WRB_UNMAP_MAX_OBJECTS objects, in blocks, at most the disk and at most 0xFFFFFFFF (the field is 32 bits), at least 1. Pure. */
uint64_t WrbScsiUnmapMaxBlocks(const WRB_SCSI_DISK *disk);
/* The object size the unmap cap and the block-limits page both count in: the disk's, or WRB_UNMAP_DEFAULT_OBJECT_BYTES when it is 0 (a published disk always has a
 * power of two here: WrbEngCalcGeometry refuses the rest; the default only keeps a hand-made WRB_SCSI_DISK consistent). Pure. */
uint32_t WrbScsiObjectBytes(const WRB_SCSI_DISK *disk);

/* The CDB size of an opcode's group (SPC-4 4.2.5): 6, 10, 12 or 16, 0 for a group this driver does not know. */
uint32_t WrbScsiCdbSize(uint8_t op);

/* ---- section 10: core status -> SRB class and sense --------------------------------------------------------------------------------- */

typedef enum WRB_MAP_CLASS {
	WRB_MAPC_SUCCESS = 0,
	WRB_MAPC_CHECK = 1,      /* CHECK CONDITION with key / asc / ascq */
	WRB_MAPC_ABORTED = 2,    /* SRB_STATUS_ABORTED */
	WRB_MAPC_TIMEOUT = 3     /* SRB_STATUS_TIMEOUT: the cluster did not answer in time, retryable */
} WRB_MAP_CLASS;

typedef struct WRB_STATUS_MAP {
	uint32_t cls;            /* WRB_MAP_CLASS */
	uint8_t key, asc, ascq;
	uint8_t info_valid;      /* the INFORMATION field carries the first LBA of the request */
	uint32_t info;
} WRB_STATUS_MAP;

/* What a failed open or a failed session says about the credentials, so the log can say it in words (design 10): WRB_AUTH_NONE for any other status. */
#define WRB_AUTH_NONE 0
#define WRB_AUTH_CREDENTIALS 1 /* the cluster refused the cephx user, its key or its capabilities (WR_E_AUTH_*) */
#define WRB_AUTH_MODE 2        /* the cluster refused the offered connection mode or method (WR_E_M2_BAD_METHOD, WR_E_M2_MODE) */
#define WRB_AUTH_SERVER_PROOF 3 /* the server's AUTH_SIGNATURE did not verify (WR_E_M2_SIGNATURE): the wrong key, but also what a peer that is not the cluster looks like */
int WrbStatusAuthClass(wr_status st);

/* is_write: the request was a write, flush, discard or write-zeroes (medium errors say "write error" then, 0C:00); lba: the first LBA of the
 * request. Any status the table has not listed, and every positive number, is a HARDWARE ERROR 44:00 (the default arm of design 10). */
void WrbMapStatus(wr_status st, int is_write, uint64_t lba, WRB_STATUS_MAP *out);

#endif /* WRB_SCSI_FMT_H */
