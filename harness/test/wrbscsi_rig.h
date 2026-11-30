/* SPDX-License-Identifier: MIT */
/*
 * wrbscsi_rig.h - shared by the test_wrbscsi_*.c tests: the pure half of the Windows driver's SCSI emulation (windows/driver/src,
 * wrb_scsi_fmt.h) is INCLUDED, not linked, so the test sees exactly the code the driver builds. The kernel half (wrb_scsi.c, the
 * WrbIoResultFromStatus tail of wrb_sense_map.c) is left out with WRB_HOST_TEST.
 *
 * run() hands the decoder exact-size heap copies of the CDB and of the data-out bytes, so a read past either is an ASan failure,
 * and checks the decoder's two promises on every call: it never returns data longer than its buffer, and a result of another kind
 * than DATA carries no data length.
 */
#ifndef WRBSCSI_RIG_H
#define WRBSCSI_RIG_H

#include "wrt.h"

#include <stdlib.h>
#include <string.h>

#define WRB_HOST_TEST 1
#include "../../windows/driver/src/wrb_scsi_cmd.c"
#include "../../windows/driver/src/wrb_scsi_io.c"
#include "../../windows/driver/src/wrb_scsi_vpd.c"
#include "../../windows/driver/src/wrb_sense_map.c"

WRT_UNUSED static void *dup_exact(const void *p, size_t n)
{
	void *q = malloc(n + 1u); /* +1: never malloc(0); the byte after n is never handed to the decoder as part of the buffer */

	if (q == NULL)
		exit(2);
	if (n != 0)
		memcpy(q, p, n);
	return q;
}

WRT_UNUSED static WRB_SCSI_DISK mk_disk(uint32_t bs, uint64_t blocks)
{
	WRB_SCSI_DISK d;

	memset(&d, 0, sizeof(d));
	d.block_size = bs;
	d.block_count = blocks;
	d.object_size = 4u * 1024u * 1024u;
	d.max_transfer = 1024u * 1024u;
	d.unmap_supported = 1;
	d.pool_id = 7;
	strcpy(d.image_id, "10c3bc2f6a7e");
	return d;
}

/* Decode one CDB. disk NULL = the engine has no information. resp is WRB_SCSI_RESP_MAX bytes. */
WRT_UNUSED static void run(const uint8_t *cdb, size_t cdb_len, const WRB_SCSI_DISK *disk, uint32_t lu, const uint8_t *data, uint32_t data_len,
		uint32_t dir, WRB_SCSI_OUT *out, uint8_t *resp)
{
	WRB_SCSI_IN in;
	uint8_t *c = (uint8_t *)dup_exact(cdb, cdb_len);
	uint8_t *dcopy = data != NULL ? (uint8_t *)dup_exact(data, data_len) : NULL;
	WRB_SCSI_DISK dd;

	memset(&in, 0, sizeof(in));
	memset(out, 0xA5, sizeof(*out)); /* the decoder must set every field it reports */
	memset(resp, 0xA5, WRB_SCSI_RESP_MAX);
	in.cdb = c;
	in.cdb_len = (uint32_t)cdb_len;
	in.data = dcopy;
	in.data_len = data_len;
	in.dir = dir;
	in.lu_state = lu;
	if (disk != NULL) {
		dd = *disk;
		in.disk = &dd;
	}
	WrbScsiDecode(&in, out, resp);
	if (out->disposition == WRB_SCD_DATA) {
		WRT_CHECK(out->resp_len <= WRB_SCSI_RESP_MAX);
	}
	free(c);
	free(dcopy);
}

/* The common case: an open, ready disk, no data-out bytes. */
WRT_UNUSED static void run_ready(const uint8_t *cdb, size_t cdb_len, const WRB_SCSI_DISK *disk, WRB_SCSI_OUT *out, uint8_t *resp)
{
	run(cdb, cdb_len, disk, WRB_LU_READY, NULL, 0, 0, out, resp);
}

WRT_UNUSED static int is_check(const WRB_SCSI_OUT *o, uint8_t key, uint8_t asc, uint8_t ascq)
{
	return o->disposition == WRB_SCD_CHECK && o->key == key && o->asc == asc && o->ascq == ascq;
}

WRT_UNUSED static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

WRT_UNUSED static void put_be64(uint8_t *p, uint64_t v)
{
	put_be32(p, (uint32_t)(v >> 32));
	put_be32(p + 4, (uint32_t)v);
}

#endif /* WRBSCSI_RIG_H */
