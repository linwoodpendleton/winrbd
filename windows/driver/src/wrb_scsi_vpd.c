/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_scsi_vpd.c - the data the commands that need no I/O return: standard INQUIRY, the VPD pages, MODE SENSE, READ CAPACITY,
 * REPORT LUNS (design section 7.1). Pure: plain C99 types, no kernel call, no allocation; every function writes into a caller's
 * zeroed buffer and returns the number of bytes it built (0 = it does not fit or the page does not exist).
 *
 * The bytes are laid out by hand from SPC-4 and SBC-3 (not through the WDK's structures) so that the same code is unit-tested on Linux.
 * Layouts were written from the standards as remembered, not from a copy of them (none is in the repository): the fields that matter
 * to Windows are cross-checked against what WNBD builds (third_party/wnbd driver/scsi_operation.c) and what Linux sd.c reads from the
 * same pages; the version descriptor codes (SPC-4 0460h, SBC-3 04C0h) are unverified against the T10 list and cosmetic.
 */
#include "wrb_scsi_fmt.h"
#include "wrb_version.h"

static void put16(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v)
{
	put16(p, v >> 16);
	put16(p + 2, v & 0xFFFFu);
}

static void put64(uint8_t *p, uint64_t v)
{
	put32(p, (uint32_t)(v >> 32));
	put32(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

static void zero(uint8_t *p, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		p[i] = 0;
	}
}

static void copy_str(uint8_t *dst, const char *src)
{
	size_t i;

	for (i = 0; src[i] != '\0'; i++) {
		dst[i] = (uint8_t)src[i];
	}
}

/* Printable ASCII only (an image id comes from the cluster; no byte of it may confuse a parser of the page). */
static uint8_t printable(char c)
{
	return (c >= 0x20 && c <= 0x7E) ? (uint8_t)c : (uint8_t)'_';
}

/* Length of an NUL-terminated field of at most max bytes. */
static size_t str_len(const char *s, size_t max)
{
	size_t n = 0;

	while (n < max && s[n] != '\0') {
		n++;
	}
	return n;
}

uint32_t WrbScsiBe16(const uint8_t *p)
{
	return ((uint32_t)p[0] << 8) | (uint32_t)p[1];
}

uint32_t WrbScsiBe32(const uint8_t *p)
{
	return (WrbScsiBe16(p) << 16) | WrbScsiBe16(p + 2);
}

uint64_t WrbScsiBe64(const uint8_t *p)
{
	return ((uint64_t)WrbScsiBe32(p) << 32) | (uint64_t)WrbScsiBe32(p + 4);
}

/* ---- INQUIRY ----------------------------------------------------------------------------------------------------------------- */

#define INQ_STD_LEN 36u
#define INQ_FULL_LEN 74u

uint32_t WrbScsiInquiryStd(const WRB_SCSI_DISK *disk, int lun_absent, uint8_t *out, size_t cap)
{
	(void)disk; /* the standard data is the same for every disk of this driver */

	if (lun_absent) {
		/* Peripheral qualifier 011b, type 1Fh: "the device server is not capable of supporting a device on this LUN". */
		if (cap < INQ_STD_LEN) {
			return 0;
		}
		zero(out, INQ_STD_LEN);
		out[0] = 0x7F;
		out[2] = 0x06;
		out[3] = 0x02;
		out[4] = (uint8_t)(INQ_STD_LEN - 5u);
		return INQ_STD_LEN;
	}
	if (cap < INQ_FULL_LEN) {
		return 0;
	}
	zero(out, INQ_FULL_LEN);
	out[0] = 0x00;           /* qualifier 000b (connected), type 00h: direct access block device */
	out[1] = 0x00;           /* RMB = 0: a fixed disk */
	out[2] = 0x06;           /* SPC-4 */
	out[3] = 0x02;           /* response data format 2 */
	out[4] = (uint8_t)(INQ_FULL_LEN - 5u);
	out[7] = 0x02;           /* CMDQUE: tagged command queuing */
	copy_str(out + 8, "WINRBD  ");
	copy_str(out + 16, "RBD DISK"); /* the product id is 16 bytes, space padded: */
	{
		uint8_t i;

		for (i = 8; i < 16; i++) {
			out[16 + i] = (uint8_t)' ';
		}
	}
	/* Revision: "M.m " from wrb_version.h (one digit each; a larger number is clamped, it is only a label). */
	out[32] = (uint8_t)('0' + (WRB_VERSION_MAJOR > 9 ? 9 : WRB_VERSION_MAJOR));
	out[33] = (uint8_t)'.';
	out[34] = (uint8_t)('0' + (WRB_VERSION_MINOR > 9 ? 9 : WRB_VERSION_MINOR));
	out[35] = (uint8_t)' ';
	/* Bytes 36..57 (vendor specific, flags) stay zero; version descriptors: SPC-4 and SBC-3, "no version claimed". */
	put16(out + 58, 0x0460u);
	put16(out + 60, 0x04C0u);
	return INQ_FULL_LEN;
}

/* ---- VPD pages --------------------------------------------------------------------------------------------------------------- */

static uint32_t vpd_supported(uint8_t *out, size_t cap)
{
	static const uint8_t pages[] = {0x00, 0x80, 0x83, 0xB0, 0xB1, 0xB2};

	if (cap < 4u + sizeof(pages)) {
		return 0;
	}
	zero(out, 4u + sizeof(pages));
	out[1] = 0x00;
	out[3] = (uint8_t)sizeof(pages);
	{
		size_t i;

		for (i = 0; i < sizeof(pages); i++) {
			out[4 + i] = pages[i];
		}
	}
	return (uint32_t)(4u + sizeof(pages));
}

/* Unit serial number: the image id, the one name that survives a rename of the image. */
static uint32_t vpd_serial(const WRB_SCSI_DISK *disk, uint8_t *out, size_t cap)
{
	size_t n = str_len(disk->image_id, sizeof(disk->image_id) - 1u);
	size_t i;

	if (cap < 4u + n) {
		return 0;
	}
	zero(out, 4u + n);
	out[1] = 0x80;
	out[3] = (uint8_t)n;
	for (i = 0; i < n; i++) {
		out[4 + i] = printable(disk->image_id[i]);
	}
	return (uint32_t)(4u + n);
}

/* Appends the decimal text of a signed 64-bit number; returns the new position. */
static size_t put_decimal(uint8_t *p, size_t pos, int64_t v)
{
	uint8_t tmp[20];
	size_t n = 0;
	uint64_t u = (v < 0) ? (0u - (uint64_t)v) : (uint64_t)v;

	if (v < 0) {
		p[pos++] = (uint8_t)'-';
	}
	do {
		tmp[n++] = (uint8_t)('0' + (u % 10u));
		u /= 10u;
	} while (u != 0);
	while (n != 0) {
		p[pos++] = tmp[--n];
	}
	return pos;
}

/*
 * Device identification: ONE designator, type 1 (T10 vendor ID based), code set ASCII, association "logical unit":
 * "WINRBD  " + "<pool id>/<image id>" (+ "/" + the cluster fsid as 32 hex digits when it is known). No NAA and no EUI designator is
 * invented: both carry a registered company identifier we do not own. The text is stable for the life of the image, which is what
 * Windows keys its disk identity on, and it is unique across clusters when the fsid is there.
 */
static uint32_t vpd_ident(const WRB_SCSI_DISK *disk, uint8_t *out, size_t cap)
{
	static const char hex[] = "0123456789abcdef";
	size_t id_len = str_len(disk->image_id, sizeof(disk->image_id) - 1u);
	size_t pos = 8;          /* page header (4) + designator header (4) */
	size_t i;
	size_t dlen;

	if (cap < 8u + 8u + 20u + 1u + id_len + 1u + 32u) {
		return 0;
	}
	zero(out, 8u + 8u + 20u + 1u + id_len + 1u + 32u);
	copy_str(out + pos, "WINRBD  ");
	pos += 8;
	pos = put_decimal(out, pos, disk->pool_id);
	out[pos++] = (uint8_t)'/';
	for (i = 0; i < id_len; i++) {
		out[pos++] = printable(disk->image_id[i]);
	}
	if (disk->fsid_known) {
		out[pos++] = (uint8_t)'/';
		for (i = 0; i < 16; i++) {
			out[pos++] = (uint8_t)hex[disk->fsid[i] >> 4];
			out[pos++] = (uint8_t)hex[disk->fsid[i] & 0xFu];
		}
	}
	dlen = pos - 8u;
	out[1] = 0x83;
	put16(out + 2, (uint32_t)(4u + dlen));
	out[4] = 0x02;           /* protocol identifier 0 (not valid: PIV 0), code set 2 = ASCII */
	out[5] = 0x01;           /* PIV 0, association 00b (the logical unit), designator type 1h (T10 vendor ID) */
	out[6] = 0x00;
	out[7] = (uint8_t)dlen;
	return (uint32_t)pos;
}

/* Block limits (SBC-3 6.6.4): what Windows may send per command, and how UNMAP behaves. */
static uint32_t vpd_block_limits(const WRB_SCSI_DISK *disk, uint8_t *out, size_t cap)
{
	uint32_t bs = disk->block_size != 0 ? disk->block_size : 512u;
	uint32_t max_blocks = disk->max_transfer / bs;
	uint32_t gran = WrbScsiObjectBytes(disk) / bs; /* the same object the unmap cap counts in */

	if (cap < 64u) {
		return 0;
	}
	zero(out, 64u);
	out[1] = 0xB0;
	put16(out + 2, 0x003Cu);
	out[4] = 0x01;           /* WSNZ = 1: WRITE SAME with a block count of zero is not supported (the driver refuses it) */
	put16(out + 6, gran > 0xFFFFu ? 0u : gran); /* optimal transfer length granularity: the object size */
	put32(out + 8, max_blocks);                 /* maximum transfer length */
	if (disk->unmap_supported) {
		put32(out + 20, (uint32_t)WrbScsiUnmapMaxBlocks(disk)); /* max unmap LBA count: WRB_UNMAP_MAX_OBJECTS objects, at most the disk (design 7.6) */
		put32(out + 24, 1u);                    /* max unmap block descriptor count: one (the driver refuses more) */
		put32(out + 28, gran);                  /* optimal unmap granularity: the object size */
	}
	put64(out + 36, max_blocks);                /* maximum WRITE SAME length: one command is at most a transfer's worth */
	return 64u;
}

static uint32_t vpd_characteristics(uint8_t *out, size_t cap)
{
	if (cap < 64u) {
		return 0;
	}
	zero(out, 64u);
	out[1] = 0xB1;
	put16(out + 2, 0x003Cu);
	put16(out + 4, 0x0001u); /* medium rotation rate 1: non-rotating (SSD semantics: no seek, no defragmentation) */
	return 64u;
}

/* Logical block provisioning (SBC-3 6.6.5): thin provisioned, UNMAP and WRITE SAME(16) with UNMAP supported, discarded data reads zero. */
static uint32_t vpd_provisioning(const WRB_SCSI_DISK *disk, uint8_t *out, size_t cap)
{
	if (cap < 8u) {
		return 0;
	}
	zero(out, 8u);
	out[1] = 0xB2;
	put16(out + 2, 0x0004u);
	if (disk->unmap_supported) {
		out[5] = 0xC4;   /* LBPU = 1 (bit 7), LBPWS = 1 (bit 6), LBPRZ = 001b (bits 4..2: unmapped blocks read zero) */
		out[6] = 0x02;   /* provisioning type 010b: thin provisioned */
	}
	return 8u;
}

uint32_t WrbScsiVpdPage(const WRB_SCSI_DISK *disk, uint8_t page, uint8_t *out, size_t cap)
{
	switch (page) {
	case 0x00:
		return vpd_supported(out, cap);
	case 0x80:
		return vpd_serial(disk, out, cap);
	case 0x83:
		return vpd_ident(disk, out, cap);
	case 0xB0:
		return vpd_block_limits(disk, out, cap);
	case 0xB1:
		return vpd_characteristics(out, cap);
	case 0xB2:
		return vpd_provisioning(disk, out, cap);
	default:
		return 0;
	}
}

/* ---- MODE SENSE -------------------------------------------------------------------------------------------------------------- */

#define MODE_CACHING_LEN 20u /* page code, page length, 18 bytes */

/*
 * The caching page (08h) with every cache bit clear: WCE = 0 (a write that completed is durable on the cluster, there is no volatile
 * write cache), RCD = 0 (reads may be cached by the host, D10). All other fields zero: nothing in this page is changeable, so the
 * "changeable values" page is the same bytes. The header says write-protected for a read-only image and that DPO/FUA are supported.
 * No block descriptor (block descriptor length 0): READ CAPACITY is the source of the geometry.
 */
uint32_t WrbScsiModeSense(const WRB_SCSI_DISK *disk, int cdb10, uint8_t pc, uint8_t *out, size_t cap)
{
	uint32_t hdr = cdb10 ? 8u : 4u;
	uint32_t total = hdr + MODE_CACHING_LEN;
	uint8_t dev_specific = (uint8_t)((disk->read_only ? 0x80u : 0u) | 0x10u);

	(void)pc;
	if (cap < total) {
		return 0;
	}
	zero(out, total);
	if (cdb10) {
		put16(out, total - 2u);
		out[3] = dev_specific;
	} else {
		out[0] = (uint8_t)(total - 1u);
		out[2] = dev_specific;
	}
	out[hdr] = 0x08;
	out[hdr + 1u] = 0x12;
	return total;
}

/* ---- READ CAPACITY, REPORT LUNS ---------------------------------------------------------------------------------------------- */

uint32_t WrbScsiReadCapacity10(const WRB_SCSI_DISK *disk, uint8_t *out, size_t cap)
{
	uint64_t last = disk->block_count - 1u;

	if (cap < 8u) {
		return 0;
	}
	zero(out, 8u);
	put32(out, last > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)last); /* saturated: the client then asks READ CAPACITY(16) */
	put32(out + 4, disk->block_size);
	return 8u;
}

uint32_t WrbScsiReadCapacity16(const WRB_SCSI_DISK *disk, uint8_t *out, size_t cap)
{
	if (cap < 32u) {
		return 0;
	}
	zero(out, 32u);
	put64(out, disk->block_count - 1u);
	put32(out + 8, disk->block_size);
	/* byte 12: protection off. byte 13: logical blocks per physical block exponent 0 (the logical and the physical block are the same size). */
	if (disk->unmap_supported) {
		out[14] = 0xC0;  /* LBPME = 1 (bit 7), LBPRZ = 1 (bit 6); lowest aligned LBA 0 (the rest of bytes 14 and 15) */
	}
	return 32u;
}

uint32_t WrbScsiReportLuns(int have_lun, uint8_t *out, size_t cap)
{
	uint32_t total = have_lun ? 16u : 8u;

	if (cap < total) {
		return 0;
	}
	zero(out, total);
	put32(out, have_lun ? 8u : 0u); /* LUN LIST LENGTH; the LUN itself is eight zero bytes: LUN 0, peripheral addressing */
	return total;
}
