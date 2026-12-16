/* SPDX-License-Identifier: MIT */
/*
 * test_win_config.c - WRB_CONFIG of the Windows driver (windows/driver/src/wrb_config.c), built on Linux against win_kshim.h.
 *
 * What is checked:
 *   1. the defaults, and that an empty configuration is refused;
 *   2. WrbConfigValidate(): every rule, on both sides of every limit (the table is the list of rules of design 8.1), and that
 *      the first failing rule decides;
 *   3. the Phase 4 seam: every committed handoff vector (harness/vectors/handoff) goes wr_handoff_encode_table ->
 *      wr_handoff_decode_table -> WrbConfigFromHandoff -> WrbConfigValidate -> WrbProfileBuild, and every field of the result is
 *      compared with the vector's own description (an independent oracle: the JSON written by the Python generator);
 *   4. WrbConfigFromHandoff() refusals: auth none, a snapshot, a string that does not fit, a key the core refuses, a bad
 *      monitor count; a failure leaves NOTHING behind (the key is wiped on every error path), and a success copies (the table
 *      buffer can be destroyed afterwards);
 *   5. WrbConfigWipe().
 */
#include "wrt.h"

#include "wr_handoff.h"
#include "wrb_config.h"
#include "wrb_profile.h"

/* ---- a configuration that Validate accepts ------------------------------------------------------------------------ */

static void fill_valid(WRB_CONFIG *c)
{
	static const uint8_t k32[32] = {1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
					17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};

	WrbConfigDefaults(c);
	strcpy(c->Cluster.user, "winrbd");
	WRT_CHECK_STATUS(WR_OK, wr_key_from_raw(&c->Cluster.key, WR_KEY_TYPE_AES256K, k32, sizeof(k32)));
	c->Flags |= WRB_CF_KEY_PRESENT;
	c->Cluster.mons[0].family = WR_AF_IPV4;
	c->Cluster.mons[0].port = 3300;
	c->Cluster.mons[0].ip[0] = 10;
	c->Cluster.mons[0].ip[1] = 77;
	c->Cluster.mons[0].ip[3] = 10;
	c->Cluster.n_mons = 1;
	strcpy(c->Pool, "winrbd");
	strcpy(c->Image, "wrtest-p3-a");
}

static int is_zero(const void *p, size_t n)
{
	const volatile uint8_t *b = (const volatile uint8_t *)p;
	size_t k;

	for (k = 0; k < n; k++)
		if (b[k] != 0)
			return 0;
	return 1;
}

/* ---- 1. defaults -------------------------------------------------------------------------------------------------- */

static void test_defaults(void)
{
	WRB_CONFIG c, z;

	memset(&c, 0xA5, sizeof(c));
	WrbConfigDefaults(&c);
	WRT_CHECK_U64(c.Version, WRB_CONFIG_VERSION);
	WRT_CHECK_U64(c.Flags, 0);
	WRT_CHECK_U64(c.MsgrMode, WR_MODE_STOCK);
	WRT_CHECK_U64(c.ReadOnly, 0);
	WRT_CHECK_U64(c.BlockSize, 512);
	WRT_CHECK_U64(c.MaxTransfer, 1024u * 1024u);
	WRT_CHECK_U64(c.OpenTimeoutMs, 60000);
	WRT_CHECK_U64(c.IoTimeoutMs, 45000);
	WRT_CHECK_U64(c.AttachWaitMs, 0);
	/* nothing else is set: no cluster, no key, no names, no NIC (the 0xA5 fill is gone) */
	WRT_CHECK(is_zero(&c.Cluster, sizeof(c.Cluster)));
	WRT_CHECK(is_zero(c.Pool, sizeof(c.Pool)) && is_zero(c.DataPool, sizeof(c.DataPool)));
	WRT_CHECK(is_zero(c.Image, sizeof(c.Image)) && is_zero(c.ImageId, sizeof(c.ImageId)));
	WRT_CHECK(is_zero(c.NicMac, sizeof(c.NicMac)) && is_zero(c.NicIp, sizeof(c.NicIp)));
	WRT_CHECK(is_zero(c.NicGateway, sizeof(c.NicGateway)) && is_zero(c.NicDns, sizeof(c.NicDns)));
	WRT_CHECK(c.NicFamily == 0 && c.NicPrefix == 0 && c.NicVlan == 0 && c.NicMtu == 0);

	/* the defaults alone are not a configuration: it says where to connect nothing (user, key, monitors, names) */
	WRT_CHECK_STATUS(WR_E_INVAL, WrbConfigValidate(&c));

	/* build it up one rule at a time: the last missing piece is the only one that turns the verdict */
	strcpy(c.Cluster.user, "winrbd");
	WRT_CHECK_STATUS(WR_E_INVAL, WrbConfigValidate(&c));
	fill_valid(&z);
	z.Pool[0] = '\0';
	WRT_CHECK_STATUS(WR_E_INVAL, WrbConfigValidate(&z));
	strcpy(z.Pool, "winrbd");
	z.Image[0] = '\0';
	WRT_CHECK_STATUS(WR_E_INVAL, WrbConfigValidate(&z));
	strcpy(z.Image, "img");
	WRT_CHECK_STATUS(WR_OK, WrbConfigValidate(&z));
}

/* ---- 2. Validate: one mutation per rule ---------------------------------------------------------------------------- */

typedef enum mut {
	M_NONE = 0,
	M_VERSION_0, M_VERSION_2, M_VERSION_MAX,
	M_USER_EMPTY, M_KEY_FLAG_OFF,
	M_MONS_0, M_MONS_8, M_MONS_9, M_MONS_255,
	M_POOL_EMPTY, M_POOL_SLASH, M_POOL_AT, M_POOL_SPACE, M_POOL_TAB, M_POOL_DEL, M_POOL_HIGH, M_POOL_NL, M_POOL_127, M_POOL_PUNCT,
	M_IMAGE_EMPTY, M_IMAGE_SLASH, M_IMAGE_AT, M_IMAGE_SPACE, M_IMAGE_HIGH, M_IMAGE_127, M_IMAGE_DOTS,
	M_DATAPOOL_OK, M_DATAPOOL_SLASH, M_DATAPOOL_SPACE,
	M_IMAGEID_OK, M_IMAGEID_AT, M_IMAGEID_SPACE, M_IMAGEID_HIGH,
	M_MODE_0, M_MODE_1, M_MODE_5, M_MODE_6, M_MODE_255,
	M_BS_0, M_BS_1, M_BS_256, M_BS_511, M_BS_513, M_BS_1024, M_BS_2048, M_BS_8192, M_BS_4096, M_BS_MAX,
	M_MT_0, M_MT_BELOW_MIN, M_MT_MIN, M_MT_MAX, M_MT_ABOVE_MAX, M_MT_ABOVE_MAX_4K, M_MT_NOT_MULT, M_MT_ULONG_MAX, M_MT_MIN_PLUS_512,
	M_4K_MT_MIN, M_4K_MT_MAX, M_4K_MT_MIN_PLUS_512, M_4K_MT_MAX_MINUS_512, M_4K_MT_MIN_PLUS_4K, M_4K_MT_ABOVE_MAX,
	M_TO_OPEN_0, M_TO_OPEN_1, M_TO_IO_0, M_TO_IO_1, M_TO_BOTH_MAX,
	M_AW_0, M_AW_MAX, M_AW_MAX_PLUS_1, M_AW_ULONG_MAX,
	M_RO,
	M_COUNT
} mut;

static void mutate(WRB_CONFIG *c, mut m)
{
	switch (m) {
	case M_VERSION_0: c->Version = 0; break;
	case M_VERSION_2: c->Version = WRB_CONFIG_VERSION + 1; break;
	case M_VERSION_MAX: c->Version = 0xffffffffu; break;
	case M_USER_EMPTY: c->Cluster.user[0] = '\0'; break;
	case M_KEY_FLAG_OFF: c->Flags &= ~WRB_CF_KEY_PRESENT; break;
	case M_MONS_0: c->Cluster.n_mons = 0; break;
	case M_MONS_8: c->Cluster.n_mons = 8; break;
	case M_MONS_9: c->Cluster.n_mons = 9; break;
	case M_MONS_255: c->Cluster.n_mons = 255; break;
	case M_POOL_EMPTY: c->Pool[0] = '\0'; break;
	case M_POOL_SLASH: strcpy(c->Pool, "a/b"); break;
	case M_POOL_AT: strcpy(c->Pool, "a@b"); break;
	case M_POOL_SPACE: strcpy(c->Pool, "a b"); break;
	case M_POOL_TAB: strcpy(c->Pool, "a\tb"); break;
	case M_POOL_DEL: strcpy(c->Pool, "a\x7f"); break;
	case M_POOL_HIGH: strcpy(c->Pool, "p\xc3\xa9"); break;
	case M_POOL_NL: strcpy(c->Pool, "a\nb"); break;
	case M_POOL_127: memset(c->Pool, 'p', 127); c->Pool[127] = '\0'; break;
	case M_POOL_PUNCT: strcpy(c->Pool, "p-0_1.2~!#$%^&*()+={}[]:;,<>?"); break;
	case M_IMAGE_EMPTY: c->Image[0] = '\0'; break;
	case M_IMAGE_SLASH: strcpy(c->Image, "ns/img"); break;
	case M_IMAGE_AT: strcpy(c->Image, "img@snap"); break;
	case M_IMAGE_SPACE: strcpy(c->Image, " img"); break;
	case M_IMAGE_HIGH: strcpy(c->Image, "i\x80"); break;
	case M_IMAGE_127: memset(c->Image, 'i', 127); c->Image[127] = '\0'; break;
	case M_IMAGE_DOTS: strcpy(c->Image, "..."); break;
	case M_DATAPOOL_OK: strcpy(c->DataPool, "ec-data"); break;
	case M_DATAPOOL_SLASH: strcpy(c->DataPool, "ec/data"); break;
	case M_DATAPOOL_SPACE: strcpy(c->DataPool, "ec data"); break;
	case M_IMAGEID_OK: strcpy(c->ImageId, "10a3b7e2c91f"); break;
	case M_IMAGEID_AT: strcpy(c->ImageId, "1@2"); break;
	case M_IMAGEID_SPACE: strcpy(c->ImageId, "1 2"); break;
	case M_IMAGEID_HIGH: strcpy(c->ImageId, "\xff"); break;
	case M_MODE_0: c->MsgrMode = 0; break;
	case M_MODE_1: c->MsgrMode = WR_MODE_CRC_ONLY; break;
	case M_MODE_5: c->MsgrMode = WR_MODE_STOCK; break;
	case M_MODE_6: c->MsgrMode = WR_MODE_STOCK + 1; break;
	case M_MODE_255: c->MsgrMode = 255; break;
	case M_BS_0: c->BlockSize = 0; break;
	case M_BS_1: c->BlockSize = 1; break;
	case M_BS_256: c->BlockSize = 256; break;
	case M_BS_511: c->BlockSize = 511; break;
	case M_BS_513: c->BlockSize = 513; break;
	case M_BS_1024: c->BlockSize = 1024; break;
	case M_BS_2048: c->BlockSize = 2048; break;
	case M_BS_8192: c->BlockSize = 8192; break;
	case M_BS_4096: c->BlockSize = 4096; break;
	case M_BS_MAX: c->BlockSize = 0xffffffffu; break;
	case M_MT_0: c->MaxTransfer = 0; break;
	case M_MT_BELOW_MIN: c->MaxTransfer = 64u * 1024u - 512u; break;
	case M_MT_MIN: c->MaxTransfer = 64u * 1024u; break;
	case M_MT_MAX: c->MaxTransfer = 4u * 1024u * 1024u; break;
	case M_MT_ABOVE_MAX: c->MaxTransfer = 4u * 1024u * 1024u + 512u; break;
	case M_MT_ABOVE_MAX_4K: c->MaxTransfer = 4u * 1024u * 1024u + 4096u; break;
	case M_MT_NOT_MULT: c->MaxTransfer = 64u * 1024u + 1u; break;
	case M_MT_ULONG_MAX: c->MaxTransfer = 0xffffffffu; break;
	case M_MT_MIN_PLUS_512: c->MaxTransfer = 64u * 1024u + 512u; break;
	case M_4K_MT_MIN: c->BlockSize = 4096; c->MaxTransfer = 64u * 1024u; break;
	case M_4K_MT_MAX: c->BlockSize = 4096; c->MaxTransfer = 4u * 1024u * 1024u; break;
	case M_4K_MT_MIN_PLUS_512: c->BlockSize = 4096; c->MaxTransfer = 64u * 1024u + 512u; break;
	case M_4K_MT_MAX_MINUS_512: c->BlockSize = 4096; c->MaxTransfer = 4u * 1024u * 1024u - 512u; break;
	case M_4K_MT_MIN_PLUS_4K: c->BlockSize = 4096; c->MaxTransfer = 64u * 1024u + 4096u; break;
	case M_4K_MT_ABOVE_MAX: c->BlockSize = 4096; c->MaxTransfer = 4u * 1024u * 1024u + 4096u; break;
	case M_TO_OPEN_0: c->OpenTimeoutMs = 0; break;
	case M_TO_OPEN_1: c->OpenTimeoutMs = 1; break;
	case M_TO_IO_0: c->IoTimeoutMs = 0; break;
	case M_TO_IO_1: c->IoTimeoutMs = 1; break;
	case M_TO_BOTH_MAX: c->OpenTimeoutMs = 0xffffffffu; c->IoTimeoutMs = 0xffffffffu; break;
	case M_AW_0: c->AttachWaitMs = 0; break;
	case M_AW_MAX: c->AttachWaitMs = WRB_MAX_ATTACH_WAIT_MS; break;
	case M_AW_MAX_PLUS_1: c->AttachWaitMs = WRB_MAX_ATTACH_WAIT_MS + 1u; break;
	case M_AW_ULONG_MAX: c->AttachWaitMs = 0xffffffffu; break;
	case M_RO: c->ReadOnly = 1; break;
	case M_NONE:
	case M_COUNT:
	default: break;
	}
}

static wr_status expected(mut m)
{
	switch (m) {
	case M_VERSION_0: case M_VERSION_2: case M_VERSION_MAX:
		return WR_E_ABI;
	case M_NONE:
	case M_MONS_8:
	case M_POOL_127: case M_POOL_PUNCT:
	case M_IMAGE_127: case M_IMAGE_DOTS:
	case M_DATAPOOL_OK: case M_IMAGEID_OK:
	case M_MODE_1: case M_MODE_5:
	case M_BS_4096:
	case M_MT_MIN: case M_MT_MAX: case M_MT_MIN_PLUS_512:
	case M_4K_MT_MIN: case M_4K_MT_MAX: case M_4K_MT_MIN_PLUS_4K:
	case M_TO_OPEN_1: case M_TO_IO_1: case M_TO_BOTH_MAX:
	case M_AW_0: case M_AW_MAX:
	case M_RO:
		return WR_OK;
	default:
		return WR_E_INVAL;
	}
}

static void test_validate(void)
{
	int m;

	for (m = 0; m < (int)M_COUNT; m++) {
		WRB_CONFIG c;

		fill_valid(&c);
		mutate(&c, (mut)m);
		if (WrbConfigValidate(&c) != expected((mut)m))
			fprintf(stderr, "  (mutation %d)\n", m);
		WRT_CHECK_STATUS(expected((mut)m), WrbConfigValidate(&c));
	}
	{
		WRB_CONFIG c;

		fill_valid(&c);
		WRT_CHECK_STATUS(WR_OK, WrbConfigValidate(&c));
		/* the first failing rule decides: a wrong version hides everything behind it */
		c.Version = 0;
		c.Cluster.user[0] = '\0';
		c.BlockSize = 0;
		WRT_CHECK_STATUS(WR_E_ABI, WrbConfigValidate(&c));
		/* a zero block size must be refused without a division (the modulo by BlockSize comes after the block size rule) */
		c.Version = WRB_CONFIG_VERSION;
		c.Cluster.user[0] = 'u';
		WRT_CHECK_STATUS(WR_E_INVAL, WrbConfigValidate(&c));
	}
	{
		/* all names at the same time: a bad one is bad wherever it sits */
		static const char *const bad[] = {"a/b", "a@b", "a b", "\t", "\x01", "\x7f", "\xc3\xa9", "\xff", "a\"b\n"};
		size_t i, f;

		for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
			for (f = 0; f < 4; f++) {
				WRB_CONFIG c;
				CHAR *dst;

				fill_valid(&c);
				dst = f == 0 ? c.Pool : f == 1 ? c.Image : f == 2 ? c.DataPool : c.ImageId;
				strcpy(dst, bad[i]);
				WRT_CHECK_STATUS(WR_E_INVAL, WrbConfigValidate(&c));
			}
		/* every printable ASCII character except the three that the path syntax reserves, as a single-character name */
		for (i = 0x21; i <= 0x7e; i++) {
			WRB_CONFIG c;
			const wr_status want = (i == '/' || i == '@') ? WR_E_INVAL : WR_OK;

			fill_valid(&c);
			c.Pool[0] = (CHAR)i;
			c.Pool[1] = '\0';
			if (WrbConfigValidate(&c) != want)
				fprintf(stderr, "  (character 0x%02x in a pool name)\n", (unsigned)i);
			WRT_CHECK_STATUS(want, WrbConfigValidate(&c));
		}
	}
}

/* ---- 5. wipe ------------------------------------------------------------------------------------------------------ */

static void test_wipe(void)
{
	WRB_CONFIG c;

	fill_valid(&c);
	WRT_CHECK(c.Cluster.key.len == 32 && c.Cluster.key.secret[0] == 1);
	WrbConfigWipe(&c);
	WRT_CHECK(is_zero(&c, sizeof(c))); /* the key included, and Version: a wiped struct is not a configuration */
	WRT_CHECK_STATUS(WR_E_ABI, WrbConfigValidate(&c));

	/* a half-filled one, with garbage everywhere (a loader that failed in the middle) */
	memset(&c, 0xA5, sizeof(c));
	WrbConfigWipe(&c);
	WRT_CHECK(is_zero(&c, sizeof(c)));
	/* wiping twice is harmless */
	WrbConfigWipe(&c);
	WRT_CHECK(is_zero(&c, sizeof(c)));
}

/* ---- 3. the handoff vectors --------------------------------------------------------------------------------------- */

typedef struct vinfo {
	wr_handoff_info i;
	char *str[6]; /* owned copies of the strings */
	uint8_t *key; /* owned */
	size_t key_n;
} vinfo;

static void vinfo_free(vinfo *v)
{
	size_t k;

	for (k = 0; k < 6; k++)
		free(v->str[k]);
	free(v->key);
	memset(v, 0, sizeof(*v));
}

static char *get_str(const wrt_json *j, wrt_tok obj, const char *key)
{
	char *s;
	wrt_tok t = wrt_json_get(j, obj, key);

	if (t == WRT_NONE)
		return NULL;
	s = wrt_json_strdup(j, t);
	if (s != NULL && s[0] == '\0') {
		free(s);
		return NULL;
	}
	return s;
}

static int64_t get_int(const wrt_json *j, wrt_tok obj, const char *key, int64_t dflt)
{
	int ok = 0;
	wrt_tok t = wrt_json_get(j, obj, key);
	int64_t v;

	if (t == WRT_NONE)
		return dflt;
	v = wrt_json_int(j, t, &ok);
	return ok ? v : dflt;
}

static void get_bytes(const wrt_json *j, wrt_tok obj, const char *key, uint8_t *dst, size_t want)
{
	uint8_t *b = NULL;
	size_t n = 0;

	if (wrt_json_get_hex(j, obj, key, &b, &n) != 0 || n != want) {
		WRT_CHECK(0 && "hex field of the wrong size");
		free(b);
		return;
	}
	memcpy(dst, b, n);
	free(b);
}

/* the vector's "info" object -> a wr_handoff_info (the strings and the key are owned by v) */
static int load_info(const wrt_json *j, wrt_tok t, vinfo *v)
{
	static const char *names[6] = {"entity", "pool", "rbd_namespace", "image", "image_id", "snapshot"};
	wrt_tok mons = wrt_json_get(j, t, "mons");
	size_t k, n;
	uint8_t *kb = NULL;

	memset(v, 0, sizeof(*v));
	v->i.flags = (uint32_t)get_int(j, t, "flags", 0);
	v->i.auth = (uint8_t)get_int(j, t, "auth", 0);
	v->i.msgr_mode = (uint8_t)get_int(j, t, "msgr_mode", 0);
	v->i.key_type = (uint8_t)get_int(j, t, "key_type", 0);
	v->i.nic_family = (uint8_t)get_int(j, t, "nic_family", 0);
	v->i.nic_prefix = (uint8_t)get_int(j, t, "nic_prefix", 0);
	v->i.nic_vlan = (uint16_t)get_int(j, t, "nic_vlan", 0);
	v->i.nic_mtu = (uint16_t)get_int(j, t, "nic_mtu", 0);
	get_bytes(j, t, "fsid", v->i.fsid, 16);
	get_bytes(j, t, "nic_mac", v->i.nic_mac, 6);
	get_bytes(j, t, "nic_ip", v->i.nic_ip, 16);
	get_bytes(j, t, "nic_gateway", v->i.nic_gateway, 16);
	get_bytes(j, t, "nic_dns", v->i.nic_dns, 16);
	for (k = 0; k < 6; k++)
		v->str[k] = get_str(j, t, names[k]);
	v->i.entity = v->str[0];
	v->i.pool = v->str[1];
	v->i.rbd_namespace = v->str[2];
	v->i.image = v->str[3];
	v->i.image_id = v->str[4];
	v->i.snapshot = v->str[5];

	n = mons == WRT_NONE ? 0 : wrt_json_count(j, mons);
	WRT_CHECK(n <= WR_HANDOFF_MAX_MONS);
	if (n > WR_HANDOFF_MAX_MONS)
		n = WR_HANDOFF_MAX_MONS;
	for (k = 0; k < n; k++) {
		wrt_tok m = wrt_json_at(j, mons, k);

		v->i.mons[k].family = (uint8_t)get_int(j, m, "family", 0);
		v->i.mons[k].port = (uint16_t)get_int(j, m, "port", 0);
		get_bytes(j, m, "ip", v->i.mons[k].ip, 16);
	}
	v->i.mon_count = (uint8_t)get_int(j, t, "mon_count", (int64_t)n);

	if (wrt_json_get_hex(j, t, "key", &kb, &v->key_n) != 0)
		return -1;
	v->key = kb;
	v->i.key = v->key_n != 0 ? v->key : NULL;
	v->i.key_len = (uint8_t)get_int(j, t, "key_len", (int64_t)v->key_n);
	return 0;
}

static int streq(const char *a, const char *b)
{
	if (a == NULL)
		a = "";
	if (b == NULL)
		b = "";
	return strcmp(a, b) == 0;
}

/* Every field of a mapped configuration against the vector's description (a succeeded mapping). */
static void check_mapping(const WRB_CONFIG *c, const wr_handoff_info *w, const char *name)
{
	size_t k;
	int mons_ok = 1;
	const int has_key = (w->flags & WR_HANDOFF_F_KEY) != 0;
	const unsigned long failures_before = wrt_failures;

	WRT_CHECK_U64(c->Version, WRB_CONFIG_VERSION);
	WRT_CHECK((c->Flags & WRB_CF_FROM_HANDOFF) != 0);
	WRT_CHECK_U64((c->Flags & WRB_CF_KEY_PRESENT) != 0, has_key);
	WRT_CHECK_U64((c->Flags & WRB_CF_NIC_KNOWN) != 0, w->nic_family != 0);
	WRT_CHECK_U64(c->Flags & ~(WRB_CF_FROM_HANDOFF | WRB_CF_KEY_PRESENT | WRB_CF_NIC_KNOWN), 0);

	WRT_CHECK(streq(c->Cluster.user, w->entity)); /* the entity is the user id, copied verbatim */
	WRT_CHECK(streq(c->Pool, w->pool));
	WRT_CHECK(streq(c->Image, w->image));
	WRT_CHECK(streq(c->ImageId, w->image_id));
	WRT_CHECK(c->DataPool[0] == '\0'); /* the table has no data pool */
	WRT_CHECK_U64(c->ReadOnly, (w->flags & WR_HANDOFF_F_READONLY) != 0);
	WRT_CHECK_U64(c->MsgrMode, w->msgr_mode);

	/* the defaults of the data-disk knobs stay (the table carries none of them) */
	WRT_CHECK_U64(c->BlockSize, WRB_BLOCK_512);
	WRT_CHECK_U64(c->MaxTransfer, WRB_DEFAULT_MAX_TRANSFER);
	WRT_CHECK_U64(c->OpenTimeoutMs, WRB_DEFAULT_OPEN_TIMEOUT_MS);
	WRT_CHECK_U64(c->IoTimeoutMs, WRB_DEFAULT_IO_TIMEOUT_MS);

	if (has_key) {
		WRT_CHECK_U64(c->Cluster.key.type, w->key_type);
		WRT_CHECK_U64(c->Cluster.key.len, w->key_len);
		WRT_CHECK_MEM(c->Cluster.key.secret, w->key, w->key_len);
		WRT_CHECK(is_zero(c->Cluster.key.secret + w->key_len, sizeof(c->Cluster.key.secret) - w->key_len));
	} else {
		WRT_CHECK(is_zero(&c->Cluster.key, sizeof(c->Cluster.key)));
	}

	WRT_CHECK_U64(c->Cluster.n_mons, w->mon_count);
	for (k = 0; k < w->mon_count && k < WR_MAX_MONS; k++)
		if (c->Cluster.mons[k].family != w->mons[k].family || c->Cluster.mons[k].port != w->mons[k].port ||
		    c->Cluster.mons[k].nonce != 0 || memcmp(c->Cluster.mons[k].ip, w->mons[k].ip, 16) != 0)
			mons_ok = 0;
	for (k = w->mon_count; k < WR_MAX_MONS; k++) /* unused entries stay empty */
		if (!is_zero(&c->Cluster.mons[k], sizeof(c->Cluster.mons[k])))
			mons_ok = 0;
	WRT_CHECK(mons_ok);

	WRT_CHECK_U64(c->Cluster.fsid_known, (w->flags & WR_HANDOFF_F_FSID) != 0);
	if ((w->flags & WR_HANDOFF_F_FSID) != 0)
		WRT_CHECK_MEM(c->Cluster.fsid, w->fsid, 16);
	else
		WRT_CHECK(is_zero(c->Cluster.fsid, 16));

	if (w->nic_family != 0) {
		WRT_CHECK_U64(c->NicFamily, w->nic_family);
		WRT_CHECK_U64(c->NicPrefix, w->nic_prefix);
		WRT_CHECK_U64(c->NicVlan, (w->flags & WR_HANDOFF_F_VLAN) != 0 ? w->nic_vlan : 0);
		WRT_CHECK_U64(c->NicMtu, w->nic_mtu);
		WRT_CHECK_MEM(c->NicMac, w->nic_mac, 6);
		WRT_CHECK_MEM(c->NicIp, w->nic_ip, 16);
		WRT_CHECK_MEM(c->NicGateway, w->nic_gateway, 16);
		WRT_CHECK_MEM(c->NicDns, w->nic_dns, 16);
	} else {
		WRT_CHECK(c->NicFamily == 0 && c->NicPrefix == 0 && c->NicVlan == 0 && c->NicMtu == 0);
		WRT_CHECK(is_zero(c->NicMac, 6) && is_zero(c->NicIp, 16) && is_zero(c->NicGateway, 16) && is_zero(c->NicDns, 16));
	}
	if (wrt_failures != failures_before)
		fprintf(stderr, "  (vector %s)\n", name);
}

/* The last link of the chain: a configuration that validates gets a profile (the core's own kernel profile for its mode, and exactly the
 * memory wr_client_mem_required says), one that does not gets the same refusal and an empty profile. */
static void check_profile_chain(const WRB_CONFIG *cfg, wr_status validate)
{
	WRB_PROFILE p;
	wr_config core;
	wr_mem_req req;

	memset(&p, 0xA5, sizeof(p));
	WRT_CHECK_STATUS(validate, WrbProfileBuild(cfg, &p));
	if (validate != WR_OK) {
		WRT_CHECK(is_zero(&p, sizeof(p)));
		return;
	}
	wr_config_profile_kernel(&core);
	wr_config_enable_maps(&core, WR_MAPS_KERNEL);
	wr_config_enable_osd(&core, WR_MAPS_KERNEL);
	wr_config_enable_secure(&core, WR_MAPS_KERNEL, cfg->MsgrMode);
	WRT_CHECK(memcmp(&p.Core, &core, sizeof(core)) == 0);
	WRT_CHECK_STATUS(WR_OK, wr_client_mem_required(&core, &req));
	WRT_CHECK_U64(p.CoreMem.arena, req.arena);
	WRT_CHECK_U64(p.CoreMem.bulk, req.bulk);
	WRT_CHECK(p.NonPagedTotal >= req.arena + req.bulk);
}

/* What each committed vector must do: the verdict of the mapping, then the verdict of Validate (when the mapping succeeded). A vector that
 * is not in the table fails the test: a new vector needs a decision here, not a silent pass. */
typedef struct vexpect {
	const char *name;
	wr_status from;     /* WrbConfigFromHandoff */
	wr_status validate; /* WrbConfigValidate of the mapped config (only when from == WR_OK) */
	const char *why;
} vexpect;

static const vexpect vexp[] = {
	{"typical_ipv4_nokey", WR_OK, WR_E_INVAL, "no key in the table: the mapping works, the configuration is not usable (no key)"},
	{"typical_ipv4_key_aes256k", WR_OK, WR_OK, "the plain boot configuration"},
	{"key_aes_legacy_16", WR_OK, WR_OK, "a legacy aes key of 16 bytes"},
	{"eight_ipv6_monitors", WR_E_UNSUPPORTED, WR_OK, "a snapshot name: the core opens the head only"},
	{"all_flags_key_64", WR_OK, WR_OK, "every flag, a 64-byte key, an image id"},
	{"minimal_no_auth", WR_E_UNSUPPORTED, WR_OK, "auth none: the core speaks cephx only"},
	{"utf8_names", WR_OK, WR_E_INVAL, "UTF-8 names map, then Validate refuses them (printable ASCII only, design 8.1)"},
	{"max_size_1024", WR_E_HO_FIELD, WR_OK, "a 255-byte entity does not fit the 64-byte user field"},
};

static const vexpect *find_exp(const char *name)
{
	size_t k;

	for (k = 0; k < sizeof(vexp) / sizeof(vexp[0]); k++)
		if (name != NULL && strcmp(vexp[k].name, name) == 0)
			return &vexp[k];
	return NULL;
}

static void test_vectors(void)
{
	wrt_json j;
	wrt_tok valid;
	size_t n, c, seen = 0;

	if (wrt_json_load_vec(&j, "handoff/handoff-v1.json") != 0) {
		WRT_CHECK(0 && "cannot load handoff/handoff-v1.json");
		return;
	}
	valid = wrt_json_get(&j, wrt_json_root(&j), "valid");
	n = valid == WRT_NONE ? 0 : wrt_json_count(&j, valid);
	WRT_CHECK(n == sizeof(vexp) / sizeof(vexp[0]));

	for (c = 0; c < n; c++) {
		wrt_tok e = wrt_json_at(&j, valid, c);
		char *name = wrt_json_strdup(&j, wrt_json_get(&j, e, "name"));
		const vexpect *x = find_exp(name);
		vinfo v;
		uint8_t table[WR_HANDOFF_MAX_TABLE];
		uint8_t *copy;
		size_t tn = 0;
		wr_handoff_info dec;
		WRB_CONFIG cfg;
		wr_status st;

		WRT_CHECK(name != NULL);
		if (x == NULL) {
			fprintf(stderr, "vector %s has no expectation in test_win_config.c\n", name != NULL ? name : "?");
			WRT_CHECK(0 && "unknown vector");
			free(name);
			continue;
		}
		seen++;
		WRT_CHECK(load_info(&j, wrt_json_get(&j, e, "info"), &v) == 0);

		/* the table as a boot loader would hand it over, decoded from an exact-size heap copy (ASan sees any read past it) */
		WRT_CHECK_STATUS(WR_OK, wr_handoff_encode_table(&v.i, table, sizeof(table), &tn));
		copy = (uint8_t *)malloc(tn);
		WRT_CHECK(copy != NULL);
		if (copy == NULL) {
			vinfo_free(&v);
			free(name);
			continue;
		}
		memcpy(copy, table, tn);
		memset(&dec, 0xEE, sizeof(dec));
		WRT_CHECK_STATUS(WR_OK, wr_handoff_decode_table(copy, tn, &dec));

		memset(&cfg, 0xA5, sizeof(cfg));
		st = WrbConfigFromHandoff(&dec, &cfg);
		if (st != x->from)
			fprintf(stderr, "  (vector %s: %s)\n", name, x->why);
		WRT_CHECK_STATUS(x->from, st);

		if (st == WR_OK) {
			check_mapping(&cfg, &v.i, name);
			WRT_CHECK_STATUS(x->validate, WrbConfigValidate(&cfg));
			check_profile_chain(&cfg, x->validate);

			/* the mapping copied everything it keeps: destroy the table (the strings and the key point into it) and look again */
			memset(copy, 0xFF, tn);
			memset(&dec, 0xFF, sizeof(dec));
			free(copy);
			copy = NULL;
			check_mapping(&cfg, &v.i, name);
			WRT_CHECK_STATUS(x->validate, WrbConfigValidate(&cfg));
		} else {
			/* a refused mapping leaves nothing: no key, no names, not even the version */
			WRT_CHECK(is_zero(&cfg, sizeof(cfg)));
			WRT_CHECK_STATUS(WR_E_ABI, WrbConfigValidate(&cfg));
		}
		WrbConfigWipe(&cfg);
		WRT_CHECK(is_zero(&cfg, sizeof(cfg)));
		free(copy);
		vinfo_free(&v);
		free(name);
	}
	WRT_CHECK(seen == sizeof(vexp) / sizeof(vexp[0]));
	wrt_json_free(&j);
}

/* ---- 4. FromHandoff on programmatic descriptions ------------------------------------------------------------------- */

static void base_info(wr_handoff_info *i, uint8_t key[32])
{
	size_t k;

	memset(i, 0, sizeof(*i));
	for (k = 0; k < 32; k++)
		key[k] = (uint8_t)(0x40 + k);
	i->flags = WR_HANDOFF_F_KEY;
	i->auth = WR_HANDOFF_AUTH_CEPHX;
	i->msgr_mode = WR_MODE_CRC_ONLY;
	i->key_type = WR_KEY_TYPE_AES256K;
	i->key_len = 32;
	i->key = key;
	i->mon_count = 1;
	i->mons[0].family = WR_AF_IPV4;
	i->mons[0].port = 3300;
	i->mons[0].ip[0] = 192;
	i->mons[0].ip[1] = 0;
	i->mons[0].ip[2] = 2;
	i->mons[0].ip[3] = 10;
	i->mons[0].nonce = 0xdeadbeefu; /* the table does not carry it; the mapping must not either */
	i->entity = "winrbd-boot";
	i->pool = "winrbd";
	i->image = "boot-win11";
}

static void test_from_handoff(void)
{
	wr_handoff_info i;
	uint8_t key[32];
	WRB_CONFIG c;
	char longs[300];

	/* the baseline maps and validates; the monitor nonce is dropped */
	base_info(&i, key);
	memset(&c, 0xA5, sizeof(c));
	WRT_CHECK_STATUS(WR_OK, WrbConfigFromHandoff(&i, &c));
	WRT_CHECK_STATUS(WR_OK, WrbConfigValidate(&c));
	WRT_CHECK_U64(c.Cluster.mons[0].nonce, 0);
	WRT_CHECK(c.Cluster.key.secret != key); /* a copy, not a pointer into the table */
	/* a boot disk's attach wait starts at the product default of 60 s (owner decision of 2026-12-16), a data disk's at 0 (test_defaults) */
	WRT_CHECK_U64(c.AttachWaitMs, 60000);
	WRT_CHECK_U64(c.AttachWaitMs, WRB_DEFAULT_BOOT_ATTACH_WAIT_MS);
	WrbConfigWipe(&c);

	/* unsupported by the core: refused before anything is copied, and nothing is left */
	base_info(&i, key);
	i.auth = WR_HANDOFF_AUTH_NONE;
	i.flags = 0;
	i.key_len = 0;
	i.key = NULL;
	i.key_type = 0;
	memset(&c, 0xA5, sizeof(c));
	WRT_CHECK_STATUS(WR_E_UNSUPPORTED, WrbConfigFromHandoff(&i, &c));
	WRT_CHECK(is_zero(&c, sizeof(c)));
	base_info(&i, key);
	i.auth = 7; /* an unknown scheme is not cephx either */
	memset(&c, 0xA5, sizeof(c));
	WRT_CHECK_STATUS(WR_E_UNSUPPORTED, WrbConfigFromHandoff(&i, &c));
	WRT_CHECK(is_zero(&c, sizeof(c)));
	base_info(&i, key);
	i.snapshot = "before-update";
	memset(&c, 0xA5, sizeof(c));
	WRT_CHECK_STATUS(WR_E_UNSUPPORTED, WrbConfigFromHandoff(&i, &c));
	WRT_CHECK(is_zero(&c, sizeof(c)));

	/* the entity is the user: 63 bytes fit the 64-byte field with its NUL, 64 do not */
	base_info(&i, key);
	memset(longs, 'u', sizeof(longs));
	longs[63] = '\0';
	i.entity = longs;
	WRT_CHECK_STATUS(WR_OK, WrbConfigFromHandoff(&i, &c));
	WRT_CHECK_U64(strlen(c.Cluster.user), 63);
	WrbConfigWipe(&c);
	longs[63] = 'u';
	longs[64] = '\0';
	memset(&c, 0xA5, sizeof(c));
	WRT_CHECK_STATUS(WR_E_HO_FIELD, WrbConfigFromHandoff(&i, &c));
	WRT_CHECK(is_zero(&c, sizeof(c))); /* the key had not been copied yet, and is certainly not there now */
	base_info(&i, key);
	i.entity = NULL; /* no entity: maps to an empty user; Validate refuses it */
	WRT_CHECK_STATUS(WR_OK, WrbConfigFromHandoff(&i, &c));
	WRT_CHECK_STATUS(WR_E_INVAL, WrbConfigValidate(&c));
	WrbConfigWipe(&c);

	/* names: 127 bytes fit a 128-byte field, 128 do not; the key was copied by then and must be wiped again */
	{
		const char *what[4] = {"pool", "image", "image_id", "entity"};
		size_t w;

		for (w = 0; w < 3; w++) {
			const size_t cap = w == 2 ? 64 : 128;

			base_info(&i, key);
			memset(longs, 'n', sizeof(longs));
			longs[cap - 1] = '\0'; /* cap - 1 bytes: the longest that fits */
			if (w == 0)
				i.pool = longs;
			else if (w == 1)
				i.image = longs;
			else
				i.image_id = longs;
			memset(&c, 0xA5, sizeof(c));
			if (WrbConfigFromHandoff(&i, &c) != WR_OK)
				fprintf(stderr, "  (longest %s)\n", what[w]);
			WRT_CHECK_STATUS(WR_OK, WrbConfigFromHandoff(&i, &c));
			WrbConfigWipe(&c);

			longs[cap - 1] = 'n';
			longs[cap] = '\0'; /* cap bytes: one too long */
			memset(&c, 0xA5, sizeof(c));
			WRT_CHECK_STATUS(WR_E_HO_FIELD, WrbConfigFromHandoff(&i, &c));
			if (!is_zero(&c, sizeof(c)))
				fprintf(stderr, "  (too long %s left something behind)\n", what[w]);
			WRT_CHECK(is_zero(&c, sizeof(c)));
		}
	}

	/* the key: whatever the core refuses is refused here with the core's status, and leaves nothing */
	{
		static const struct {
			uint8_t type, len;
			int null_key;
		} bad[] = {
			{0, 32, 0}, {3, 32, 0}, {255, 32, 0},        /* an unknown type */
			{WR_KEY_TYPE_AES, 15, 0}, {WR_KEY_TYPE_AES256K, 31, 0}, /* too short */
			{WR_KEY_TYPE_AES256K, 0, 0}, {WR_KEY_TYPE_AES, 0, 0},
			{WR_KEY_TYPE_AES256K, 65, 0}, {WR_KEY_TYPE_AES256K, 255, 0}, /* too long (the buffer holds 32: the core must not read 65) */
			{WR_KEY_TYPE_AES256K, 32, 1},                   /* a key flag and no key bytes */
		};
		size_t b;

		for (b = 0; b < sizeof(bad) / sizeof(bad[0]); b++) {
			uint8_t exact[32];

			base_info(&i, key);
			memcpy(exact, key, sizeof(exact));
			i.key_type = bad[b].type;
			i.key_len = bad[b].len;
			i.key = bad[b].null_key ? NULL : exact;
			/* the buffer is exactly 32 bytes: a length beyond it is only safe because the core refuses before it reads (ASan checks) */
			memset(&c, 0xA5, sizeof(c));
			if (WrbConfigFromHandoff(&i, &c) == WR_OK)
				fprintf(stderr, "  (bad key case %zu was accepted)\n", b);
			WRT_CHECK(WrbConfigFromHandoff(&i, &c) != WR_OK);
			WRT_CHECK(is_zero(&c, sizeof(c)));
		}
		/* the minimum sizes are accepted: aes 16, aes256k 32, and the largest 64 */
		base_info(&i, key);
		i.key_type = WR_KEY_TYPE_AES;
		i.key_len = 16;
		WRT_CHECK_STATUS(WR_OK, WrbConfigFromHandoff(&i, &c));
		WRT_CHECK_U64(c.Cluster.key.len, 16);
		WrbConfigWipe(&c);
		{
			uint8_t k64[64];

			memset(k64, 0x5c, sizeof(k64));
			base_info(&i, key);
			i.key = k64;
			i.key_len = 64;
			WRT_CHECK_STATUS(WR_OK, WrbConfigFromHandoff(&i, &c));
			WRT_CHECK_U64(c.Cluster.key.len, 64);
			WrbConfigWipe(&c);
		}
		/* no key flag: no key is copied even if the description holds bytes (the codec never produces that, a caller might) */
		base_info(&i, key);
		i.flags &= ~WR_HANDOFF_F_KEY;
		WRT_CHECK_STATUS(WR_OK, WrbConfigFromHandoff(&i, &c));
		WRT_CHECK((c.Flags & WRB_CF_KEY_PRESENT) == 0);
		WRT_CHECK(is_zero(&c.Cluster.key, sizeof(c.Cluster.key)));
		WRT_CHECK_STATUS(WR_E_INVAL, WrbConfigValidate(&c));
		WrbConfigWipe(&c);
	}

	/* monitors: 0 and 9 are refused after the key was copied (it must be wiped), 1 and 8 are fine */
	{
		unsigned cnt;

		for (cnt = 0; cnt <= 10; cnt++) {
			const int ok = cnt >= 1 && cnt <= WR_MAX_MONS;
			unsigned k;

			base_info(&i, key);
			for (k = 0; k < WR_HANDOFF_MAX_MONS; k++)
				i.mons[k] = i.mons[0];
			i.mon_count = (uint8_t)cnt;
			memset(&c, 0xA5, sizeof(c));
			WRT_CHECK_STATUS(ok ? WR_OK : WR_E_HO_FIELD, WrbConfigFromHandoff(&i, &c));
			if (ok) {
				WRT_CHECK_U64(c.Cluster.n_mons, cnt);
				WrbConfigWipe(&c);
			} else {
				WRT_CHECK(is_zero(&c, sizeof(c)));
			}
		}
	}

	/* the NIC block: only with a family; the VLAN only with its flag */
	base_info(&i, key);
	i.nic_family = 4;
	i.nic_prefix = 24;
	i.nic_mtu = 9000;
	i.nic_vlan = 77;
	i.nic_ip[0] = 192;
	i.nic_mac[5] = 0x56;
	WRT_CHECK_STATUS(WR_OK, WrbConfigFromHandoff(&i, &c));
	WRT_CHECK((c.Flags & WRB_CF_NIC_KNOWN) != 0);
	WRT_CHECK_U64(c.NicVlan, 0); /* no F_VLAN: the number is not a VLAN id */
	WRT_CHECK_U64(c.NicMtu, 9000);
	WrbConfigWipe(&c);
	i.flags |= WR_HANDOFF_F_VLAN;
	WRT_CHECK_STATUS(WR_OK, WrbConfigFromHandoff(&i, &c));
	WRT_CHECK_U64(c.NicVlan, 77);
	WrbConfigWipe(&c);
	i.nic_family = 0; /* unknown NIC: the rest of the block is ignored, whatever it holds */
	WRT_CHECK_STATUS(WR_OK, WrbConfigFromHandoff(&i, &c));
	WRT_CHECK((c.Flags & WRB_CF_NIC_KNOWN) == 0);
	WRT_CHECK(c.NicMtu == 0 && c.NicVlan == 0 && c.NicIp[0] == 0 && c.NicMac[5] == 0);
	WrbConfigWipe(&c);

	/* modes: the mapping copies, Validate decides (0 and 6 and up are not modes; the table's 1 .. 4 and the stock 5 are) */
	{
		unsigned m;

		for (m = 0; m <= 8; m++) {
			base_info(&i, key);
			i.msgr_mode = (uint8_t)m;
			WRT_CHECK_STATUS(WR_OK, WrbConfigFromHandoff(&i, &c));
			WRT_CHECK_U64(c.MsgrMode, m);
			WRT_CHECK_STATUS(m >= 1 && m <= 5 ? WR_OK : WR_E_INVAL, WrbConfigValidate(&c));
			WrbConfigWipe(&c);
		}
	}

	/* read-only comes from the flag only */
	base_info(&i, key);
	i.flags |= WR_HANDOFF_F_READONLY;
	WRT_CHECK_STATUS(WR_OK, WrbConfigFromHandoff(&i, &c));
	WRT_CHECK_U64(c.ReadOnly, 1);
	WrbConfigWipe(&c);

	/* the same description twice gives the same configuration (pure: no state, nothing taken from the previous call) */
	{
		WRB_CONFIG c2;

		base_info(&i, key);
		i.nic_family = 6;
		i.nic_prefix = 64;
		memset(&c, 0x11, sizeof(c));
		memset(&c2, 0x22, sizeof(c2));
		WRT_CHECK_STATUS(WR_OK, WrbConfigFromHandoff(&i, &c));
		WRT_CHECK_STATUS(WR_OK, WrbConfigFromHandoff(&i, &c2));
		WRT_CHECK_MEM(&c, &c2, sizeof(c));
		WrbConfigWipe(&c);
		WrbConfigWipe(&c2);
	}
}

int main(void)
{
	/* The configuration code is pure and logs nothing; if it ever starts to, none of what identifies the cluster or the key may be in it. */
	win_kshim_reset();
	win_kshim_watch("winrbd-boot");
	win_kshim_watch("boot-win11");
	win_kshim_watch("wrtest-p3-a");
	win_kshim_watch("404142434445"); /* the key of base_info() in hex */
	test_defaults();
	test_validate();
	test_wipe();
	test_vectors();
	test_from_handoff();
	WRT_CHECK_U64(win_kshim_state_get()->dbg_prints, 0);
	WRT_CHECK_U64(win_kshim_state_get()->watch_hits, 0);
	WRT_CHECK_U64(win_kshim_state_get()->bytes_live, 0); /* nothing is allocated either */
	return wrt_finish();
}
