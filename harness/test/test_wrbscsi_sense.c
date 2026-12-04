/* SPDX-License-Identifier: MIT */
/*
 * test_wrbscsi_sense - the status table of docs/design/windows-driver.md section 10 (WrbMapStatus): one check per row (read and write
 * variants, INFORMATION and its 32-bit limit), every status of wr_err.h's list (so that a status added to the core without a row here is
 * seen: it must land in the default arm, or the test says which one it is), the default arm for numbers the core never defined (zero with
 * a flag cannot exist, positive numbers, large negative numbers), and that WR_OK is the only success.
 */
#include "wrbscsi_rig.h"

static WRB_STATUS_MAP map(wr_status st, int is_write, uint64_t lba)
{
	WRB_STATUS_MAP m;

	memset(&m, 0xA5, sizeof(m));
	WrbMapStatus(st, is_write, lba, &m);
	return m;
}

static int chk(const WRB_STATUS_MAP *m, uint32_t cls, uint8_t key, uint8_t asc, uint8_t ascq)
{
	return m->cls == cls && m->key == key && m->asc == asc && m->ascq == ascq;
}

static void test_rows(void)
{
	WRB_STATUS_MAP m;

	m = map(WR_OK, 0, 5);
	WRT_CHECK(chk(&m, WRB_MAPC_SUCCESS, 0, 0, 0) && !m.info_valid && m.info == 0);

	m = map(WR_E_RANGE, 0, 77);
	WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 5, 0x21, 0) && m.info_valid && m.info == 77);

	m = map(WR_E_RBD_READONLY, 1, 77);
	WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 7, 0x27, 0x00) && !m.info_valid);

	m = map(WR_E_CANCELLED, 0, 0);
	WRT_CHECK(m.cls == WRB_MAPC_ABORTED && !m.info_valid);

	m = map(WR_E_TIMEOUT, 1, 3);
	WRT_CHECK(m.cls == WRB_MAPC_TIMEOUT && !m.info_valid);
	m = map(WR_E_OSD_MAP_STALE, 0, 3);
	WRT_CHECK(m.cls == WRB_MAPC_TIMEOUT);

	m = map(WR_E_NET_CONNECT, 0, 3);
	WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 2, 0x08, 0x00) && !m.info_valid);
	m = map(WR_E_NET_CLOSED, 1, 3);
	WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 2, 0x08, 0x00));
	m = map(WR_E_MON_UNREACHABLE, 0, 3);
	WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 2, 0x08, 0x00));
	m = map(WR_E_M2_BANNER, 0, 3); /* both ends of the msgr2 block */
	WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 2, 0x08, 0x00));
	m = map(WR_E_M2_SEC_TAG, 0, 3);
	WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 2, 0x08, 0x00));
	m = map(WR_E_M2_HANDSHAKE_TIMEOUT, 1, 3);
	WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 2, 0x08, 0x00));

	m = map(WR_E_OSD_NOSPC, 1, 3);
	WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 7, 0x27, 0x07) && !m.info_valid);

	{
		static const wr_status medium[] = {WR_E_OSD_IO, WR_E_OSD_ERRNO, WR_E_OSD_PROTO, WR_E_OSD_NOENT, WR_E_CRYPTO_MAC};
		size_t i;

		for (i = 0; i < sizeof(medium) / sizeof(medium[0]); i++) {
			m = map(medium[i], 0, 1234);
			WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 3, 0x11, 0x00) && m.info_valid && m.info == 1234); /* read: unrecovered read error */
			m = map(medium[i], 1, 1234);
			WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 3, 0x0C, 0x00) && m.info_valid && m.info == 1234); /* write error */
		}
	}
	/* INFORMATION holds 32 bits: the largest LBA that fits is reported, the next is not */
	m = map(WR_E_OSD_IO, 0, 0xFFFFFFFFull);
	WRT_CHECK(m.info_valid && m.info == 0xFFFFFFFFu);
	m = map(WR_E_OSD_IO, 0, 0x100000000ull);
	WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 3, 0x11, 0) && !m.info_valid && m.info == 0);
	m = map(WR_E_RANGE, 0, 0x100000000ull);
	WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 5, 0x21, 0) && !m.info_valid);

	{
		static const wr_status manual[] = {WR_E_AUTH_DENIED, WR_E_AUTH_DECRYPT, WR_E_AUTH_PROTO, WR_E_AUTH_GID0, WR_E_AUTH_TICKET_TOOBIG,
						   WR_E_AUTH_TICKET_EXPIRED, WR_E_AUTH_KEY_TYPE, WR_E_AUTH_RESULT, WR_E_OSD_PERM, WR_E_OSD_BLOCKLISTED,
						   WR_E_RBD_NOT_FOUND, WR_E_RBD_BAD_ID, WR_E_RBD_FEATURES, WR_E_RBD_STRIPING, WR_E_RBD_PARENT,
						   WR_E_RBD_DATA_POOL, WR_E_RBD_SNAPC, WR_E_RBD_FLAGS, WR_E_RBD_LOCKED, WR_E_RBD_PROTO, WR_E_RBD_ORDER,
						   WR_E_RBD_CLOSED};
		size_t i;

		for (i = 0; i < sizeof(manual) / sizeof(manual[0]); i++) {
			m = map(manual[i], 1, 9);
			WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 2, 0x04, 0x03) && !m.info_valid); /* NOT READY, manual intervention required */
		}
	}
}

static void test_default_arm(void)
{
	static const wr_status others[] = {WR_E_INVAL, WR_E_STATE, WR_E_BUSY, WR_E_TOOBIG, WR_E_TRUNCATED, WR_E_BUDGET, WR_E_UNSUPPORTED,
					   WR_E_ABI, WR_E_OVERFLOW, WR_E_ENCODING, WR_E_HOST_RANDOM, WR_E_CRYPTO_KEY, WR_E_CRYPTO_LEN,
					   WR_E_MON_MAP_VERSION, WR_E_MAP_NONE, WR_E_POOL_NOT_FOUND, WR_E_CRUSH_ENCODING, WR_E_PLACE_UNMAPPABLE,
					   WR_E_OSD_VERSION, WR_E_OSD_REDIRECT, WR_E_HO_SIGNATURE, WR_E_HO_LAYOUT};
	WRB_STATUS_MAP m;
	size_t i;

	/* statuses the table does not list: HARDWARE ERROR, INTERNAL TARGET FAILURE (WR_E_BUSY never reaches a request: submit refuses it) */
	for (i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
		m = map(others[i], 0, 5);
		WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 4, 0x44, 0x00) && !m.info_valid);
	}
	/* numbers that were never a status: positive, huge, just outside the blocks */
	{
		static const wr_status never[] = {1, 2, 255, 65536, 0x7FFFFFFF, -1000, -100000, (wr_status)0x80000000, -0x7FFFFFFF, -63, -39, -88,
						  -79, -233, -219};
		for (i = 0; i < sizeof(never) / sizeof(never[0]); i++) {
			m = map(never[i], 1, 5);
			WRT_CHECK(chk(&m, WRB_MAPC_CHECK, 4, 0x44, 0x00) && !m.info_valid);
		}
	}
}

/* Every status of the core's list: the class the table gives it, spelled out here a second time, independently of the code. */
static uint32_t expect_class(wr_status st)
{
	int c = -st;

	if (st == 0)
		return WRB_MAPC_SUCCESS;
	if (c == 8)
		return WRB_MAPC_ABORTED;
	if (c == 9 || c == 209)
		return WRB_MAPC_TIMEOUT;
	return WRB_MAPC_CHECK;
}

static void expect_sense(wr_status st, int is_write, uint8_t *key, uint8_t *asc, uint8_t *ascq)
{
	int c = -st;

	*ascq = 0;
	if (c == 13) { /* WR_E_RANGE */
		*key = 5;
		*asc = 0x21;
	} else if (c == 231) { /* read-only image */
		*key = 7;
		*asc = 0x27;
	} else if (c == 24 || c == 25 || c == 102 || (c >= 40 && c <= 62)) {
		*key = 2;
		*asc = 0x08;
	} else if (c == 205) {
		*key = 7;
		*asc = 0x27;
		*ascq = 0x07;
	} else if (c == 204 || c == 208 || c == 200 || c == 207 || c == 22) {
		*key = 3;
		*asc = is_write ? 0x0C : 0x11;
	} else if ((c >= 80 && c <= 87) || c == 203 || c == 206 || (c >= 220 && c <= 232)) {
		*key = 2;
		*asc = 0x04;
		*ascq = 0x03;
	} else {
		*key = 4;
		*asc = 0x44;
	}
}

static void test_every_status(void)
{
	static const struct {
		wr_status st;
		const char *name;
	} all[] = {
#define WRX(name, code, text) {name, #name},
		WR_STATUS_LIST(WRX)
#undef WRX
	};
	size_t i;
	int w;

	WRT_CHECK(sizeof(all) / sizeof(all[0]) > 100);
	for (i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
		for (w = 0; w < 2; w++) {
			WRB_STATUS_MAP m = map(all[i].st, w, 42);
			uint8_t key, asc, ascq;

			if (m.cls != expect_class(all[i].st)) {
				fprintf(stderr, "%s: class %u, want %u\n", all[i].name, m.cls, expect_class(all[i].st));
				WRT_CHECK(0);
				continue;
			}
			if (m.cls == WRB_MAPC_CHECK) {
				expect_sense(all[i].st, w, &key, &asc, &ascq);
				if (m.key != key || m.asc != asc || m.ascq != ascq) {
					fprintf(stderr, "%s (write=%d): sense %02x/%02x/%02x, want %02x/%02x/%02x\n", all[i].name, w, m.key, m.asc, m.ascq,
						key, asc, ascq);
					WRT_CHECK(0);
				}
			}
			WRT_CHECK(m.cls != WRB_MAPC_SUCCESS); /* every listed code is a failure: WR_OK is not in the list */
		}
	}
}

/* The whole neighbourhood of zero: only zero is a success. */
static void test_only_zero_succeeds(void)
{
	int32_t st;

	for (st = -3000; st <= 3000; st++) {
		WRB_STATUS_MAP m = map(st, 0, 1);

		WRT_CHECK((m.cls == WRB_MAPC_SUCCESS) == (st == 0));
		WRT_CHECK(m.cls <= WRB_MAPC_TIMEOUT);
	}
}

/* What the log says about a failed open (WrbStatusAuthClass, design 10): the credentials of the cluster, the offered mode, or nothing about authentication. */
static void test_auth_class(void)
{
	int32_t st;

	/* every cephx status, which includes the refusal of an AUTH_BAD_METHOD with -EACCES (WR_E_AUTH_DENIED since O11) */
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_AUTH_DENIED), WRB_AUTH_CREDENTIALS);
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_AUTH_DECRYPT), WRB_AUTH_CREDENTIALS);
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_AUTH_PROTO), WRB_AUTH_CREDENTIALS);
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_AUTH_GID0), WRB_AUTH_CREDENTIALS);
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_AUTH_TICKET_TOOBIG), WRB_AUTH_CREDENTIALS);
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_AUTH_TICKET_EXPIRED), WRB_AUTH_CREDENTIALS);
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_AUTH_KEY_TYPE), WRB_AUTH_CREDENTIALS);
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_AUTH_RESULT), WRB_AUTH_CREDENTIALS);
	/* the server's own signature that did not verify: a wrong key seen from the other side, but also what an impostor looks like: its own sentence */
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_M2_SIGNATURE), WRB_AUTH_SERVER_PROOF);
	/* a refused method or mode is not a wrong key */
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_M2_BAD_METHOD), WRB_AUTH_MODE);
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_M2_MODE), WRB_AUTH_MODE);
	/* everything else says nothing about authentication: success, the network, the monitor, the image, a number nobody defined */
	WRT_CHECK_U64(WrbStatusAuthClass(WR_OK), WRB_AUTH_NONE);
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_NET_CONNECT), WRB_AUTH_NONE);
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_MON_UNREACHABLE), WRB_AUTH_NONE);
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_POOL_NOT_FOUND), WRB_AUTH_NONE);
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_RBD_NOT_FOUND), WRB_AUTH_NONE);
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_OSD_PERM), WRB_AUTH_NONE); /* an OSD that refuses an operation: the session was authenticated */
	WRT_CHECK_U64(WrbStatusAuthClass(WR_E_M2_FRAME_CRC), WRB_AUTH_NONE);
	/* only the cephx block, the signature and the two mode statuses: nothing else in a wide sweep */
	for (st = -3000; st <= 3000; st++) {
		int want = WRB_AUTH_NONE;

		if (st <= -80 && st >= -87) {
			want = WRB_AUTH_CREDENTIALS;
		} else if (st == WR_E_M2_SIGNATURE) {
			want = WRB_AUTH_SERVER_PROOF;
		} else if (st == WR_E_M2_BAD_METHOD || st == WR_E_M2_MODE) {
			want = WRB_AUTH_MODE;
		}
		WRT_CHECK_U64(WrbStatusAuthClass(st), want);
	}
}

int main(void)
{
	test_auth_class();
	test_rows();
	test_default_arm();
	test_every_status();
	test_only_zero_succeeds();
	return wrt_finish();
}
