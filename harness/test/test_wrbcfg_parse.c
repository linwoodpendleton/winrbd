/* SPDX-License-Identifier: MIT */
/*
 * test_wrbcfg_parse - the pure half of the Windows driver's registry loader (windows/driver/src/wrb_config_parse.c).
 *
 * The file under test is included, not linked: it has no kernel call, and the test then sees exactly the code the driver builds.
 * (This file is MIT like the rest of the harness; it #includes the LGPL-2.1-or-later driver file it covers, so the test program is a
 * combined work built for testing only: see LICENSE.) What is checked, against the table of
 * docs/design/windows-driver.md section 8.2: the value names; every name field (printable ASCII, no space, '/' or '@', "client."
 * stripped from the user, empty = not set, exact length limits); the monitor list (literal addresses only, v1-only and host names
 * refused, control characters refused); the key (base64, keyring text, CRLF, whitespace, bad base64, empty, too long, and that every
 * scratch buffer is zero afterwards); every DWORD field at and around its limits, and the "top byte 0xFF" rule that makes a short
 * or oversized REG_DWORD unable to look like a number; non-ASCII, embedded NUL and surrogate halves; and that no reason ever
 * contains a character of the value that was refused (a distinctive marker is fed through every failing path).
 * Every input is an exact-size heap copy so the sanitizers see a read past the end.
 */
#include "wrt.h"

#include <stdlib.h>
#include <string.h>

#include "../../windows/driver/src/wrb_config_parse.c"

#define KEY_B64 "AQAA8VNlAAAAABAAAAECAwQFBgcICQoLDA0ODw=="
#define MARKER "ZQXSECRETMARKERQXZ"

/* ---- helpers --------------------------------------------------------------------------------- */

/* An exact-size UTF-16 heap copy of an ASCII string, plus `nuls` trailing NUL units. */
static uint16_t *wide_n(const char *s, size_t n, size_t nuls, size_t *units)
{
	uint16_t *w = (uint16_t *)malloc((n + nuls + 1u) * sizeof(uint16_t)); /* +1: never malloc(0) */
	size_t i;

	if (w == NULL)
		exit(2);
	for (i = 0; i < n; i++)
		w[i] = (uint16_t)(unsigned char)s[i];
	for (i = 0; i < nuls; i++)
		w[n + i] = 0;
	*units = n + nuls;
	return w;
}

static int has_marker(const char *why)
{
	return why != NULL && strstr(why, MARKER) != NULL;
}

static int all_zero(const void *p, size_t n)
{
	const unsigned char *b = (const unsigned char *)p;
	size_t i;

	for (i = 0; i < n; i++)
		if (b[i] != 0)
			return 0;
	return 1;
}

/* WrbCpName on an ASCII string; returns the reason (NULL = accepted). */
static const char *name_ascii(WRB_CP_ID id, const char *s, size_t nuls, char *dst, size_t cap, int *present)
{
	size_t n;
	uint16_t *w = wide_n(s, strlen(s), nuls, &n);
	const char *why = WrbCpName(id, w, n, dst, cap, present);

	free(w);
	return why;
}

/* ---- the table ------------------------------------------------------------------------------- */

static void test_table(void)
{
	static const char *const names[WRB_CPF_COUNT] = { "Enable",   "Monitors",    "User",    "Pool",         "Image",
							  "ImageId",  "DataPool",    "ReadOnly", "MsgrMode",    "BlockSize",
							  "MaxTransfer", "OpenTimeoutMs", "IoTimeoutMs", "Key", "AttachWaitMs" };
	int i, j;

	WRT_CHECK(WrbCpField(WRB_CPF_COUNT) == NULL);
	WRT_CHECK(WrbCpField((WRB_CP_ID)-1) == NULL);
	for (i = 0; i < (int)WRB_CPF_COUNT; i++) {
		const WRB_CP_FIELD *f = WrbCpField((WRB_CP_ID)i);

		WRT_CHECK(f != NULL);
		if (f == NULL)
			continue;
		WRT_CHECK(strcmp(f->Name, names[i]) == 0); /* the design's table, value by value */
		WRT_CHECK(f->WhyMissing != NULL && f->WhyType != NULL && f->WhyBad != NULL);
		if (f->Kind == WRB_CPK_TEXT) {
			WRT_CHECK(f->WhyLong != NULL && f->WhyChars != NULL);
			WRT_CHECK(f->MaxChars >= 1 && f->MaxChars <= WRB_CP_TEXT_MAX_CHARS);
		} else {
			WRT_CHECK(f->Kind == WRB_CPK_DWORD);
		}
		for (j = i + 1; j < (int)WRB_CPF_COUNT; j++)
			WRT_CHECK(strcmp(f->Name, WrbCpField((WRB_CP_ID)j)->Name) != 0);
	}
	/* which values are text and which are numbers (the type check of the loader depends on it) */
	WRT_CHECK(WrbCpField(WRB_CPF_ENABLE)->Kind == WRB_CPK_DWORD);
	WRT_CHECK(WrbCpField(WRB_CPF_MONITORS)->Kind == WRB_CPK_TEXT);
	WRT_CHECK(WrbCpField(WRB_CPF_KEY)->Kind == WRB_CPK_TEXT);
	WRT_CHECK(WrbCpField(WRB_CPF_READ_ONLY)->Kind == WRB_CPK_DWORD);
	WRT_CHECK(WrbCpField(WRB_CPF_IO_TIMEOUT)->Kind == WRB_CPK_DWORD);
	/* the preset the loader relies on: -4 as a LONG, top byte 0xFF */
	WRT_CHECK(WRB_CP_DWORD_PRESET == 0xFFFFFFFCu);
	/* the longest name that ever gets widened fits the loader's name buffer (24 units with the NUL) */
	for (i = 0; i < (int)WRB_CPF_COUNT; i++)
		WRT_CHECK(strlen(WrbCpField((WRB_CP_ID)i)->Name) < 24u);
}

/* ---- names ------------------------------------------------------------------------------------ */

static void test_names(void)
{
	char dst[128];
	char user[WR_ENTITY_MAX];
	char id[64];
	int present;
	char big[300];

	/* plain good values, with and without terminating NULs (a REG_SZ has one; a value stored without it must work too) */
	memset(dst, 'x', sizeof(dst));
	WRT_CHECK(name_ascii(WRB_CPF_POOL, "rbd", 0, dst, sizeof(dst), &present) == NULL);
	WRT_CHECK(present == 1 && strcmp(dst, "rbd") == 0);
	WRT_CHECK(name_ascii(WRB_CPF_POOL, "rbd", 1, dst, sizeof(dst), &present) == NULL);
	WRT_CHECK(present == 1 && strcmp(dst, "rbd") == 0);
	WRT_CHECK(name_ascii(WRB_CPF_POOL, "rbd", 5, dst, sizeof(dst), &present) == NULL); /* several trailing NULs */
	WRT_CHECK(present == 1 && strcmp(dst, "rbd") == 0);
	WRT_CHECK(name_ascii(WRB_CPF_IMAGE, "win-boot_01.v2", 1, dst, sizeof(dst), &present) == NULL);
	WRT_CHECK(present == 1 && strcmp(dst, "win-boot_01.v2") == 0);

	/* empty (or only NULs) = not set, destination untouched */
	memset(dst, 'x', sizeof(dst));
	WRT_CHECK(name_ascii(WRB_CPF_POOL, "", 0, dst, sizeof(dst), &present) == NULL);
	WRT_CHECK(present == 0 && dst[0] == 'x');
	WRT_CHECK(name_ascii(WRB_CPF_POOL, "", 1, dst, sizeof(dst), &present) == NULL);
	WRT_CHECK(present == 0 && dst[0] == 'x');
	WRT_CHECK(WrbCpName(WRB_CPF_POOL, NULL, 0, dst, sizeof(dst), &present) == NULL && present == 0);

	/* the user: "client." is stripped; "client." alone, or twice, is not an id */
	WRT_CHECK(name_ascii(WRB_CPF_USER, "winrbd", 1, user, sizeof(user), &present) == NULL);
	WRT_CHECK(present == 1 && strcmp(user, "winrbd") == 0);
	WRT_CHECK(name_ascii(WRB_CPF_USER, "client.winrbd", 1, user, sizeof(user), &present) == NULL);
	WRT_CHECK(present == 1 && strcmp(user, "winrbd") == 0);
	WRT_CHECK(name_ascii(WRB_CPF_USER, "client.", 1, user, sizeof(user), &present) == WrbCpField(WRB_CPF_USER)->WhyBad); /* nothing left */
	WRT_CHECK(present == 0);
	WRT_CHECK(name_ascii(WRB_CPF_USER, "client.client.", 1, user, sizeof(user), &present) == NULL && strcmp(user, "client.") == 0); /* one prefix only */
	WRT_CHECK(name_ascii(WRB_CPF_USER, "Client.winrbd", 1, user, sizeof(user), &present) == NULL); /* case: not the prefix */
	WRT_CHECK(present == 1 && strcmp(user, "Client.winrbd") == 0);
	/* a user of exactly WR_ENTITY_MAX-1 characters fits (with or without the prefix), one more does not */
	memset(big, 'u', 63);
	big[63] = '\0';
	WRT_CHECK(name_ascii(WRB_CPF_USER, big, 1, user, sizeof(user), &present) == NULL && present == 1 && strlen(user) == 63u);
	memmove(big + 7, big, 64);
	memcpy(big, "client.", 7);
	WRT_CHECK(name_ascii(WRB_CPF_USER, big, 1, user, sizeof(user), &present) == NULL && present == 1 && strlen(user) == 63u);
	memset(big, 'u', 64);
	big[64] = '\0';
	WRT_CHECK(name_ascii(WRB_CPF_USER, big, 1, user, sizeof(user), &present) == WrbCpField(WRB_CPF_USER)->WhyLong);

	/* limits of the other names: 127 characters fit a 128-byte field, 128 do not */
	memset(big, 'p', 127);
	big[127] = '\0';
	WRT_CHECK(name_ascii(WRB_CPF_POOL, big, 1, dst, sizeof(dst), &present) == NULL && present == 1 && strlen(dst) == 127u);
	memset(big, 'p', 128);
	big[128] = '\0';
	WRT_CHECK(name_ascii(WRB_CPF_POOL, big, 1, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyLong);
	memset(big, 'p', 300);
	big[299] = '\0';
	WRT_CHECK(name_ascii(WRB_CPF_IMAGE, big, 0, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_IMAGE)->WhyLong);
	/* ImageId: a 64-byte destination holds 63 characters */
	memset(big, 'i', 63);
	big[63] = '\0';
	WRT_CHECK(name_ascii(WRB_CPF_IMAGE_ID, big, 1, id, sizeof(id), &present) == NULL && present == 1 && strlen(id) == 63u);
	memset(big, 'i', 64);
	big[64] = '\0';
	WRT_CHECK(name_ascii(WRB_CPF_IMAGE_ID, big, 1, id, sizeof(id), &present) == WrbCpField(WRB_CPF_IMAGE_ID)->WhyLong);
	/* a destination smaller than the text: refused by the destination, never written past */
	{
		char small[4];

		WRT_CHECK(name_ascii(WRB_CPF_POOL, "rbd", 1, small, sizeof(small), &present) == NULL && strcmp(small, "rbd") == 0);
		WRT_CHECK(name_ascii(WRB_CPF_POOL, "rbd1", 1, small, sizeof(small), &present) == WrbCpField(WRB_CPF_POOL)->WhyLong);
		WRT_CHECK(name_ascii(WRB_CPF_POOL, "rbd", 1, small, 0, &present) == WrbCpField(WRB_CPF_POOL)->WhyLong);
	}

	/* syntax: space, '/', '@' (the pool/image@snapshot separators), control characters, DEL */
	WRT_CHECK(name_ascii(WRB_CPF_POOL, "my pool", 1, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyBad);
	WRT_CHECK(name_ascii(WRB_CPF_POOL, "a/b", 1, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyBad);
	WRT_CHECK(name_ascii(WRB_CPF_IMAGE, "disk@snap", 1, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_IMAGE)->WhyBad);
	WRT_CHECK(name_ascii(WRB_CPF_IMAGE, "@snap", 1, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_IMAGE)->WhyBad);
	WRT_CHECK(name_ascii(WRB_CPF_USER, "client.a b", 1, user, sizeof(user), &present) == WrbCpField(WRB_CPF_USER)->WhyBad);
	WRT_CHECK(name_ascii(WRB_CPF_POOL, "a\tb", 1, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyChars);
	WRT_CHECK(name_ascii(WRB_CPF_POOL, "a\nb", 1, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyChars);
	WRT_CHECK(name_ascii(WRB_CPF_POOL, "a\x7f", 1, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyChars);
	WRT_CHECK(name_ascii(WRB_CPF_POOL, "a\x01", 0, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyChars);
	WRT_CHECK(name_ascii(WRB_CPF_POOL, " leading", 1, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyBad);
	WRT_CHECK(name_ascii(WRB_CPF_POOL, "trailing ", 1, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyBad);

	/* non-ASCII: a Latin-1 letter, a CJK character, a surrogate half, the byte-order mark, a wide NUL in the middle */
	{
		static const uint16_t latin[] = { 'a', 0x00E9u, 'b' };
		static const uint16_t cjk[] = { 0x4E2Du, 0x6587u };
		static const uint16_t surr[] = { 'a', 0xD800u };
		static const uint16_t bom[] = { 0xFEFFu, 'a' };
		static const uint16_t mid[] = { 'a', 0u, 'b', 0u };
		static const uint16_t high[] = { 0x0100u }; /* the low byte alone would be NUL */
		static const uint16_t low80[] = { 0x0080u };

		WRT_CHECK(WrbCpName(WRB_CPF_POOL, latin, 3, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyChars);
		WRT_CHECK(WrbCpName(WRB_CPF_IMAGE, cjk, 2, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_IMAGE)->WhyChars);
		WRT_CHECK(WrbCpName(WRB_CPF_POOL, surr, 2, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyChars);
		WRT_CHECK(WrbCpName(WRB_CPF_POOL, bom, 2, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyChars);
		WRT_CHECK(WrbCpName(WRB_CPF_POOL, mid, 4, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyChars);
		WRT_CHECK(WrbCpName(WRB_CPF_POOL, high, 1, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyChars);
		WRT_CHECK(WrbCpName(WRB_CPF_POOL, low80, 1, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyChars);
		WRT_CHECK(present == 0);
	}

	/* not a name field */
	WRT_CHECK(name_ascii(WRB_CPF_MONITORS, "x", 1, dst, sizeof(dst), &present) != NULL && present == 0);
	WRT_CHECK(name_ascii(WRB_CPF_KEY, "x", 1, dst, sizeof(dst), &present) != NULL);
	WRT_CHECK(name_ascii(WRB_CPF_READ_ONLY, "x", 1, dst, sizeof(dst), &present) != NULL);

	/* a very long run of units: refused by length, not read to the end of a stack buffer (exact-size heap copy) */
	{
		size_t units = 5000;
		uint16_t *lw = (uint16_t *)malloc(units * sizeof(uint16_t));
		size_t i;

		if (lw == NULL)
			exit(2);
		for (i = 0; i < units; i++)
			lw[i] = 'a';
		WRT_CHECK(WrbCpName(WRB_CPF_POOL, lw, units, dst, sizeof(dst), &present) == WrbCpField(WRB_CPF_POOL)->WhyLong);
		free(lw);
	}
}

/* ---- monitors --------------------------------------------------------------------------------- */

static const char *mon_ascii(const char *s, size_t nuls, wr_addr *out, size_t max, uint8_t *nout, int *present)
{
	char tmp[WRB_CP_TEXT_MAX_CHARS + 1u];
	size_t n;
	uint16_t *w = wide_n(s, strlen(s), nuls, &n);
	const char *why = WrbCpMonitors(w, n, tmp, sizeof(tmp), out, max, nout, present);

	free(w);
	return why;
}

static void test_monitors(void)
{
	wr_addr a[WR_MAX_MONS];
	uint8_t n = 0;
	int present = 7;
	const WRB_CP_FIELD *f = WrbCpField(WRB_CPF_MONITORS);
	const char *why;
	char big[1100];

	memset(a, 0, sizeof(a));
	WRT_CHECK(mon_ascii("10.77.0.10", 1, a, WR_MAX_MONS, &n, &present) == NULL && present == 1 && n == 1);
	WRT_CHECK(mon_ascii("10.77.0.10:3300", 1, a, WR_MAX_MONS, &n, &present) == NULL && present == 1 && n == 1);
	WRT_CHECK(mon_ascii("10.77.0.10, 10.77.0.11;10.77.0.12 10.77.0.13", 1, a, WR_MAX_MONS, &n, &present) == NULL && n == 4);
	WRT_CHECK(mon_ascii("[v2:10.77.0.10:3300,v1:10.77.0.10:6789]", 0, a, WR_MAX_MONS, &n, &present) == NULL && n == 1);
	WRT_CHECK(mon_ascii("[fd00::1]:3300", 1, a, WR_MAX_MONS, &n, &present) == NULL && n == 1);
	WRT_CHECK(mon_ascii("", 1, a, WR_MAX_MONS, &n, &present) == NULL && present == 0);

	/* refused: host names (no DNS in the core), garbage, v1 only, a missing separator, a port out of range */
	WRT_CHECK(mon_ascii("mon1.example.org", 1, a, WR_MAX_MONS, &n, &present) == f->WhyBad && present == 0);
	WRT_CHECK(mon_ascii("10.77.0.10:99999", 1, a, WR_MAX_MONS, &n, &present) == f->WhyBad);
	WRT_CHECK(mon_ascii("10.77.0", 1, a, WR_MAX_MONS, &n, &present) == f->WhyBad);
	WRT_CHECK(mon_ascii("[v1:10.77.0.10:6789]", 1, a, WR_MAX_MONS, &n, &present) != NULL && present == 0);
	/* exactly as many addresses as the cluster spec holds are kept; one more is refused (the reason says 8), never cut silently */
	WRT_CHECK(WR_MAX_MONS == 8); /* the reason text names the number */
	WRT_CHECK(mon_ascii("10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5,10.0.0.6,10.0.0.7,10.0.0.8", 1, a, WR_MAX_MONS, &n, &present) == NULL &&
		  present == 1 && n == 8 && a[7].ip[3] == 8);
	n = 0;
	why = mon_ascii("10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5,10.0.0.6,10.0.0.7,10.0.0.8,10.0.0.9", 1, a, WR_MAX_MONS, &n, &present);
	WRT_CHECK(why != NULL && strstr(why, "more addresses") != NULL && strstr(why, "(8)") != NULL && present == 0 && n == 0);
	/* a caller that asks for fewer than the spec holds gets the same rule for its own limit */
	WRT_CHECK(mon_ascii("10.0.0.1,10.0.0.2,10.0.0.3", 1, a, 2, &n, &present) != NULL && present == 0);
	/* a limit above the spec's is clamped, not trusted: the destination has WR_MAX_MONS entries */
	WRT_CHECK(mon_ascii("10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5,10.0.0.6,10.0.0.7,10.0.0.8,10.0.0.9", 1, a, 100, &n, &present) != NULL);
	/* control characters: a line break is not a separator here */
	WRT_CHECK(mon_ascii("10.77.0.10\n10.77.0.11", 1, a, WR_MAX_MONS, &n, &present) == f->WhyChars);
	WRT_CHECK(mon_ascii("10.77.0.10\t10.77.0.11", 1, a, WR_MAX_MONS, &n, &present) == f->WhyChars);
	/* length: 1023 characters are allowed by this file (and then judged by the parser), 1024 are too long */
	memset(big, ' ', sizeof(big));
	memcpy(big, "10.77.0.10", 10);
	big[1023] = '\0';
	WRT_CHECK(mon_ascii(big, 1, a, WR_MAX_MONS, &n, &present) == NULL && present == 1 && n == 1);
	big[1023] = ' ';
	big[1024] = '\0';
	WRT_CHECK(mon_ascii(big, 1, a, WR_MAX_MONS, &n, &present) == f->WhyLong);
	/* a scratch buffer smaller than the text */
	{
		char tmp[8];
		size_t units;
		uint16_t *w = wide_n("10.77.0.10", 10, 1, &units);

		WRT_CHECK(WrbCpMonitors(w, units, tmp, sizeof(tmp), a, WR_MAX_MONS, &n, &present) == f->WhyLong);
		free(w);
	}
	{
		static const uint16_t wide[] = { '1', '0', '.', 0x0660u }; /* an Arabic-Indic digit */

		WRT_CHECK(WrbCpMonitors(wide, 4, big, sizeof(big), a, WR_MAX_MONS, &n, &present) == f->WhyChars);
	}
}

/* ---- the key ---------------------------------------------------------------------------------- */

static const char *key_ascii(const char *s, size_t nuls, wr_key *k, char *tmp, size_t tmpcap)
{
	size_t n;
	uint16_t *w = wide_n(s, strlen(s), nuls, &n);
	const char *why = WrbCpKey(w, n, tmp, tmpcap, k);

	free(w);
	return why;
}

static void test_key(void)
{
	wr_key k;
	char tmp[WRB_CP_TEXT_MAX_CHARS + 1u];
	const WRB_CP_FIELD *f = WrbCpField(WRB_CPF_KEY);
	char big[1200];
	static const char *const bad[] = { "AQAAAAAA=", "not base64!", "AQAA8VNlAAAAABAAAAECAwQFBgcICQoLDA0O", /* short for its own length */
					   "AQAA8VNlAAAAABAAAAECAwQFBgcICQoLDA0ODw==AAAA",               /* trailing junk */
					   "key = ", "key =", "key", "[client.x]\n\tcaps mon = \"allow r\"\n", "# comment\n", "keyring = AQ", "k", "[" };
	size_t i;

	/* base64 */
	memset(&k, 0xAA, sizeof(k));
	memset(tmp, 'x', sizeof(tmp));
	WRT_CHECK(key_ascii(KEY_B64, 1, &k, tmp, sizeof(tmp)) == NULL);
	WRT_CHECK(k.type == WR_KEY_TYPE_AES && k.len == 16);
	WRT_CHECK(k.secret[0] == 0 && k.secret[1] == 1 && k.secret[15] == 15);
	WRT_CHECK(all_zero(tmp, sizeof(tmp))); /* the ASCII copy is wiped on success too */
	WRT_CHECK(key_ascii("  " KEY_B64 "  ", 0, &k, tmp, sizeof(tmp)) == NULL && k.len == 16);
	WRT_CHECK(key_ascii("\r\n" KEY_B64 "\r\n", 3, &k, tmp, sizeof(tmp)) == NULL && k.len == 16);

	/* keyring text */
	WRT_CHECK(key_ascii("key = " KEY_B64, 1, &k, tmp, sizeof(tmp)) == NULL && k.len == 16);
	WRT_CHECK(key_ascii("[client.winrbd]\n\tkey = " KEY_B64 "\n\tcaps mon = \"allow r\"\n", 1, &k, tmp, sizeof(tmp)) == NULL && k.len == 16);
	WRT_CHECK(key_ascii("[client.winrbd]\r\n\tkey = " KEY_B64 "\r\n", 1, &k, tmp, sizeof(tmp)) == NULL && k.len == 16);
	WRT_CHECK(key_ascii("\n\n  key=" KEY_B64 "  \n", 0, &k, tmp, sizeof(tmp)) == NULL && k.len == 16);
	WRT_CHECK(key_ascii("# a comment\nkey = " KEY_B64 "\n", 1, &k, tmp, sizeof(tmp)) == NULL && k.len == 16);
	WRT_CHECK(all_zero(tmp, sizeof(tmp)));

	/* refused: the key is zero afterwards and so is the scratch */
	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		memset(&k, 0xAA, sizeof(k));
		memset(tmp, 'x', sizeof(tmp));
		WRT_CHECK(key_ascii(bad[i], 1, &k, tmp, sizeof(tmp)) == f->WhyBad);
		WRT_CHECK(all_zero(&k, sizeof(k)));
		WRT_CHECK(all_zero(tmp, sizeof(tmp)));
	}

	/* empty or only whitespace: "not set" */
	WRT_CHECK(key_ascii("", 1, &k, tmp, sizeof(tmp)) == f->WhyMissing);
	WRT_CHECK(key_ascii("", 0, &k, tmp, sizeof(tmp)) == f->WhyMissing);
	WRT_CHECK(key_ascii(" \t\r\n ", 1, &k, tmp, sizeof(tmp)) == f->WhyMissing);
	WRT_CHECK(all_zero(tmp, sizeof(tmp)));

	/* characters: control characters other than TAB, LF, CR; non-ASCII; an embedded NUL; each leaves the scratch zero */
	memset(tmp, 'x', sizeof(tmp));
	WRT_CHECK(key_ascii("AQ\x01" "AAAA", 1, &k, tmp, sizeof(tmp)) == f->WhyChars && all_zero(tmp, sizeof(tmp)));
	{
		static const uint16_t uni[] = { 'A', 'Q', 0x00C4u, 'A' };
		static const uint16_t mid[] = { 'A', 'Q', 0u, 'A', 'A', 0u };

		memset(tmp, 'x', sizeof(tmp));
		WRT_CHECK(WrbCpKey(uni, 4, tmp, sizeof(tmp), &k) == f->WhyChars && all_zero(tmp, sizeof(tmp)));
		WRT_CHECK(WrbCpKey(mid, 6, tmp, sizeof(tmp), &k) == f->WhyChars && all_zero(tmp, sizeof(tmp)));
	}

	/* length: 511 characters are allowed by this file (and fail as a key), 512 are too long; a small scratch is too small */
	memset(big, 'A', sizeof(big));
	big[511] = '\0';
	memset(tmp, 'x', sizeof(tmp));
	WRT_CHECK(key_ascii(big, 1, &k, tmp, sizeof(tmp)) == f->WhyBad && all_zero(tmp, sizeof(tmp)));
	big[511] = 'A';
	big[512] = '\0';
	WRT_CHECK(key_ascii(big, 1, &k, tmp, sizeof(tmp)) == f->WhyLong);
	{
		char small[8];

		memset(small, 'x', sizeof(small));
		WRT_CHECK(key_ascii(KEY_B64, 1, &k, small, sizeof(small)) == f->WhyLong && all_zero(small, sizeof(small)));
	}
	/* a long keyring (comment lines before the key line) that still fits */
	memset(big, 0, sizeof(big));
	for (i = 0; i < 20; i++)
		strcat(big, "# comment line\n");
	strcat(big, "key = " KEY_B64 "\n");
	WRT_CHECK(strlen(big) < 511u);
	WRT_CHECK(key_ascii(big, 1, &k, tmp, sizeof(tmp)) == NULL && k.len == 16);
}

/* ---- DWORDs ----------------------------------------------------------------------------------- */

static void test_dwords(void)
{
	uint32_t v = 123;
	static const WRB_CP_ID flags[2] = { WRB_CPF_ENABLE, WRB_CPF_READ_ONLY };
	size_t fi;

	/* Enable and ReadOnly: 0 and 1 */
	for (fi = 0; fi < 2; fi++) {
		WRB_CP_ID id = flags[fi];

		WRT_CHECK(WrbCpDword(id, 0, &v) == NULL && v == 0);
		WRT_CHECK(WrbCpDword(id, 1, &v) == NULL && v == 1);
		v = 77;
		WRT_CHECK(WrbCpDword(id, 2, &v) == WrbCpField(id)->WhyBad && v == 77); /* *Out untouched on a refusal */
		WRT_CHECK(WrbCpDword(id, 0xFFFFFFFFu, &v) == WrbCpField(id)->WhyBad);
	}
	/* MsgrMode 1..5 */
	WRT_CHECK(WrbCpDword(WRB_CPF_MSGR_MODE, 0, &v) != NULL);
	WRT_CHECK(WrbCpDword(WRB_CPF_MSGR_MODE, 1, &v) == NULL && v == 1);
	WRT_CHECK(WrbCpDword(WRB_CPF_MSGR_MODE, 5, &v) == NULL && v == 5);
	WRT_CHECK(WrbCpDword(WRB_CPF_MSGR_MODE, 6, &v) != NULL);
	WRT_CHECK(WrbCpDword(WRB_CPF_MSGR_MODE, 256, &v) != NULL);
	/* BlockSize 512 or 4096 */
	WRT_CHECK(WrbCpDword(WRB_CPF_BLOCK_SIZE, 512, &v) == NULL && v == 512);
	WRT_CHECK(WrbCpDword(WRB_CPF_BLOCK_SIZE, 4096, &v) == NULL && v == 4096);
	WRT_CHECK(WrbCpDword(WRB_CPF_BLOCK_SIZE, 0, &v) != NULL);
	WRT_CHECK(WrbCpDword(WRB_CPF_BLOCK_SIZE, 1024, &v) != NULL);
	WRT_CHECK(WrbCpDword(WRB_CPF_BLOCK_SIZE, 8192, &v) != NULL);
	/* MaxTransfer 64 KiB .. 4 MiB, a multiple of 512 */
	WRT_CHECK(WrbCpDword(WRB_CPF_MAX_TRANSFER, 65536, &v) == NULL && v == 65536);
	WRT_CHECK(WrbCpDword(WRB_CPF_MAX_TRANSFER, 1048576, &v) == NULL);
	WRT_CHECK(WrbCpDword(WRB_CPF_MAX_TRANSFER, 4194304, &v) == NULL);
	WRT_CHECK(WrbCpDword(WRB_CPF_MAX_TRANSFER, 65536 - 512, &v) != NULL);
	WRT_CHECK(WrbCpDword(WRB_CPF_MAX_TRANSFER, 4194304 + 512, &v) != NULL);
	WRT_CHECK(WrbCpDword(WRB_CPF_MAX_TRANSFER, 65536 + 100, &v) != NULL); /* not a multiple of 512 */
	WRT_CHECK(WrbCpDword(WRB_CPF_MAX_TRANSFER, 0, &v) != NULL);
	/* timeouts: non-zero (0 would mean "wait for ever" to the core) */
	WRT_CHECK(WrbCpDword(WRB_CPF_OPEN_TIMEOUT, 0, &v) == WrbCpField(WRB_CPF_OPEN_TIMEOUT)->WhyBad);
	WRT_CHECK(WrbCpDword(WRB_CPF_OPEN_TIMEOUT, 1, &v) == NULL && v == 1);
	WRT_CHECK(WrbCpDword(WRB_CPF_OPEN_TIMEOUT, 60000, &v) == NULL && v == 60000);
	WRT_CHECK(WrbCpDword(WRB_CPF_IO_TIMEOUT, 0, &v) == WrbCpField(WRB_CPF_IO_TIMEOUT)->WhyBad);
	WRT_CHECK(WrbCpDword(WRB_CPF_IO_TIMEOUT, 45000, &v) == NULL && v == 45000);
	WRT_CHECK(WrbCpDword(WRB_CPF_IO_TIMEOUT, 0xFEFFFFFFu, &v) == NULL); /* large but not a corrupt slot */
	/* AttachWaitMs: 0 (no wait) up to the design's 120000 ms */
	WRT_CHECK(WrbCpDword(WRB_CPF_ATTACH_WAIT, 0, &v) == NULL && v == 0);
	WRT_CHECK(WrbCpDword(WRB_CPF_ATTACH_WAIT, 120000, &v) == NULL && v == 120000);
	v = 77;
	WRT_CHECK(WrbCpDword(WRB_CPF_ATTACH_WAIT, 120001, &v) == WrbCpField(WRB_CPF_ATTACH_WAIT)->WhyBad && v == 77);
	WRT_CHECK(WrbCpDword(WRB_CPF_ATTACH_WAIT, 0xFEFFFFFFu, &v) == WrbCpField(WRB_CPF_ATTACH_WAIT)->WhyBad);
	/* the top-byte rule: what a truncated REG_DWORD leaves behind (preset -4: FC FF FF FF, low bytes overwritten) is refused */
	{
		uint32_t t;
		static const uint32_t shapes[] = { WRB_CP_DWORD_PRESET, 0xFFFFFF01u, 0xFFFF0001u, 0xFF000001u, 0xFF7F0000u };
		size_t i;

		for (i = 0; i < sizeof(shapes) / sizeof(shapes[0]); i++)
			for (t = WRB_CPF_ENABLE; t < (uint32_t)WRB_CPF_COUNT; t++) {
				WRB_CP_ID tid = (WRB_CP_ID)t;

				if (WrbCpField(tid)->Kind == WRB_CPK_DWORD)
					WRT_CHECK(WrbCpDword(tid, shapes[i], &v) == WrbCpField(tid)->WhyBad);
			}
	}
	/* a text field is not a DWORD, and an id out of range */
	WRT_CHECK(WrbCpDword(WRB_CPF_POOL, 1, &v) != NULL);
	WRT_CHECK(WrbCpDword(WRB_CPF_COUNT, 1, &v) != NULL);
	/* the cross-field rule */
	WRT_CHECK(WrbCpBlockPair(512, 1048576) == NULL);
	WRT_CHECK(WrbCpBlockPair(4096, 1048576) == NULL);
	WRT_CHECK(WrbCpBlockPair(4096, 65536 + 512) != NULL);
	WRT_CHECK(WrbCpBlockPair(0, 65536) != NULL);
}

/* ---- the reasons never contain the value ------------------------------------------------------- */

static void test_reasons_carry_no_value(void)
{
	char dst[128];
	char tmp[WRB_CP_TEXT_MAX_CHARS + 1u];
	wr_addr a[WR_MAX_MONS];
	uint8_t n = 0;
	wr_key k;
	int present = 0;
	int i;

	/* every failing path, fed the marker */
	WRT_CHECK(!has_marker(name_ascii(WRB_CPF_POOL, MARKER " x", 1, dst, sizeof(dst), &present)));
	WRT_CHECK(!has_marker(name_ascii(WRB_CPF_POOL, MARKER "/x", 1, dst, sizeof(dst), &present)));
	WRT_CHECK(!has_marker(name_ascii(WRB_CPF_POOL, MARKER "\x01", 1, dst, sizeof(dst), &present)));
	WRT_CHECK(!has_marker(name_ascii(WRB_CPF_USER, "client." MARKER "@", 1, dst, sizeof(dst), &present)));
	WRT_CHECK(!has_marker(mon_ascii(MARKER, 1, a, WR_MAX_MONS, &n, &present)));
	WRT_CHECK(mon_ascii(MARKER, 1, a, WR_MAX_MONS, &n, &present) != NULL);
	WRT_CHECK(!has_marker(key_ascii(MARKER, 1, &k, tmp, sizeof(tmp))));
	WRT_CHECK(key_ascii(MARKER, 1, &k, tmp, sizeof(tmp)) != NULL);
	WRT_CHECK(!has_marker(key_ascii("key = " MARKER, 1, &k, tmp, sizeof(tmp))));
	/* every reason of the table is a fixed literal that names its value and is not empty */
	for (i = 0; i < (int)WRB_CPF_COUNT; i++) {
		const WRB_CP_FIELD *f = WrbCpField((WRB_CP_ID)i);
		const char *const why[5] = { f->WhyMissing, f->WhyType, f->WhyLong, f->WhyChars, f->WhyBad };
		int j;

		for (j = 0; j < 5; j++) {
			if (why[j] == NULL)
				continue;
			WRT_CHECK(why[j][0] != '\0');
			WRT_CHECK(strstr(why[j], i == (int)WRB_CPF_KEY ? "Secret\\Key" : f->Name) != NULL);
		}
	}
	WRT_CHECK(WrbCpBlockPair(4096, 65536 + 512) != NULL && strstr(WrbCpBlockPair(4096, 65536 + 512), "MaxTransfer") != NULL);
}

static void test_wipe(void)
{
	unsigned char b[33];

	memset(b, 0x5A, sizeof(b));
	WrbCpWipe(b + 1, 31);
	WRT_CHECK(b[0] == 0x5A && b[32] == 0x5A && all_zero(b + 1, 31));
	WrbCpWipe(b, 0); /* a zero length touches nothing */
	WRT_CHECK(b[0] == 0x5A);
}

int main(void)
{
	test_table();
	test_names();
	test_monitors();
	test_key();
	test_dwords();
	test_reasons_carry_no_value();
	test_wipe();
	return wrt_finish();
}
