/* SPDX-License-Identifier: MIT */
/*
 * test_win_config_reg.c - the kernel half of the registry loader, WrbConfigLoadRegistry() (windows/driver/src/wrb_config_reg.c),
 * run on Linux against a fake RtlQueryRegistryValues. (This file is MIT like the rest of the harness; it #includes the
 * LGPL-2.1-or-later driver files it covers, so the test program is a combined work built for testing only: see LICENSE.)
 *
 * The pure half (what a value may contain) is test_wrbcfg_parse.c. This test is about what only the kernel half does: which
 * registry paths it opens, how it calls RtlQueryRegistryValues, what it does with every status and every shape of stored data,
 * the order of the reads and the decision between "nothing configured" and "wrong", the buffers' bounds, and the secret.
 *
 * The fake registry models the documented behaviour that the loader depends on (docs/design/windows-driver.md 8.2):
 *   - RTL_QUERY_REGISTRY_DIRECT: a REG_SZ goes into the caller's UNICODE_STRING buffer (STATUS_BUFFER_TOO_SMALL when it does not fit,
 *     Length without the terminating NUL), a REG_DWORD of up to four bytes is copied over the start of the caller's ULONG (so a short
 *     value leaves the preset's top bytes alone), longer data with a negative preset is STATUS_BUFFER_TOO_SMALL;
 *   - RTL_QUERY_REGISTRY_TYPECHECK: another type is STATUS_OBJECT_TYPE_MISMATCH;
 *   - a value that is not there is STATUS_SUCCESS and the destination is left alone; a key that is not there is a failure status.
 * and CHECKS every call it receives: absolute path of an existing form, a one-entry table with the terminator, exactly the three
 * flags, no callback, the expected type in the high byte of DefaultType, the negative preset of a DWORD slot, a string buffer
 * that is non-NULL and no larger than the loader's wide buffer. A call that breaks any of them counts in g_bad_calls.
 *
 * ExFreePoolWithTag is wrapped: the loader's one block is checked to be entirely zero at the moment it is freed (the key's wide and
 * ASCII copies and every other value's text), on every path. Nothing is logged: the shim's DbgPrintEx counter must stay at zero.
 *
 * The file under test is included, not linked (like test_wrbcfg_parse.c): the test sees exactly the code the driver builds.
 */
#include "wrt.h"

#include "wrb_config.h"
#include "wrb_config_parse.h"

/* ---- what the shim does not have: the registry API, as far as the loader uses it ----------------------------------------- */

#ifndef STATUS_OBJECT_TYPE_MISMATCH
#define STATUS_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024)
#endif
#ifndef STATUS_OBJECT_PATH_NOT_FOUND
#define STATUS_OBJECT_PATH_NOT_FOUND ((NTSTATUS)0xC000003A)
#endif
#ifndef STATUS_INVALID_DEVICE_STATE
#define STATUS_INVALID_DEVICE_STATE ((NTSTATUS)0xC0000184)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022)
#endif

#define RTL_REGISTRY_ABSOLUTE 0
#define RTL_QUERY_REGISTRY_NOEXPAND 0x10
#define RTL_QUERY_REGISTRY_DIRECT 0x20
#define RTL_QUERY_REGISTRY_TYPECHECK 0x100
#define RTL_QUERY_REGISTRY_TYPECHECK_SHIFT 24
#define REG_NONE 0
#define REG_SZ 1
#define REG_EXPAND_SZ 2
#define REG_BINARY 3
#define REG_DWORD 4
#define REG_MULTI_SZ 7

typedef struct _RTL_QUERY_REGISTRY_TABLE {
	PVOID QueryRoutine;
	ULONG Flags;
	PWSTR Name;
	PVOID EntryContext;
	ULONG DefaultType;
	PVOID DefaultData;
	ULONG DefaultLength;
} RTL_QUERY_REGISTRY_TABLE, *PRTL_QUERY_REGISTRY_TABLE;

NTSTATUS RtlQueryRegistryValues(ULONG RelativeTo, PCWSTR Path, PRTL_QUERY_REGISTRY_TABLE QueryTable, PVOID Context,
				PVOID Environment);

/* The block that WrbConfigLoadRegistry allocates is checked when it is freed. Defined before the include of the file under test, so
 * the macro is seen there only (the shim's own function is called through the parenthesised name). */
static unsigned long g_free_calls;
static unsigned long g_free_dirty; /* blocks that were not entirely zero when freed */

static void test_free_hook(PVOID P, ULONG Tag)
{
	if (P != NULL) {
		const unsigned char *b = (const unsigned char *)P;
		SIZE_T n = ((const SIZE_T *)P)[-2]; /* win_kshim_blk { size, pad } sits in front of the block */
		SIZE_T i;

		g_free_calls++;
		for (i = 0; i < n; i++) {
			if (b[i] != 0) {
				g_free_dirty++;
				break;
			}
		}
	}
	(ExFreePoolWithTag)(P, Tag);
}
#define ExFreePoolWithTag(P, T) test_free_hook((P), (T))

/* The pool tags are four-character constants ('MbrW', the Windows way): MSVC reads them, the Linux compilers warn. The driver library of
 * the harness is built with -Wno-multichar (harness/CMakeLists.txt); this file includes a driver file, so it says the same here. */
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmultichar"
#endif
#include "wrb_config_parse.c"
#include "wrb_config_reg.c"
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

#undef ExFreePoolWithTag

/* ---- the fake registry ----------------------------------------------------------------------------------------------- */

#define SVC "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\winrbd"
#define PAR SVC "\\Parameters"
#define SEC SVC "\\Parameters\\Secret"
#define KEY_B64 "AQAA8VNlAAAAABAAAAECAwQFBgcICQoLDA0ODw=="
#define MARKER "ZQXSECRETMARKERQXZ"

#define MAX_VALS 64
#define MAX_KEYS 8
#define MAX_DATA 4200

typedef struct fake_val {
	char key[700];
	char name[32];
	uint32_t type;
	uint8_t data[MAX_DATA];
	size_t len;
} fake_val;

static fake_val g_vals[MAX_VALS];
static size_t g_nvals;
static char g_keys[MAX_KEYS][700];
static size_t g_nkeys;

static unsigned long g_queries;   /* RtlQueryRegistryValues calls */
static unsigned long g_bad_calls; /* calls that broke a rule of the contract (see the top of the file) */
static char g_order[64][32];      /* the value names, in the order they were queried */
static NTSTATUS g_force_status;   /* != 0: a query of g_force_name fails with it */
static char g_force_name[32];
static NTSTATUS g_missing_key_status; /* what a missing key answers (default OBJECT_NAME_NOT_FOUND) */

/* What one load leaves behind: the counters of the fake and of the shim (the registry itself stays). */
static void reg_counters_reset(void)
{
	g_queries = 0;
	g_bad_calls = 0;
	memset(g_order, 0, sizeof(g_order));
	g_free_calls = 0;
	g_free_dirty = 0;
	win_kshim_reset();
}

static void reg_reset(void)
{
	memset(g_vals, 0, sizeof(g_vals));
	memset(g_keys, 0, sizeof(g_keys));
	g_nvals = 0;
	g_nkeys = 0;
	g_force_status = 0;
	g_force_name[0] = '\0';
	g_missing_key_status = STATUS_OBJECT_NAME_NOT_FOUND;
	reg_counters_reset();
}

/* A bounded copy that never truncates silently (the paths and names of the tests are short). */
static void copy_str(char *dst, size_t cap, const char *src)
{
	size_t n = strlen(src);

	WRT_CHECK(n < cap);
	if (n >= cap)
		n = cap - 1u;
	memcpy(dst, src, n);
	dst[n] = '\0';
}

static void reg_key(const char *path)
{
	size_t i;

	for (i = 0; i < g_nkeys; i++)
		if (strcmp(g_keys[i], path) == 0)
			return;
	WRT_CHECK(g_nkeys < MAX_KEYS);
	copy_str(g_keys[g_nkeys++], sizeof(g_keys[0]), path);
}

static fake_val *reg_slot(const char *key, const char *name)
{
	size_t i;

	reg_key(key);
	for (i = 0; i < g_nvals; i++)
		if (strcmp(g_vals[i].key, key) == 0 && strcmp(g_vals[i].name, name) == 0)
			return &g_vals[i];
	WRT_CHECK(g_nvals < MAX_VALS);
	copy_str(g_vals[g_nvals].key, sizeof(g_vals[0].key), key);
	copy_str(g_vals[g_nvals].name, sizeof(g_vals[0].name), name);
	return &g_vals[g_nvals++];
}

/* A REG_SZ of `units` UTF-16 units, taken from an ASCII string and padded with `nuls` NUL units. */
static void reg_sz_n(const char *key, const char *name, const char *ascii, size_t units, size_t nuls)
{
	fake_val *v = reg_slot(key, name);
	size_t i;

	WRT_CHECK((units + nuls) * 2u <= MAX_DATA);
	v->type = REG_SZ;
	for (i = 0; i < units; i++) {
		v->data[2 * i] = (uint8_t)ascii[i];
		v->data[2 * i + 1] = 0;
	}
	for (i = 0; i < nuls; i++) {
		v->data[2 * (units + i)] = 0;
		v->data[2 * (units + i) + 1] = 0;
	}
	v->len = (units + nuls) * 2u;
}

static void reg_sz(const char *key, const char *name, const char *ascii)
{
	reg_sz_n(key, name, ascii, strlen(ascii), 1);
}

/* The same text with a character above 0x7f as a UTF-16 unit. */
static void reg_sz_unit(const char *key, const char *name, uint16_t unit)
{
	fake_val *v = reg_slot(key, name);

	v->type = REG_SZ;
	v->data[0] = 'a';
	v->data[1] = 0;
	v->data[2] = (uint8_t)(unit & 0xff);
	v->data[3] = (uint8_t)(unit >> 8);
	v->data[4] = 0;
	v->data[5] = 0;
	v->len = 6;
}

static void reg_raw(const char *key, const char *name, uint32_t type, const void *p, size_t n)
{
	fake_val *v = reg_slot(key, name);

	WRT_CHECK(n <= MAX_DATA);
	v->type = type;
	if (n != 0)
		memcpy(v->data, p, n);
	v->len = n;
}

static void reg_dword(const char *key, const char *name, uint32_t x)
{
	uint8_t b[4];

	b[0] = (uint8_t)x;
	b[1] = (uint8_t)(x >> 8);
	b[2] = (uint8_t)(x >> 16);
	b[3] = (uint8_t)(x >> 24);
	reg_raw(key, name, REG_DWORD, b, 4);
}

static void ascii_of(PCWSTR w, char *out, size_t cap)
{
	size_t i;

	for (i = 0; w[i] != 0 && i + 1 < cap; i++)
		out[i] = (char)w[i]; /* the loader's paths are ASCII */
	out[i] = '\0';
}

NTSTATUS RtlQueryRegistryValues(ULONG RelativeTo, PCWSTR Path, PRTL_QUERY_REGISTRY_TABLE T, PVOID Context, PVOID Environment)
{
	char key[700];
	char name[64];
	size_t i;
	fake_val *v = NULL;
	uint32_t want;

	g_queries++;
	ascii_of(Path, key, sizeof(key));
	if (T[0].Name == NULL) {
		g_bad_calls++;
		return STATUS_INVALID_PARAMETER;
	}
	ascii_of(T[0].Name, name, sizeof(name));
	if (g_queries <= 64)
		copy_str(g_order[g_queries - 1], sizeof(g_order[0]), name);

	/* the contract of the call */
	if (RelativeTo != RTL_REGISTRY_ABSOLUTE || Context != NULL || Environment != NULL || key[0] != '\\')
		g_bad_calls++;
	if (T[0].QueryRoutine != NULL || T[0].Flags != (RTL_QUERY_REGISTRY_DIRECT | RTL_QUERY_REGISTRY_TYPECHECK | RTL_QUERY_REGISTRY_NOEXPAND))
		g_bad_calls++;
	if (T[1].Name != NULL || T[1].QueryRoutine != NULL || T[1].Flags != 0) /* the terminating entry */
		g_bad_calls++;
	if ((T[0].DefaultType & 0x00FFFFFFu) != REG_NONE || T[0].DefaultData != NULL || T[0].DefaultLength != 0)
		g_bad_calls++;
	want = T[0].DefaultType >> RTL_QUERY_REGISTRY_TYPECHECK_SHIFT;
	if (want != REG_SZ && want != REG_DWORD)
		g_bad_calls++;
	if (T[0].EntryContext == NULL) {
		g_bad_calls++;
		return STATUS_INVALID_PARAMETER;
	}
	if (want == REG_DWORD && *(const ULONG *)T[0].EntryContext != WRB_CP_DWORD_PRESET)
		g_bad_calls++;
	if (want == REG_SZ) {
		const UNICODE_STRING *us = (const UNICODE_STRING *)T[0].EntryContext;

		if (us->Buffer == NULL || us->Length != 0 || us->MaximumLength == 0 || us->MaximumLength > WRB_REG_WIDE_CHARS * sizeof(WCHAR))
			g_bad_calls++;
	}

	if (g_force_status != 0 && strcmp(g_force_name, name) == 0)
		return g_force_status;

	for (i = 0; i < g_nkeys; i++)
		if (strcmp(g_keys[i], key) == 0)
			break;
	if (i == g_nkeys)
		return g_missing_key_status;
	for (i = 0; i < g_nvals; i++)
		if (strcmp(g_vals[i].key, key) == 0 && strcmp(g_vals[i].name, name) == 0)
			v = &g_vals[i];
	if (v == NULL)
		return STATUS_SUCCESS; /* an absent value: the destination is left alone */
	if (v->type != want)
		return STATUS_OBJECT_TYPE_MISMATCH;

	if (want == REG_SZ) {
		UNICODE_STRING *us = (UNICODE_STRING *)T[0].EntryContext;

		if (v->len > us->MaximumLength)
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(us->Buffer, v->data, v->len);
		us->Length = (USHORT)(v->len >= 2u && v->data[v->len - 1] == 0 && v->data[v->len - 2] == 0 ? v->len - 2u : v->len);
	} else {
		ULONG *dst = (ULONG *)T[0].EntryContext;

		if (v->len > sizeof(ULONG)) {
			if ((LONG)*dst < 0 && v->len > (size_t)(-(LONG)*dst))
				return STATUS_BUFFER_TOO_SMALL;
			g_bad_calls++; /* the loader never presets a positive (counted) slot */
			return STATUS_BUFFER_TOO_SMALL;
		}
		memcpy(dst, v->data, v->len); /* a short value overwrites the low bytes only */
	}
	return STATUS_SUCCESS;
}

/* ---- helpers ---------------------------------------------------------------------------------------------------------- */

static int all_zero(const void *p, size_t n)
{
	const unsigned char *b = (const unsigned char *)p;
	size_t i;

	for (i = 0; i < n; i++)
		if (b[i] != 0)
			return 0;
	return 1;
}

static int has_marker(const char *why)
{
	return why != NULL && strstr(why, "ZQX") != NULL;
}

/* A UNICODE_STRING over a heap copy of an ASCII path. */
typedef struct us_buf {
	UNICODE_STRING us;
	WCHAR *w;
} us_buf;

static void us_make(us_buf *u, const char *ascii)
{
	size_t n = strlen(ascii);
	size_t i;

	u->w = (WCHAR *)malloc((n + 1u) * sizeof(WCHAR));
	if (u->w == NULL)
		exit(2);
	for (i = 0; i < n; i++)
		u->w[i] = (WCHAR)(unsigned char)ascii[i];
	u->w[n] = 0;
	u->us.Buffer = u->w;
	u->us.Length = (USHORT)(n * sizeof(WCHAR));
	u->us.MaximumLength = (USHORT)((n + 1u) * sizeof(WCHAR));
}

static void us_free(us_buf *u)
{
	free(u->w);
}

/* One load of the service key `svc`; the bookkeeping of every run is checked here: the block was freed and it was zero. */
static NTSTATUS load_svc(const char *svc, WRB_CONFIG *c, const char **why)
{
	us_buf u;
	NTSTATUS st;
	win_kshim_state *k;

	reg_counters_reset();
	memset(c, 0xA5, sizeof(*c)); /* the loader must fill in the defaults itself */
	*why = (const char *)0x1;
	us_make(&u, svc);
	st = WrbConfigLoadRegistry(&u.us, c, why);
	us_free(&u);
	k = win_kshim_state_get();
	WRT_CHECK(g_bad_calls == 0);
	WRT_CHECK(k->allocs == k->frees); /* no leak on any path */
	WRT_CHECK(k->bytes_live == 0);
	WRT_CHECK(g_free_calls == 1); /* one block, however it ends */
	WRT_CHECK(g_free_dirty == 0); /* the block, text of the key included, was zero when it was freed */
	WRT_CHECK(k->dbg_prints == 0); /* nothing logged */
	WRT_CHECK(NT_SUCCESS(st) ? *why == NULL : *why != NULL);
	WRT_CHECK(!has_marker(*why));
	if (!NT_SUCCESS(st)) {
		WRT_CHECK(all_zero(c, sizeof(*c))); /* half a configuration, and maybe half a key, is not handed back */
	}
	return st;
}

static NTSTATUS load(WRB_CONFIG *c, const char **why)
{
	return load_svc(SVC, c, why);
}

/* The smallest configuration the loader accepts. */
static void good(void)
{
	reg_key(PAR);
	reg_sz(PAR, "Monitors", "10.77.0.10:3300");
	reg_sz(PAR, "User", "winrbd");
	reg_sz(PAR, "Pool", "rbd");
	reg_sz(PAR, "Image", "wrtest-p3-a");
	reg_sz(SEC, "Key", KEY_B64);
}

#define QUERIES_FULL 15u /* Enable, Monitors, User, Pool, Image, ImageId, DataPool, six DWORDs, AttachWaitMs, Key */

/* ---- the tests -------------------------------------------------------------------------------------------------------- */

static void test_good(void)
{
	WRB_CONFIG c;
	const char *why;
	static const char *const order[QUERIES_FULL] = { "Enable",   "Monitors",     "User",         "Pool",     "Image",
							 "ImageId",  "DataPool",     "ReadOnly",     "MsgrMode", "BlockSize",
							 "MaxTransfer", "OpenTimeoutMs", "IoTimeoutMs", "AttachWaitMs", "Key" };
	unsigned i;

	reg_reset();
	good();
	WRT_CHECK(load(&c, &why) == STATUS_SUCCESS);
	WRT_CHECK(why == NULL);
	WRT_CHECK(g_queries == QUERIES_FULL);
	for (i = 0; i < QUERIES_FULL; i++)
		WRT_CHECK(strcmp(g_order[i], order[i]) == 0); /* the key is read last: nothing after it can fail and leave it behind */
	WRT_CHECK_U64(c.Version, WRB_CONFIG_VERSION);
	WRT_CHECK_U64(c.Flags, WRB_CF_KEY_PRESENT);
	WRT_CHECK(strcmp(c.Cluster.user, "winrbd") == 0);
	WRT_CHECK(strcmp(c.Pool, "rbd") == 0);
	WRT_CHECK(strcmp(c.Image, "wrtest-p3-a") == 0);
	WRT_CHECK(c.DataPool[0] == '\0' && c.ImageId[0] == '\0');
	WRT_CHECK_U64(c.Cluster.n_mons, 1);
	WRT_CHECK_U64(c.Cluster.mons[0].family, WR_AF_IPV4);
	WRT_CHECK_U64(c.Cluster.mons[0].port, 3300);
	WRT_CHECK_U64(c.Cluster.mons[0].ip[0], 10);
	WRT_CHECK_U64(c.Cluster.mons[0].ip[3], 10);
	WRT_CHECK_U64(c.Cluster.key.len, 16);
	/* the defaults of everything that was not set */
	WRT_CHECK_U64(c.MsgrMode, WR_MODE_STOCK);
	WRT_CHECK_U64(c.ReadOnly, 0);
	WRT_CHECK_U64(c.BlockSize, WRB_BLOCK_512);
	WRT_CHECK_U64(c.MaxTransfer, WRB_DEFAULT_MAX_TRANSFER);
	WRT_CHECK_U64(c.OpenTimeoutMs, WRB_DEFAULT_OPEN_TIMEOUT_MS);
	WRT_CHECK_U64(c.IoTimeoutMs, WRB_DEFAULT_IO_TIMEOUT_MS);
	WRT_CHECK_U64(c.AttachWaitMs, 0);
	WRT_CHECK_STATUS(WR_OK, WrbConfigValidate(&c)); /* what the loader accepts, the validator accepts */
	WrbConfigWipe(&c);
}

static void test_all_values(void)
{
	WRB_CONFIG c;
	const char *why;

	reg_reset();
	good();
	reg_dword(PAR, "Enable", 1);
	reg_sz(PAR, "User", "client.admin2");
	reg_sz(PAR, "Monitors", "[v2:10.77.0.10:3300,v1:10.77.0.10:6789] 10.77.0.11");
	reg_sz(PAR, "ImageId", "10a3b7e2c91f");
	reg_sz(PAR, "DataPool", "ec-data");
	reg_dword(PAR, "ReadOnly", 1);
	reg_dword(PAR, "MsgrMode", 3);
	reg_dword(PAR, "BlockSize", 4096);
	reg_dword(PAR, "MaxTransfer", 262144);
	reg_dword(PAR, "OpenTimeoutMs", 1234);
	reg_dword(PAR, "IoTimeoutMs", 5678);
	reg_dword(PAR, "AttachWaitMs", 120000);
	WRT_CHECK(load(&c, &why) == STATUS_SUCCESS);
	WRT_CHECK(strcmp(c.Cluster.user, "admin2") == 0); /* "client." stripped */
	WRT_CHECK_U64(c.Cluster.n_mons, 2);
	WRT_CHECK(strcmp(c.ImageId, "10a3b7e2c91f") == 0);
	WRT_CHECK(strcmp(c.DataPool, "ec-data") == 0);
	WRT_CHECK_U64(c.ReadOnly, 1);
	WRT_CHECK_U64(c.MsgrMode, 3);
	WRT_CHECK_U64(c.BlockSize, 4096);
	WRT_CHECK_U64(c.MaxTransfer, 262144);
	WRT_CHECK_U64(c.OpenTimeoutMs, 1234);
	WRT_CHECK_U64(c.IoTimeoutMs, 5678);
	WRT_CHECK_U64(c.AttachWaitMs, 120000);
	WRT_CHECK_STATUS(WR_OK, WrbConfigValidate(&c));
	WrbConfigWipe(&c);

	/* the value names are not case sensitive in the registry; the loader asks with its own spelling, the fake matches it exactly, so a
	 * value written in another case would be a registry matter, not the loader's: nothing to test here. Enable = 1 is the same as absent. */
	reg_reset();
	good();
	reg_dword(PAR, "AttachWaitMs", 0);
	WRT_CHECK(load(&c, &why) == STATUS_SUCCESS && c.AttachWaitMs == 0);
	WrbConfigWipe(&c);
}

static void test_not_configured(void)
{
	WRB_CONFIG c;
	const char *why;

	/* no Parameters key at all (the INF failed, or the service is not ours) */
	reg_reset();
	WRT_CHECK(load(&c, &why) == STATUS_OBJECT_NAME_NOT_FOUND);
	WRT_CHECK(strstr(why, "not configured") != NULL);
	WRT_CHECK(g_queries == 1);
	reg_reset();
	g_missing_key_status = STATUS_OBJECT_PATH_NOT_FOUND;
	WRT_CHECK(load(&c, &why) == STATUS_OBJECT_NAME_NOT_FOUND);

	/* the empty key the INF creates */
	reg_reset();
	reg_key(PAR);
	WRT_CHECK(load(&c, &why) == STATUS_OBJECT_NAME_NOT_FOUND);
	WRT_CHECK(strstr(why, "not configured") != NULL);

	/* Enable = 0 parks a complete configuration, and the key is never read */
	reg_reset();
	good();
	reg_dword(PAR, "Enable", 0);
	WRT_CHECK(load(&c, &why) == STATUS_OBJECT_NAME_NOT_FOUND);
	WRT_CHECK(strstr(why, "disabled") != NULL);
	WRT_CHECK(g_queries == 1);

	/* only a key, nothing that says where the disk is */
	reg_reset();
	reg_key(PAR);
	reg_sz(SEC, "Key", KEY_B64);
	reg_dword(PAR, "ReadOnly", 1);
	WRT_CHECK(load(&c, &why) == STATUS_OBJECT_NAME_NOT_FOUND);

	/* empty identity strings are "not set" (an administrator's blank), not an error */
	reg_reset();
	reg_key(PAR);
	reg_sz(PAR, "Monitors", "");
	reg_sz(PAR, "User", "");
	WRT_CHECK(load(&c, &why) == STATUS_OBJECT_NAME_NOT_FOUND);
}

static void test_partial_identity(void)
{
	static const char *const names[4] = { "Monitors", "User", "Pool", "Image" };
	static const char *const vals[4] = { "10.77.0.10", "winrbd", "rbd", "img" };
	static const WRB_CP_ID ids[4] = { WRB_CPF_MONITORS, WRB_CPF_USER, WRB_CPF_POOL, WRB_CPF_IMAGE };
	unsigned mask;

	/* any non-empty subset of the four, but not all of them: INVALID_PARAMETER, and the reason names the first one that is missing */
	for (mask = 1; mask < 15; mask++) {
		WRB_CONFIG c;
		const char *why;
		unsigned i;
		int first = -1;

		reg_reset();
		reg_key(PAR);
		reg_sz(SEC, "Key", KEY_B64);
		for (i = 0; i < 4; i++) {
			if ((mask & (1u << i)) != 0)
				reg_sz(PAR, names[i], i == 0 ? "10.77.0.10" : vals[i]);
			else if (first < 0)
				first = (int)i;
		}
		WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER);
		WRT_CHECK(first >= 0 && why == WrbCpField(ids[first])->WhyMissing);
	}
}

static void test_types(void)
{
	static const struct {
		const char *key;
		const char *name;
		int is_text;
		WRB_CP_ID id;
	} f[] = {
		{ PAR, "Enable", 0, WRB_CPF_ENABLE },          { PAR, "Monitors", 1, WRB_CPF_MONITORS },
		{ PAR, "User", 1, WRB_CPF_USER },              { PAR, "Pool", 1, WRB_CPF_POOL },
		{ PAR, "Image", 1, WRB_CPF_IMAGE },            { PAR, "ImageId", 1, WRB_CPF_IMAGE_ID },
		{ PAR, "DataPool", 1, WRB_CPF_DATA_POOL },     { PAR, "ReadOnly", 0, WRB_CPF_READ_ONLY },
		{ PAR, "MsgrMode", 0, WRB_CPF_MSGR_MODE },     { PAR, "BlockSize", 0, WRB_CPF_BLOCK_SIZE },
		{ PAR, "MaxTransfer", 0, WRB_CPF_MAX_TRANSFER }, { PAR, "OpenTimeoutMs", 0, WRB_CPF_OPEN_TIMEOUT },
		{ PAR, "IoTimeoutMs", 0, WRB_CPF_IO_TIMEOUT }, { PAR, "AttachWaitMs", 0, WRB_CPF_ATTACH_WAIT },
		{ SEC, "Key", 1, WRB_CPF_KEY },
	};
	size_t i;
	static const uint8_t five[5] = { 1, 0, 0, 0, 0 };

	for (i = 0; i < sizeof(f) / sizeof(f[0]); i++) {
		WRB_CONFIG c;
		const char *why;
		uint32_t t;
		const uint32_t others[] = { REG_BINARY, REG_EXPAND_SZ, REG_MULTI_SZ, f[i].is_text ? REG_DWORD : REG_SZ };

		for (t = 0; t < sizeof(others) / sizeof(others[0]); t++) {
			reg_reset();
			good();
			/* the wrong type, with data that would be fine in the right one */
			reg_raw(f[i].key, f[i].name, others[t], five, f[i].is_text ? 4 : 5);
			WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER);
			WRT_CHECK(why == WrbCpField(f[i].id)->WhyType);
		}
	}
}

static void test_lengths(void)
{
	WRB_CONFIG c;
	const char *why;
	char big[2100];

	memset(big, 'p', sizeof(big));

	/* Pool: 127 characters is the longest */
	reg_reset();
	good();
	reg_sz_n(PAR, "Pool", big, 127, 1);
	WRT_CHECK(load(&c, &why) == STATUS_SUCCESS && strlen(c.Pool) == 127);
	WrbConfigWipe(&c);
	/* one too many, with and without the terminator: the pure half refuses it (fits the buffer: the kernel sees no overflow) */
	reg_reset();
	good();
	reg_sz_n(PAR, "Pool", big, 128, 1);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_POOL)->WhyLong);
	reg_reset();
	good();
	reg_sz_n(PAR, "Pool", big, 128, 0);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_POOL)->WhyLong);
	/* two too many and more: the kernel refuses (STATUS_BUFFER_TOO_SMALL), the loader maps it to the same reason */
	reg_reset();
	good();
	reg_sz_n(PAR, "Pool", big, 129, 1);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_POOL)->WhyLong);
	reg_reset();
	good();
	reg_sz_n(PAR, "Pool", big, 1000, 1);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_POOL)->WhyLong);
	/* a value with many trailing NULs (a REG_SZ stored with padding) that still fits */
	reg_reset();
	good();
	reg_sz_n(PAR, "Pool", "rbd", 3, 100);
	WRT_CHECK(load(&c, &why) == STATUS_SUCCESS && strcmp(c.Pool, "rbd") == 0);
	WrbConfigWipe(&c);

	/* Monitors: the buffer is the biggest one (1023 + 2 units) */
	reg_reset();
	good();
	reg_sz_n(PAR, "Monitors", big, 1024, 1);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_MONITORS)->WhyLong);
	reg_reset();
	good();
	reg_sz_n(PAR, "Monitors", big, 1025, 1);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_MONITORS)->WhyLong);
	reg_reset();
	good();
	reg_sz_n(PAR, "Monitors", big, 2000, 1);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_MONITORS)->WhyLong);

	/* the key: 511 characters at most */
	reg_reset();
	good();
	reg_sz_n(SEC, "Key", big, 512, 1);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_KEY)->WhyLong);
	reg_reset();
	good();
	reg_sz_n(SEC, "Key", big, 513, 1);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_KEY)->WhyLong);
	reg_reset();
	good();
	reg_sz_n(SEC, "Key", big, 1100, 1);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_KEY)->WhyLong);
}

static void test_text_content(void)
{
	WRB_CONFIG c;
	const char *why;

	/* a character above 0x7e, a control character, an embedded NUL, a surrogate half */
	reg_reset();
	good();
	reg_sz_unit(PAR, "User", 0x00E9);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_USER)->WhyChars);
	reg_reset();
	good();
	reg_sz_unit(PAR, "Pool", 0xD800);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_POOL)->WhyChars);
	reg_reset();
	good();
	reg_sz_unit(PAR, "Image", 0x0001);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_IMAGE)->WhyChars);
	reg_reset();
	good();
	reg_sz_unit(PAR, "Monitors", 0x0100);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_MONITORS)->WhyChars);
	reg_reset();
	good();
	reg_sz_n(PAR, "Pool", "a\0b", 3, 1); /* a NUL in the middle: the text is "a", NUL, "b", NUL */
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_POOL)->WhyChars);

	/* the reason never contains the value (checked on every load, here with a marker that is also refused) */
	reg_reset();
	good();
	reg_sz(PAR, "Pool", "ZQX/bad");
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_POOL)->WhyBad);
	reg_reset();
	good();
	reg_sz(PAR, "Image", "ZQX@snap");
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_IMAGE)->WhyBad);
	reg_reset();
	good();
	reg_sz(PAR, "Monitors", "ZQXhost.example.org");
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_MONITORS)->WhyBad);
	reg_reset();
	good();
	reg_sz(PAR, "ImageId", "ZQX 1");
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER);
	reg_reset();
	good();
	reg_sz(PAR, "DataPool", "ZQX/x");
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER);
}

static void test_dwords(void)
{
	WRB_CONFIG c;
	const char *why;
	static const uint8_t one[1] = { 1 };
	static const uint8_t two[2] = { 1, 0 };
	static const uint8_t three[3] = { 1, 0, 0 };
	static const uint8_t eight[8] = { 1, 0, 0, 0, 0, 0, 0, 0 };
	static const uint8_t five[5] = { 1, 0, 0, 0, 0 };

	/* a REG_DWORD of 1, 2 or 3 bytes: the preset's top byte survives and the value is refused, never read as a small number */
	reg_reset();
	good();
	reg_raw(PAR, "ReadOnly", REG_DWORD, one, sizeof(one));
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_READ_ONLY)->WhyBad);
	reg_reset();
	good();
	reg_raw(PAR, "ReadOnly", REG_DWORD, two, sizeof(two));
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_READ_ONLY)->WhyBad);
	reg_reset();
	good();
	reg_raw(PAR, "ReadOnly", REG_DWORD, three, sizeof(three));
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_READ_ONLY)->WhyBad);
	/* longer than four bytes: STATUS_BUFFER_TOO_SMALL from the routine, a refusal here (no WhyLong for a number) */
	reg_reset();
	good();
	reg_raw(PAR, "IoTimeoutMs", REG_DWORD, five, sizeof(five));
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_IO_TIMEOUT)->WhyBad);
	reg_reset();
	good();
	reg_raw(PAR, "OpenTimeoutMs", REG_DWORD, eight, sizeof(eight));
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_OPEN_TIMEOUT)->WhyBad);
	reg_reset();
	good();
	reg_raw(PAR, "Enable", REG_DWORD, eight, sizeof(eight));
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_ENABLE)->WhyBad);

	/* out of range, field by field */
	{
		static const struct {
			const char *name;
			uint32_t v;
			WRB_CP_ID id;
		} bad[] = {
			{ "Enable", 2, WRB_CPF_ENABLE },
			{ "ReadOnly", 2, WRB_CPF_READ_ONLY },
			{ "MsgrMode", 0, WRB_CPF_MSGR_MODE },
			{ "MsgrMode", 6, WRB_CPF_MSGR_MODE },
			{ "BlockSize", 1024, WRB_CPF_BLOCK_SIZE },
			{ "MaxTransfer", 65536 - 512, WRB_CPF_MAX_TRANSFER },
			{ "MaxTransfer", 4194304 + 512, WRB_CPF_MAX_TRANSFER },
			{ "MaxTransfer", 65536 + 1, WRB_CPF_MAX_TRANSFER },
			{ "OpenTimeoutMs", 0, WRB_CPF_OPEN_TIMEOUT },
			{ "IoTimeoutMs", 0, WRB_CPF_IO_TIMEOUT },
			{ "AttachWaitMs", 120001, WRB_CPF_ATTACH_WAIT },
			{ "AttachWaitMs", 0xFFFFFFFFu, WRB_CPF_ATTACH_WAIT },
			{ "ReadOnly", 0xFF000001u, WRB_CPF_READ_ONLY },
		};
		size_t i;

		for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
			reg_reset();
			good();
			reg_dword(PAR, bad[i].name, bad[i].v);
			WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(bad[i].id)->WhyBad);
		}
	}
	/* the cross-field rule, and the order of values does not matter: 4096-byte blocks and a transfer that is not a multiple of them */
	reg_reset();
	good();
	reg_dword(PAR, "BlockSize", 4096);
	reg_dword(PAR, "MaxTransfer", 65536 + 512);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && strstr(why, "multiple of BlockSize") != NULL);
	reg_reset();
	good();
	reg_dword(PAR, "BlockSize", 4096);
	reg_dword(PAR, "MaxTransfer", 65536 + 4096);
	WRT_CHECK(load(&c, &why) == STATUS_SUCCESS && c.MaxTransfer == 65536 + 4096 && c.BlockSize == 4096);
	WrbConfigWipe(&c);

	/* the three known blind spots of a DIRECT read, kept and documented: a zero-length REG_DWORD and a stored value that is exactly the
	 * preset 0xFFFFFFFC read as "absent" (the default stays). Both are harmless (the default is a valid value) and cannot be told
	 * apart from an absent value without a callback routine, which the page asks a driver not to use with DIRECT. */
	reg_reset();
	good();
	reg_raw(PAR, "BlockSize", REG_DWORD, NULL, 0);
	WRT_CHECK(load(&c, &why) == STATUS_SUCCESS && c.BlockSize == WRB_BLOCK_512);
	WrbConfigWipe(&c);
	reg_reset();
	good();
	reg_dword(PAR, "ReadOnly", 0xFFFFFFFCu);
	WRT_CHECK(load(&c, &why) == STATUS_SUCCESS && c.ReadOnly == 0);
	WrbConfigWipe(&c);
}

static void test_key(void)
{
	WRB_CONFIG c;
	const char *why;

	/* no Secret key at all, and a Secret key without the value: the same reason */
	reg_reset();
	good();
	g_nvals--; /* drop Secret\Key ... */
	g_nkeys--; /* ... and the Secret key itself (the last one good() created) */
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_KEY)->WhyMissing);
	reg_reset();
	good();
	g_nvals--;
	reg_key(SEC);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_KEY)->WhyMissing);
	/* an empty value, and one that is only white space */
	reg_reset();
	good();
	reg_sz(SEC, "Key", "");
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_KEY)->WhyMissing);
	reg_reset();
	good();
	reg_sz(SEC, "Key", " \t\r\n");
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_KEY)->WhyMissing);

	/* the keyring forms */
	reg_reset();
	good();
	reg_sz(SEC, "Key", "key = " KEY_B64);
	WRT_CHECK(load(&c, &why) == STATUS_SUCCESS && c.Cluster.key.len == 16 && (c.Flags & WRB_CF_KEY_PRESENT) != 0);
	WrbConfigWipe(&c);
	reg_reset();
	good();
	reg_sz(SEC, "Key", "[client.winrbd]\r\n\tkey = " KEY_B64 "\r\n");
	WRT_CHECK(load(&c, &why) == STATUS_SUCCESS && c.Cluster.key.len == 16);
	WrbConfigWipe(&c);
	reg_reset();
	good();
	reg_sz(SEC, "Key", "  " KEY_B64 "\n"); /* base64 with white space around it */
	WRT_CHECK(load(&c, &why) == STATUS_SUCCESS && c.Cluster.key.len == 16);
	WrbConfigWipe(&c);

	/* bad key text: the reason names the value, never the text, and the whole configuration is thrown away */
	reg_reset();
	good();
	reg_sz(SEC, "Key", MARKER "!!");
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_KEY)->WhyBad);
	reg_reset();
	good();
	reg_sz(SEC, "Key", "key = " MARKER);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_KEY)->WhyBad);
	reg_reset();
	good();
	reg_sz_unit(SEC, "Key", 0x20AC);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_KEY)->WhyChars);

	/* a wrong value elsewhere fails before the key is ever read (the key is in memory for the shortest time) */
	reg_reset();
	good();
	reg_dword(PAR, "AttachWaitMs", 999999);
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER);
	{
		unsigned i;
		int read_key = 0;

		for (i = 0; i < 64 && g_order[i][0] != '\0'; i++)
			if (strcmp(g_order[i], "Key") == 0)
				read_key = 1;
		WRT_CHECK(!read_key);
	}
}

static void test_paths(void)
{
	WRB_CONFIG c;
	const char *why;
	char longpath[700];
	us_buf u;
	NTSTATUS st;

	/* exactly the service key the fake registry knows: Parameters and Parameters\Secret below it, nothing else (the fake would answer
	 * "no key" for any other path and the loader would say "not configured") */
	reg_reset();
	good();
	WRT_CHECK(load_svc(SVC, &c, &why) == STATUS_SUCCESS);
	WrbConfigWipe(&c);
	reg_reset();
	good();
	WRT_CHECK(load_svc(SVC "x", &c, &why) == STATUS_OBJECT_NAME_NOT_FOUND);

	/* a service key path of 512 characters fits the buffers, 513 does not, and it must start with a backslash and hold no NUL */
	memset(longpath, 'a', sizeof(longpath));
	longpath[0] = '\\';
	longpath[512] = '\0';
	reg_reset();
	reg_key(longpath);
	{
		char par[800], sec[800];

		snprintf(par, sizeof(par), "%s\\Parameters", longpath);
		snprintf(sec, sizeof(sec), "%s\\Parameters\\Secret", longpath);
		reg_key(par);
		reg_sz(par, "Monitors", "10.77.0.10");
		reg_sz(par, "User", "u");
		reg_sz(par, "Pool", "p");
		reg_sz(par, "Image", "i");
		reg_sz(sec, "Key", KEY_B64);
	}
	WRT_CHECK(load_svc(longpath, &c, &why) == STATUS_SUCCESS);
	WrbConfigWipe(&c);
	longpath[512] = 'a';
	longpath[513] = '\0';
	reg_reset();
	WRT_CHECK(load_svc(longpath, &c, &why) == STATUS_INVALID_PARAMETER && strstr(why, "service key path") != NULL);
	WRT_CHECK(g_queries == 0);
	reg_reset();
	WRT_CHECK(load_svc("Registry\\Machine\\x", &c, &why) == STATUS_INVALID_PARAMETER && g_queries == 0);
	WRT_CHECK(load_svc("", &c, &why) == STATUS_INVALID_PARAMETER && g_queries == 0);

	/* a NUL inside the path, an odd length, no buffer, a NULL string */
	us_make(&u, "\\Registry\\Machine\\x");
	u.w[5] = 0;
	memset(&c, 0xA5, sizeof(c));
	reg_reset();
	st = WrbConfigLoadRegistry(&u.us, &c, &why);
	WRT_CHECK(st == STATUS_INVALID_PARAMETER && why != NULL && g_queries == 0 && all_zero(&c, sizeof(c)));
	u.w[5] = 'e';
	u.us.Length = (USHORT)(u.us.Length - 1u);
	reg_reset();
	st = WrbConfigLoadRegistry(&u.us, &c, &why);
	WRT_CHECK(st == STATUS_INVALID_PARAMETER && g_queries == 0);
	u.us.Length = (USHORT)(u.us.Length + 1u);
	u.us.Buffer = NULL;
	reg_reset();
	st = WrbConfigLoadRegistry(&u.us, &c, &why);
	WRT_CHECK(st == STATUS_INVALID_PARAMETER && g_queries == 0);
	reg_reset();
	st = WrbConfigLoadRegistry(NULL, &c, &why);
	WRT_CHECK(st == STATUS_INVALID_PARAMETER && g_queries == 0);
	us_free(&u);
	WRT_CHECK(win_kshim_state_get()->allocs == win_kshim_state_get()->frees);
}

static void test_environment(void)
{
	WRB_CONFIG c;
	const char *why;
	win_kshim_state *k;
	us_buf u;
	NTSTATUS st;

	/* above PASSIVE_LEVEL: nothing is read, nothing is allocated */
	reg_reset();
	good();
	k = win_kshim_state_get();
	k->irql = DISPATCH_LEVEL;
	us_make(&u, SVC);
	st = WrbConfigLoadRegistry(&u.us, &c, &why);
	us_free(&u);
	k->irql = PASSIVE_LEVEL;
	WRT_CHECK(st == STATUS_INVALID_DEVICE_STATE && why != NULL && g_queries == 0 && k->alloc_calls == 0);
	WRT_CHECK(all_zero(c.Cluster.user, sizeof(c.Cluster.user)) && (c.Flags & WRB_CF_KEY_PRESENT) == 0);

	/* out of memory */
	reg_reset();
	good();
	win_kshim_state_get()->fail_after = 1;
	us_make(&u, SVC);
	st = WrbConfigLoadRegistry(&u.us, &c, &why);
	us_free(&u);
	WRT_CHECK(st == STATUS_INSUFFICIENT_RESOURCES && why != NULL && g_queries == 0);

	/* the registry's own statuses: a value that cannot be read fails the load with that status and a static reason */
	{
		static const char *const names[] = { "Enable", "Monitors", "User", "Pool", "Image", "ImageId", "DataPool", "ReadOnly",
						     "MsgrMode", "BlockSize", "MaxTransfer", "OpenTimeoutMs", "IoTimeoutMs", "AttachWaitMs", "Key" };
		size_t i;

		for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
			reg_reset();
			good();
			strcpy(g_force_name, names[i]);
			g_force_status = STATUS_ACCESS_DENIED;
			WRT_CHECK(load(&c, &why) == STATUS_ACCESS_DENIED);
			WRT_CHECK(strstr(why, "could not be read") != NULL);
		}
	}
	/* a Parameters key that vanishes between the first read and a later one is a refusal, not a crash and not "not configured" */
	reg_reset();
	good();
	strcpy(g_force_name, "Pool");
	g_force_status = STATUS_OBJECT_NAME_NOT_FOUND;
	WRT_CHECK(load(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_POOL)->WhyMissing);

	/* the loader fills in the defaults itself, whatever the caller's struct held */
	reg_reset();
	good();
	WRT_CHECK(load(&c, &why) == STATUS_SUCCESS && c.OpenTimeoutMs == WRB_DEFAULT_OPEN_TIMEOUT_MS && c.NicFamily == 0 &&
		  (c.Flags & WRB_CF_FROM_HANDOFF) == 0);
	WrbConfigWipe(&c);
}

/* ---- the overlay of a boot disk (Phase 4 part B): a config from the handoff table, plus the options and maybe the key ----------------------- */

/* One overlay of the service key SVC onto *c (which the caller filled, as WrbConfigFromHandoff does); the bookkeeping is the loader's. */
static NTSTATUS overlay(WRB_CONFIG *c, const char **why)
{
	us_buf u;
	NTSTATUS st;
	win_kshim_state *k;

	reg_counters_reset();
	*why = (const char *)0x1;
	us_make(&u, SVC);
	st = WrbConfigLoadOverlay(&u.us, c, why);
	us_free(&u);
	k = win_kshim_state_get();
	WRT_CHECK(g_bad_calls == 0);
	WRT_CHECK(k->allocs == k->frees && k->bytes_live == 0);
	WRT_CHECK(g_free_calls == 1 && g_free_dirty == 0); /* one block, zero when freed, the key's copies included */
	WRT_CHECK(k->dbg_prints == 0);
	WRT_CHECK(NT_SUCCESS(st) ? *why == NULL : *why != NULL);
	WRT_CHECK(!has_marker(*why));
	return st;
}

/* What WrbConfigFromHandoff leaves: identity and mode from the table, defaults elsewhere, no key unless the table carried one. */
static void table_config(WRB_CONFIG *c, int with_key)
{
	WrbConfigDefaults(c);
	c->Flags |= WRB_CF_FROM_HANDOFF;
	c->AttachWaitMs = WRB_DEFAULT_BOOT_ATTACH_WAIT_MS; /* as WrbConfigFromHandoff leaves it (design 30.1) */
	strcpy(c->Cluster.user, "winrbd-boot");
	strcpy(c->Pool, "winrbd-boot");
	strcpy(c->Image, "p4-w11");
	c->Cluster.n_mons = 1;
	c->Cluster.mons[0].family = WR_AF_IPV4;
	c->Cluster.mons[0].port = 3300;
	c->MsgrMode = WR_MODE_CRC_ONLY;
	c->ReadOnly = 1;
	if (with_key) {
		const uint8_t raw[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };

		WRT_CHECK(wr_key_from_raw(&c->Cluster.key, WR_KEY_TYPE_AES, raw, sizeof(raw)) == WR_OK);
		c->Flags |= WRB_CF_KEY_PRESENT;
	}
}

static void test_overlay(void)
{
	WRB_CONFIG c;
	const char *why;

	/* options only: the numbers are taken, the identity, ReadOnly and MsgrMode of the table are not touched, and with a key in the table the key is not read */
	reg_reset();
	reg_key(PAR);
	reg_dword(PAR, "AttachWaitMs", 90000);
	reg_dword(PAR, "OpenTimeoutMs", 240000);
	reg_dword(PAR, "ReadOnly", 0);                 /* ignored: the table says read-only */
	reg_dword(PAR, "MsgrMode", WR_MODE_STOCK);     /* ignored */
	reg_sz(PAR, "User", "intruder");               /* ignored: the identity is the table's */
	reg_sz(SEC, "Key", KEY_B64);                   /* ignored: the table has a key */
	table_config(&c, 1);
	WRT_CHECK(overlay(&c, &why) == STATUS_SUCCESS);
	WRT_CHECK_U64(c.AttachWaitMs, 90000);
	WRT_CHECK_U64(c.OpenTimeoutMs, 240000);
	WRT_CHECK(c.ReadOnly == 1 && c.MsgrMode == WR_MODE_CRC_ONLY && strcmp(c.Cluster.user, "winrbd-boot") == 0);
	WRT_CHECK(g_queries == 6); /* Enable and the five options: no identity, no key */
	WRT_CHECK(strcmp(g_order[0], "Enable") == 0 && strcmp(g_order[5], "AttachWaitMs") == 0);
	WrbConfigWipe(&c);

	/* a table without a key: the key comes from Parameters\Secret\Key, read last */
	reg_reset();
	reg_key(PAR);
	reg_sz(SEC, "Key", KEY_B64);
	table_config(&c, 0);
	WRT_CHECK(overlay(&c, &why) == STATUS_SUCCESS);
	WRT_CHECK((c.Flags & WRB_CF_KEY_PRESENT) != 0 && g_queries == 7 && strcmp(g_order[6], "Key") == 0);
	WRT_CHECK(c.AttachWaitMs == WRB_DEFAULT_BOOT_ATTACH_WAIT_MS && c.OpenTimeoutMs == WRB_DEFAULT_OPEN_TIMEOUT_MS); /* absent options: the defaults stay */
	WRT_CHECK(WrbConfigValidate(&c) == WR_OK);
	WrbConfigWipe(&c);

	/* a table without a key and no Secret: success with no key (the validator refuses it later), not a failure here */
	reg_reset();
	reg_key(PAR);
	table_config(&c, 0);
	WRT_CHECK(overlay(&c, &why) == STATUS_SUCCESS && (c.Flags & WRB_CF_KEY_PRESENT) == 0);
	WRT_CHECK(WrbConfigValidate(&c) == WR_E_INVAL);
	WrbConfigWipe(&c);

	/* no Parameters key at all: nothing is read beyond Enable, the table's configuration is as it was */
	reg_reset();
	table_config(&c, 1);
	WRT_CHECK(overlay(&c, &why) == STATUS_SUCCESS && g_queries == 1 && c.AttachWaitMs == WRB_DEFAULT_BOOT_ATTACH_WAIT_MS);
	WrbConfigWipe(&c);

	/* disabled */
	reg_reset();
	reg_key(PAR);
	reg_dword(PAR, "Enable", 0);
	table_config(&c, 1);
	WRT_CHECK(overlay(&c, &why) == STATUS_OBJECT_NAME_NOT_FOUND && why != NULL);
	WrbConfigWipe(&c);

	/* a wrong option is a refusal with its own static reason; a Secret of the wrong type is too (not "absent") */
	reg_reset();
	reg_key(PAR);
	reg_dword(PAR, "AttachWaitMs", 120001);
	table_config(&c, 1);
	WRT_CHECK(overlay(&c, &why) == STATUS_INVALID_PARAMETER && why != NULL);
	WrbConfigWipe(&c);
	reg_reset();
	reg_key(PAR);
	reg_dword(SEC, "Key", 7);
	table_config(&c, 0);
	WRT_CHECK(overlay(&c, &why) == STATUS_INVALID_PARAMETER && why == WrbCpField(WRB_CPF_KEY)->WhyType);
	WrbConfigWipe(&c);
}

int main(void)
{
	test_good();
	test_all_values();
	test_not_configured();
	test_partial_identity();
	test_types();
	test_lengths();
	test_text_content();
	test_dwords();
	test_key();
	test_paths();
	test_environment();
	test_overlay();
	return wrt_finish();
}
