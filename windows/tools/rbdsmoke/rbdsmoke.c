/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * rbdsmoke.c - the user-mode smoke-test tool for the winrbd data disk (docs/design/windows-driver.md, section 14.2).
 *
 * It finds the winrbd disk (INQUIRY vendor "WINRBD"), prints what Windows knows about it (size, geometry, storage properties,
 * the SCSI answers), reads and writes seeded patterns at byte ranges and prints the SHA-256 of every range, and compares whole
 * files. Every result is one line "WRB-SMOKE <step> INFO|PASS|FAIL <text>" on stdout and, with --log, also appended to a file or
 * a serial port (\\.\COM1), so a WinPE run can be judged from the serial log.
 *
 * It has nothing to do with the cephx key and never touches the registry: the key is written by winrbd-config.ps1 and read by the
 * driver. It links the static C runtime, kernel32 and cfgmgr32, nothing else, so it runs in WinPE.
 *
 * Layout: part 1 is portable C (SHA-256, the seeded pattern, the number and range parsers, a self test); the tests under test/
 * compile it on Linux. Part 2 (everything under _WIN32) is the tool. The pattern is documented in windows/tools/README.md so a
 * Linux script can produce the same bytes.
 *
 *   rbdsmoke find     [--wait S] [--rescan] [--disk N]
 *   rbdsmoke info     [--disk N] [--expect-size B] [--expect-sector B] [--expect-serial S]
 *   rbdsmoke scsi     [--disk N] [--expect ready|notready|any] [--expect-size B] [--expect-sector B] [--expect-serial S]
 *   rbdsmoke online   [--disk N]
 *   rbdsmoke hash     [--disk N] --ranges OFF:LEN[,OFF:LEN...] [--io B]
 *   rbdsmoke verify   [--disk N] --ranges ... --seed S [--io B]
 *   rbdsmoke fill     [--disk N] --ranges ... --seed S [--io B]
 *   rbdsmoke filegen  --file F --size B --seed S
 *   rbdsmoke filecheck --file F --seed S [--size B] [--cached]
 *   rbdsmoke cmp      FILE_A FILE_B [--cached]
 *   rbdsmoke sha256   FILE [--cached]
 *   rbdsmoke selftest
 * common: --step NAME (the name printed in the lines, default the command), --log PATH (mirror the lines to PATH) and --vendor V
 * (the INQUIRY vendor to look for, default WINRBD; "*" with --disk N accepts any disk, for testing the tool on a lab disk).
 * Numbers take 0x for hex, K M G T binary suffixes and + / - between terms: 4M-512, 0x400000+512.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <ntddscsi.h>
#include <cfgmgr32.h>
#endif

/* ---------------------------------------------------------------------------------------------------------------------------
 * Part 1: portable
 * ------------------------------------------------------------------------------------------------------------------------ */

/* ---- SHA-256 (FIPS 180-4) ---- */

typedef struct rs_sha256 {
	uint32_t h[8];
	uint64_t total; /* bytes hashed */
	uint8_t buf[64];
	size_t fill;
} rs_sha256;

static const uint32_t rs_k256[64] = {
	0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
	0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
	0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
	0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
	0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
	0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
	0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
	0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t rs_ror32(uint32_t x, unsigned n)
{
	return (x >> n) | (x << (32u - n));
}

static void rs_sha256_block(rs_sha256 *c, const uint8_t *p)
{
	uint32_t w[64];
	uint32_t a, b, cc, d, e, f, g, h, t1, t2;
	unsigned i;

	for (i = 0; i < 16; i++) {
		w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) | ((uint32_t)p[4 * i + 2] << 8) | (uint32_t)p[4 * i + 3];
	}
	for (i = 16; i < 64; i++) {
		uint32_t s0 = rs_ror32(w[i - 15], 7) ^ rs_ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = rs_ror32(w[i - 2], 17) ^ rs_ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);

		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
	e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
	for (i = 0; i < 64; i++) {
		uint32_t s1 = rs_ror32(e, 6) ^ rs_ror32(e, 11) ^ rs_ror32(e, 25);
		uint32_t ch = (e & f) ^ (~e & g);
		uint32_t s0 = rs_ror32(a, 2) ^ rs_ror32(a, 13) ^ rs_ror32(a, 22);
		uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);

		t1 = h + s1 + ch + rs_k256[i] + w[i];
		t2 = s0 + mj;
		h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
	}
	c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
	c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void rs_sha256_init(rs_sha256 *c)
{
	static const uint32_t iv[8] = { 0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u };

	memcpy(c->h, iv, sizeof iv);
	c->total = 0;
	c->fill = 0;
}

static void rs_sha256_update(rs_sha256 *c, const void *data, size_t n)
{
	const uint8_t *p = (const uint8_t *)data;

	c->total += (uint64_t)n;
	if (c->fill != 0) {
		size_t room = 64u - c->fill;
		size_t take = n < room ? n : room;

		memcpy(c->buf + c->fill, p, take);
		c->fill += take;
		p += take;
		n -= take;
		if (c->fill < 64u) {
			return;
		}
		rs_sha256_block(c, c->buf);
		c->fill = 0;
	}
	while (n >= 64u) {
		rs_sha256_block(c, p);
		p += 64;
		n -= 64;
	}
	if (n != 0) {
		memcpy(c->buf, p, n);
		c->fill = n;
	}
}

static void rs_sha256_final(rs_sha256 *c, uint8_t out[32])
{
	uint64_t bits = c->total * 8u;
	uint8_t pad[72];
	size_t padn = (c->fill < 56u) ? (56u - c->fill) : (120u - c->fill);
	unsigned i;

	memset(pad, 0, sizeof pad);
	pad[0] = 0x80u;
	for (i = 0; i < 8; i++) {
		pad[padn + i] = (uint8_t)(bits >> (56u - 8u * i));
	}
	rs_sha256_update(c, pad, padn + 8u);
	for (i = 0; i < 8; i++) {
		out[4 * i] = (uint8_t)(c->h[i] >> 24);
		out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
		out[4 * i + 2] = (uint8_t)(c->h[i] >> 8);
		out[4 * i + 3] = (uint8_t)c->h[i];
	}
}

/* 64 hex digits and a NUL into dst[65] */
static void rs_hex32(char *dst, const uint8_t h[32])
{
	static const char d[] = "0123456789abcdef";
	unsigned i;

	for (i = 0; i < 32; i++) {
		dst[2 * i] = d[h[i] >> 4];
		dst[2 * i + 1] = d[h[i] & 15u];
	}
	dst[64] = '\0';
}

/* ---- the seeded pattern ----
 * Byte p of the stream with seed S is byte (p mod 8), little-endian, of the (p div 8)-th output of SplitMix64 started at S:
 *     word(i) = mix(S + (i + 1) * 0x9E3779B97F4A7C15)
 * so any range can be produced without producing what comes before it; the stream position is the disk offset (or the file
 * offset), which is what lets a Linux script reproduce the bytes of a range. */

#define RS_GOLDEN 0x9E3779B97F4A7C15ULL

static uint64_t rs_mix64(uint64_t z)
{
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
	z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
	return z ^ (z >> 31);
}

static uint64_t rs_word(uint64_t seed, uint64_t i)
{
	return rs_mix64(seed + (i + 1u) * RS_GOLDEN);
}

static void rs_pattern(uint8_t *dst, uint64_t pos, size_t len, uint64_t seed)
{
	size_t k = 0;

	while (k < len) {
		uint64_t p = pos + (uint64_t)k;
		uint64_t w = rs_word(seed, p >> 3);
		unsigned sh = (unsigned)(p & 7u);

		for (; sh < 8u && k < len; sh++, k++) {
			dst[k] = (uint8_t)(w >> (8u * sh));
		}
	}
}

/* ---- numbers and ranges ---- */

/* one term: decimal or 0x hex, then an optional K M G T (binary) suffix; 0 = ok */
static int rs_parse_term(const char **pp, const char *end, uint64_t *out)
{
	const char *p = *pp;
	uint64_t v = 0;
	unsigned base = 10, digits = 0;

	if (end - p >= 2 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
		base = 16;
		p += 2;
	}
	for (; p < end; p++) {
		unsigned d;

		if (*p >= '0' && *p <= '9') {
			d = (unsigned)(*p - '0');
		} else if (base == 16 && *p >= 'a' && *p <= 'f') {
			d = (unsigned)(*p - 'a') + 10u;
		} else if (base == 16 && *p >= 'A' && *p <= 'F') {
			d = (unsigned)(*p - 'A') + 10u;
		} else {
			break;
		}
		if (v > (UINT64_MAX - d) / base) {
			return -1;
		}
		v = v * base + d;
		digits++;
	}
	if (digits == 0) {
		return -1;
	}
	if (p < end) {
		unsigned sh = 0;

		switch (*p) {
		case 'k': case 'K': sh = 10; break;
		case 'm': case 'M': sh = 20; break;
		case 'g': case 'G': sh = 30; break;
		case 't': case 'T': sh = 40; break;
		default: break;
		}
		if (sh != 0) {
			if (v > (UINT64_MAX >> sh)) {
				return -1;
			}
			v <<= sh;
			p++;
		}
	}
	*pp = p;
	*out = v;
	return 0;
}

/* term (('+'|'-') term)* over [s, s + n); the whole input must be consumed; 0 = ok */
static int rs_parse_expr(const char *s, size_t n, uint64_t *out)
{
	const char *p = s, *end = s + n;
	uint64_t v;

	if (n == 0 || rs_parse_term(&p, end, &v) != 0) {
		return -1;
	}
	while (p < end) {
		char op = *p++;
		uint64_t t;

		if ((op != '+' && op != '-') || rs_parse_term(&p, end, &t) != 0) {
			return -1;
		}
		if (op == '+') {
			if (v > UINT64_MAX - t) {
				return -1;
			}
			v += t;
		} else {
			if (t > v) {
				return -1;
			}
			v -= t;
		}
	}
	*out = v;
	return 0;
}

typedef struct rs_range {
	uint64_t off;
	uint64_t len;
} rs_range;

#define RS_MAX_RANGES 64u

/* "OFF:LEN,OFF:LEN,...": at least one, at most RS_MAX_RANGES, every length non-zero; 0 = ok */
static int rs_parse_ranges(const char *s, rs_range *out, size_t max, size_t *n_out)
{
	size_t n = 0;
	const char *p = s;

	for (;;) {
		const char *comma = strchr(p, ',');
		const char *colon;
		size_t seg = comma ? (size_t)(comma - p) : strlen(p);

		if (n == max) {
			return -1;
		}
		colon = (const char *)memchr(p, ':', seg);
		if (colon == NULL || rs_parse_expr(p, (size_t)(colon - p), &out[n].off) != 0 ||
		    rs_parse_expr(colon + 1, seg - (size_t)(colon + 1 - p), &out[n].len) != 0 || out[n].len == 0 ||
		    out[n].off > UINT64_MAX - out[n].len) {
			return -1;
		}
		n++;
		if (comma == NULL) {
			break;
		}
		p = comma + 1;
	}
	*n_out = n;
	return 0;
}

/* ---- self test: returns NULL when everything holds, else the name of the first failing check ---- */

static int rs_sha_matches(const void *data, size_t n, const char *want_hex)
{
	rs_sha256 c;
	uint8_t h[32];
	char hex[65];

	rs_sha256_init(&c);
	rs_sha256_update(&c, data, n);
	rs_sha256_final(&c, h);
	rs_hex32(hex, h);
	return strcmp(hex, want_hex) == 0;
}

static const char *rs_selftest_core(void)
{
	static const char abc[] = "abc";
	static const char two[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
	uint8_t buf[300], whole[300];
	uint64_t v;
	size_t i, n;
	rs_range r[3];
	rs_sha256 c;
	uint8_t h[32];
	char hex[65];

	if (!rs_sha_matches("", 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")) return "sha256 empty";
	if (!rs_sha_matches(abc, 3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) return "sha256 abc";
	if (!rs_sha_matches(two, strlen(two), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")) return "sha256 two-block";
	/* one million 'a', fed in odd-sized pieces: the buffering in update() */
	rs_sha256_init(&c);
	memset(whole, 'a', sizeof whole);
	for (n = 1000000u; n > 0;) {
		size_t take = (n < 77u) ? n : 77u;

		rs_sha256_update(&c, whole, take);
		n -= take;
	}
	rs_sha256_final(&c, h);
	rs_hex32(hex, h);
	if (strcmp(hex, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") != 0) return "sha256 million a";

	/* SplitMix64 reference outputs for seed 0 */
	if (rs_word(0, 0) != 0xE220A8397B1DCDAFULL) return "splitmix64 word 0";
	if (rs_word(0, 1) != 0x6E789E6AA1B965F4ULL) return "splitmix64 word 1";
	if (rs_word(0, 2) != 0x06C45D188009454FULL) return "splitmix64 word 2";
	/* little-endian byte order, and random access equals sequential for every start and length */
	rs_pattern(buf, 0, 8, 0);
	if (buf[0] != 0xAF || buf[1] != 0xCD || buf[7] != 0xE2) return "pattern byte order";
	rs_pattern(whole, 1000, sizeof whole, 7);
	for (i = 0; i < 40; i++) {
		size_t len = (i * 7u) % 120u + 1u, start = (i * 13u) % 150u;

		rs_pattern(buf, 1000u + start, len, 7);
		if (memcmp(buf, whole + start, len) != 0) return "pattern random access";
	}

	if (rs_parse_expr("0", 1, &v) != 0 || v != 0) return "expr 0";
	if (rs_parse_expr("4M-512", 6, &v) != 0 || v != 4194304u - 512u) return "expr 4M-512";
	if (rs_parse_expr("0x400000+512", 12, &v) != 0 || v != 4194304u + 512u) return "expr hex+";
	if (rs_parse_expr("2G", 2, &v) != 0 || v != 2147483648ULL) return "expr 2G";
	if (rs_parse_expr("1T+1K", 5, &v) != 0 || v != (1ULL << 40) + 1024u) return "expr 1T+1K";
	if (rs_parse_expr("", 0, &v) == 0) return "expr empty accepted";
	if (rs_parse_expr("12x", 3, &v) == 0) return "expr junk accepted";
	if (rs_parse_expr("1-2", 3, &v) == 0) return "expr negative accepted";
	if (rs_parse_expr("18446744073709551616", 20, &v) == 0) return "expr 2^64 accepted";
	if (rs_parse_expr("17179869184G", 12, &v) == 0) return "expr suffix overflow accepted";
	if (rs_parse_expr("18446744073709551615+1", 22, &v) == 0) return "expr add overflow accepted";
	if (rs_parse_expr("+5", 2, &v) == 0) return "expr leading plus accepted";

	if (rs_parse_ranges("0:512,4M-512:2M+512,0x1000:1K", r, 3, &n) != 0 || n != 3) return "ranges three";
	if (r[0].off != 0 || r[0].len != 512 || r[1].off != 4194304u - 512u || r[1].len != 2097152u + 512u || r[2].off != 4096u || r[2].len != 1024u) return "ranges values";
	if (rs_parse_ranges("0:512,4M:512,8M:512", r, 2, &n) == 0) return "ranges max";
	if (rs_parse_ranges("0:0", r, 3, &n) == 0) return "ranges zero length";
	if (rs_parse_ranges("512", r, 3, &n) == 0) return "ranges no colon";
	if (rs_parse_ranges("0:512,", r, 3, &n) == 0) return "ranges trailing comma";
	if (rs_parse_ranges("18446744073709551615:2", r, 3, &n) == 0) return "ranges wrap";
	return NULL;
}

#ifdef _WIN32

/* ---------------------------------------------------------------------------------------------------------------------------
 * Part 2: the tool (Windows)
 * ------------------------------------------------------------------------------------------------------------------------ */

#define RS_VENDOR "WINRBD"
#define RS_MAX_DISKS 64
#define RS_DEFAULT_IO (1u << 20)
#define RS_MAX_IO (64u << 20)
#define RS_FILE_CHUNK (1u << 20)
#define RS_DEVICE_ID "root\\winrbd"

static const char *g_cmd = "";
static const char *g_step = "";
static HANDLE g_mirror = INVALID_HANDLE_VALUE;
static const char *g_vendor = RS_VENDOR; /* --vendor: the INQUIRY vendor a disk must have; "*" with --disk N accepts any (lab use) */

/* ---- output ---- */

static void rs_emit(const char *verdict, const char *fmt, ...)
{
	char line[1200];
	int n, m;
	va_list ap;

	m = snprintf(line, sizeof line, "WRB-SMOKE %s %s ", g_step, verdict);
	if (m < 0 || (size_t)m >= sizeof line) {
		return;
	}
	va_start(ap, fmt);
	n = vsnprintf(line + m, sizeof line - (size_t)m - 2u, fmt, ap);
	va_end(ap);
	if (n < 0) {
		n = 0;
	} else if ((size_t)n >= sizeof line - (size_t)m - 2u) {
		n = (int)(sizeof line - (size_t)m - 3u); /* truncated: keep the line well formed */
	}
	n += m;
	fwrite(line, 1, (size_t)n, stdout); /* text mode: the C runtime turns "\n" into CR LF */
	fputc('\n', stdout);
	fflush(stdout);
	if (g_mirror != INVALID_HANDLE_VALUE) {
		DWORD wrote = 0;

		line[n] = '\r';
		line[n + 1] = '\n';
		(void)WriteFile(g_mirror, line, (DWORD)n + 2u, &wrote, NULL);
	}
}

static const char *rs_winerr(DWORD e, char *buf, size_t n)
{
	DWORD got = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, e, 0, buf, (DWORD)n, NULL);

	while (got > 0 && (buf[got - 1] == '\r' || buf[got - 1] == '\n' || buf[got - 1] == ' ' || buf[got - 1] == '.')) {
		buf[--got] = '\0';
	}
	if (got == 0) {
		snprintf(buf, n, "error %lu", (unsigned long)e);
	}
	return buf;
}

/* "<what> failed: <system text> (<code>)" as a FAIL line */
static void rs_fail_win(const char *what, DWORD e)
{
	char t[200];

	rs_emit("FAIL", "%s failed: %s (%lu)", what, rs_winerr(e, t, sizeof t), (unsigned long)e);
}

/* "<what> failed: <system text> (<code>)" as an INFO line: the detail of a failure that a later FAIL line sums up, so that a step ends in
 * exactly one FAIL line */
static void rs_info_win(const char *what, DWORD e)
{
	char t[200];

	rs_emit("INFO", "%s failed: %s (%lu)", what, rs_winerr(e, t, sizeof t), (unsigned long)e);
}

/* ---- options ---- */

typedef struct rs_opts {
	const char *log, *ranges, *file, *expect, *expect_serial, *vendor;
	int disk;            /* -1 = find by vendor */
	uint64_t seed, size, io, expect_size, expect_sector, wait_s;
	int have_seed, have_size, have_expect_size, have_expect_sector, rescan, cached;
	int npos;
	const char *pos[2];
} rs_opts;

typedef struct rs_optdef {
	const char *name;
	char kind; /* 's' string, 'n' number expression, 'f' flag */
	size_t off;
	size_t off_have;
} rs_optdef;

#define RS_OPT_NO_HAVE ((size_t)-1)

static const rs_optdef rs_optdefs[] = {
	{ "--log", 's', offsetof(rs_opts, log), RS_OPT_NO_HAVE },
	{ "--vendor", 's', offsetof(rs_opts, vendor), RS_OPT_NO_HAVE },
	{ "--ranges", 's', offsetof(rs_opts, ranges), RS_OPT_NO_HAVE },
	{ "--file", 's', offsetof(rs_opts, file), RS_OPT_NO_HAVE },
	{ "--expect", 's', offsetof(rs_opts, expect), RS_OPT_NO_HAVE },
	{ "--expect-serial", 's', offsetof(rs_opts, expect_serial), RS_OPT_NO_HAVE },
	{ "--seed", 'n', offsetof(rs_opts, seed), offsetof(rs_opts, have_seed) },
	{ "--size", 'n', offsetof(rs_opts, size), offsetof(rs_opts, have_size) },
	{ "--io", 'n', offsetof(rs_opts, io), RS_OPT_NO_HAVE },
	{ "--expect-size", 'n', offsetof(rs_opts, expect_size), offsetof(rs_opts, have_expect_size) },
	{ "--expect-sector", 'n', offsetof(rs_opts, expect_sector), offsetof(rs_opts, have_expect_sector) },
	{ "--wait", 'n', offsetof(rs_opts, wait_s), RS_OPT_NO_HAVE },
	{ "--rescan", 'f', offsetof(rs_opts, rescan), RS_OPT_NO_HAVE },
	{ "--cached", 'f', offsetof(rs_opts, cached), RS_OPT_NO_HAVE },
};

/* 0 = ok; otherwise the offending argument is in *bad */
static int rs_parse_args(int argc, char **argv, rs_opts *o, const char **bad)
{
	int i;

	memset(o, 0, sizeof *o);
	o->disk = -1;
	o->io = RS_DEFAULT_IO;
	for (i = 0; i < argc; i++) {
		const char *a = argv[i];
		size_t k;
		int matched = 0;

		if (strcmp(a, "--step") == 0 || strcmp(a, "--disk") == 0) {
			uint64_t v = 0;

			if (i + 1 >= argc) { *bad = a; return -1; }
			if (a[2] == 's') {
				g_step = argv[++i];
				continue;
			}
			if (rs_parse_expr(argv[i + 1], strlen(argv[i + 1]), &v) != 0 || v >= RS_MAX_DISKS) { *bad = argv[i + 1]; return -1; }
			o->disk = (int)v;
			i++;
			continue;
		}
		for (k = 0; k < sizeof rs_optdefs / sizeof rs_optdefs[0]; k++) {
			const rs_optdef *d = &rs_optdefs[k];
			char *base = (char *)o;

			if (strcmp(a, d->name) != 0) {
				continue;
			}
			matched = 1;
			if (d->kind == 'f') {
				*(int *)(base + d->off) = 1;
				break;
			}
			if (i + 1 >= argc) { *bad = a; return -1; }
			i++;
			if (d->kind == 's') {
				*(const char **)(base + d->off) = argv[i];
			} else {
				uint64_t v;

				if (rs_parse_expr(argv[i], strlen(argv[i]), &v) != 0) { *bad = argv[i]; return -1; }
				*(uint64_t *)(base + d->off) = v;
				if (d->off_have != RS_OPT_NO_HAVE) {
					*(int *)(base + d->off_have) = 1;
				}
			}
			break;
		}
		if (matched) {
			continue;
		}
		if (a[0] == '-' && a[1] == '-') { *bad = a; return -1; }
		if (o->npos >= 2) { *bad = a; return -1; }
		o->pos[o->npos++] = a;
	}
	return 0;
}

/* ---- small helpers ---- */

static void rs_trim(char *s)
{
	size_t n = strlen(s);

	while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\0')) {
		s[--n] = '\0';
	}
}

/* printable ASCII into out: a NUL ends the text, any other byte outside 0x20..0x7e becomes '.' */
static void rs_ascii(char *out, size_t outn, const uint8_t *p, size_t n)
{
	size_t i;

	if (outn == 0) {
		return;
	}
	for (i = 0; i < n && i + 1 < outn && p[i] != 0; i++) {
		out[i] = (p[i] >= 0x20 && p[i] < 0x7f) ? (char)p[i] : '.';
	}
	out[i] = '\0';
}

static BOOL rs_ioctl(HANDLE h, DWORD code, void *in, DWORD inn, void *out, DWORD outn, DWORD *ret)
{
	DWORD dummy = 0;

	return DeviceIoControl(h, code, in, inn, out, outn, ret ? ret : &dummy, NULL);
}

static void *rs_alloc(size_t n)
{
	return VirtualAlloc(NULL, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void rs_free(void *p)
{
	if (p != NULL) {
		(void)VirtualFree(p, 0, MEM_RELEASE);
	}
}

static int rs_open_log(const char *path)
{
	char full[300];
	int dev = 0;

	if (_strnicmp(path, "COM", 3) == 0 && path[3] >= '0' && path[3] <= '9') {
		snprintf(full, sizeof full, "\\\\.\\%s", path);
		dev = 1;
	} else {
		snprintf(full, sizeof full, "%s", path);
		dev = (strncmp(full, "\\\\.\\", 4) == 0);
	}
	g_mirror = CreateFileA(full, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, dev ? OPEN_EXISTING : OPEN_ALWAYS,
			       FILE_ATTRIBUTE_NORMAL, NULL);
	if (g_mirror == INVALID_HANDLE_VALUE) {
		return -1;
	}
	if (!dev) {
		(void)SetFilePointer(g_mirror, 0, NULL, FILE_END);
	}
	return 0;
}

/* ---- the disk ---- */

typedef struct rs_devinfo {
	char vendor[16], product[40], revision[16], serial[80];
	unsigned bus_type;
	int ok;
} rs_devinfo;

/* STORAGE_PROPERTY_QUERY / StorageDeviceProperty: the INQUIRY vendor, product, revision and the VPD 0x80 serial */
static void rs_query_device(HANDLE h, rs_devinfo *d)
{
	STORAGE_PROPERTY_QUERY q;
	uint8_t *buf = (uint8_t *)rs_alloc(4096);
	DWORD got = 0;

	memset(d, 0, sizeof *d);
	if (buf == NULL) {
		return;
	}
	memset(&q, 0, sizeof q);
	q.PropertyId = StorageDeviceProperty;
	q.QueryType = PropertyStandardQuery;
	if (rs_ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, 4096, &got) && got >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
		const STORAGE_DEVICE_DESCRIPTOR *sd = (const STORAGE_DEVICE_DESCRIPTOR *)buf;
		struct { DWORD off; char *dst; size_t n; } f[4];
		size_t i;

		f[0].off = sd->VendorIdOffset; f[0].dst = d->vendor; f[0].n = sizeof d->vendor;
		f[1].off = sd->ProductIdOffset; f[1].dst = d->product; f[1].n = sizeof d->product;
		f[2].off = sd->ProductRevisionOffset; f[2].dst = d->revision; f[2].n = sizeof d->revision;
		f[3].off = sd->SerialNumberOffset; f[3].dst = d->serial; f[3].n = sizeof d->serial;
		for (i = 0; i < 4; i++) {
			if (f[i].off != 0 && f[i].off < got) {
				size_t room = got - f[i].off;
				size_t len = strnlen((const char *)buf + f[i].off, room < f[i].n - 1 ? room : f[i].n - 1);

				rs_ascii(f[i].dst, f[i].n, buf + f[i].off, len);
				rs_trim(f[i].dst);
			}
		}
		d->bus_type = (unsigned)sd->BusType;
		d->ok = 1;
	}
	rs_free(buf);
}

static HANDLE rs_open_physical(int idx, DWORD access, DWORD flags);
static void rs_fill_vendor(int idx, rs_devinfo *d);

static HANDLE rs_open_physical(int idx, DWORD access, DWORD flags)
{
	char path[64];

	snprintf(path, sizeof path, "\\\\.\\PhysicalDrive%d", idx);
	return CreateFileA(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, flags, NULL);
}

/* the first disk (or the one asked for) whose INQUIRY vendor is WINRBD (--vendor NAME changes the name); -1 if none. *count = how many
 * there are. --vendor "*" matches every vendor but only together with --disk N: the tool never picks an arbitrary disk to write to. */
static int rs_find_disk(int want, int *count)
{
	int i, first = -1, n = 0;
	int any = (strcmp(g_vendor, "*") == 0);

	if (count != NULL) {
		*count = 0;
	}
	if (any && want < 0) {
		return -1;
	}
	for (i = 0; i < RS_MAX_DISKS; i++) {
		HANDLE h;
		rs_devinfo d;

		if (want >= 0 && i != want) {
			continue;
		}
		h = rs_open_physical(i, 0, 0);
		if (h == INVALID_HANDLE_VALUE) {
			continue;
		}
		rs_query_device(h, &d);
		CloseHandle(h);
		if (d.ok && !any) {
			rs_fill_vendor(i, &d);
		}
		if (d.ok && (any || strcmp(d.vendor, g_vendor) == 0)) {
			n++;
			if (first < 0) {
				first = i;
			}
		}
	}
	if (count != NULL) {
		*count = n;
	}
	return first;
}

/* The disk a command that WRITES (fill, online) works on. Searching by vendor is safe only while the vendor is ours and names one disk:
 * another vendor ("--vendor QEMU") or two matching disks would make "the first match" an arbitrary disk, possibly the system disk, so
 * those cases need --disk N. Returns the index, or -1 after printing the FAIL line (the caller returns 1; *rc is the exit code). */
static int rs_pick_writable_disk(int want, int *rc)
{
	int count = 0;
	int idx;

	*rc = 1;
	if (want < 0 && strcmp(g_vendor, RS_VENDOR) != 0) {
		rs_emit("FAIL", "a command that writes needs --disk N when --vendor is not %s (the first matching disk could be any disk)", RS_VENDOR);
		*rc = 2;
		return -1;
	}
	idx = rs_find_disk(want, &count);
	if (idx < 0) {
		rs_emit("FAIL", "no disk with INQUIRY vendor %s (run find)", g_vendor);
		return -1;
	}
	if (want < 0 && count > 1) {
		rs_emit("FAIL", "%d disks have INQUIRY vendor %s: a command that writes needs --disk N (run find, it lists them)", count, g_vendor);
		*rc = 2;
		return -1;
	}
	return idx;
}

/* ---- Configuration Manager: the root-enumerated adapter node (diagnostics for "no disk") ---- */

static int rs_is_our_node(DEVINST inst)
{
	wchar_t hw[1024];
	ULONG size = sizeof hw, type = 0;
	const wchar_t *p;

	if (CM_Get_DevNode_Registry_PropertyW(inst, CM_DRP_HARDWAREID, &type, hw, &size, 0) != CR_SUCCESS || type != REG_MULTI_SZ) {
		return 0;
	}
	hw[(sizeof hw / sizeof hw[0]) - 1] = L'\0';
	for (p = hw; *p != L'\0'; p += wcslen(p) + 1) {
		if (_wcsicmp(p, L"root\\winrbd") == 0) {
			return 1;
		}
	}
	return 0;
}

/* prints one INFO line per adapter node with hardware id root\winrbd; with rescan, re-enumerates it. Returns how many. */
static int rs_adapter_nodes(int rescan)
{
	ULONG len = 0;
	wchar_t *ids, *p;
	int found = 0;

	if (CM_Get_Device_ID_List_SizeW(&len, L"ROOT", CM_GETIDLIST_FILTER_ENUMERATOR) != CR_SUCCESS || len < 2) {
		return 0;
	}
	ids = (wchar_t *)rs_alloc((size_t)len * sizeof(wchar_t) + 16);
	if (ids == NULL) {
		return 0;
	}
	if (CM_Get_Device_ID_ListW(L"ROOT", ids, len, CM_GETIDLIST_FILTER_ENUMERATOR) == CR_SUCCESS) {
		for (p = ids; *p != L'\0'; p += wcslen(p) + 1) {
			DEVINST inst;
			ULONG status = 0, problem = 0;

			if (CM_Locate_DevNodeW(&inst, p, CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS || !rs_is_our_node(inst)) {
				continue;
			}
			found++;
			if (CM_Get_DevNode_Status(&status, &problem, inst, 0) != CR_SUCCESS) {
				rs_emit("INFO", "adapter instance=%ls status=unknown", p);
			} else {
				rs_emit("INFO", "adapter instance=%ls started=%d problem=%lu status=0x%08lx", p, (status & DN_STARTED) ? 1 : 0,
					(unsigned long)problem, (unsigned long)status);
			}
			if (rescan) {
				CONFIGRET cr = CM_Reenumerate_DevNode(inst, CM_REENUMERATE_SYNCHRONOUS);

				rs_emit("INFO", "adapter rescan=%s (cr=%lu)", cr == CR_SUCCESS ? "done" : "failed", (unsigned long)cr);
			}
		}
	}
	rs_free(ids);
	return found;
}

/* every SCSI port's LUN list (IOCTL_SCSI_GET_INQUIRY_DATA): shows an adapter whose LUN never appeared, or a LUN with another vendor */
static void rs_scan_scsi_ports(void)
{
	int port;
	uint8_t *buf = (uint8_t *)rs_alloc(65536);

	if (buf == NULL) {
		return;
	}
	for (port = 0; port < RS_MAX_DISKS; port++) {
		char path[32];
		HANDLE h;
		DWORD got = 0;

		snprintf(path, sizeof path, "\\\\.\\Scsi%d:", port);
		h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
		if (h == INVALID_HANDLE_VALUE) {
			continue;
		}
		if (rs_ioctl(h, IOCTL_SCSI_GET_INQUIRY_DATA, NULL, 0, buf, 65536, &got) && got >= sizeof(SCSI_ADAPTER_BUS_INFO)) {
			const SCSI_ADAPTER_BUS_INFO *ai = (const SCSI_ADAPTER_BUS_INFO *)buf;
			unsigned b, luns = 0;
			unsigned nbus = ai->NumberOfBuses;

			/* the port's own offsets: stay inside the bytes it returned */
			if (offsetof(SCSI_ADAPTER_BUS_INFO, BusData) + (size_t)nbus * sizeof(SCSI_BUS_DATA) > got) {
				nbus = 0;
			}
			for (b = 0; b < nbus; b++) {
				DWORD off = ai->BusData[b].InquiryDataOffset;
				unsigned guard = 0;

				while (off != 0 && (size_t)off + sizeof(SCSI_INQUIRY_DATA) <= got && guard++ < 256) {
					const SCSI_INQUIRY_DATA *q = (const SCSI_INQUIRY_DATA *)(buf + off);
					char v[16], pr[24];

					if (q->InquiryDataLength >= 32 && (size_t)off + offsetof(SCSI_INQUIRY_DATA, InquiryData) + 32u <= got) {
						rs_ascii(v, sizeof v, q->InquiryData + 8, 8);
						rs_ascii(pr, sizeof pr, q->InquiryData + 16, 16);
						rs_trim(v);
						rs_trim(pr);
					} else {
						v[0] = pr[0] = '\0';
					}
					rs_emit("INFO", "scsiport=%d bus=%u target=%u lun=%u vendor=\"%s\" product=\"%s\" claimed=%u", port, (unsigned)q->PathId,
						(unsigned)q->TargetId, (unsigned)q->Lun, v, pr, (unsigned)q->DeviceClaimed);
					luns++;
					off = q->NextInquiryDataOffset;
				}
			}
			if (luns == 0) {
				rs_emit("INFO", "scsiport=%d luns=0", port);
			}
		}
		CloseHandle(h);
	}
	rs_free(buf);
}

/* ---- opening a disk for measured I/O ---- */

typedef struct rs_disk {
	int index;
	HANDLE h;
	uint64_t length;
	DWORD sector;
} rs_disk;

static int rs_geometry(HANDLE h, DWORD *sector, uint64_t *disk_size)
{
	uint8_t *buf = (uint8_t *)rs_alloc(4096);
	DWORD got = 0;
	int ok = 0;

	if (buf == NULL) {
		return 0;
	}
	if (rs_ioctl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, buf, 4096, &got) && got >= sizeof(DISK_GEOMETRY_EX)) {
		const DISK_GEOMETRY_EX *g = (const DISK_GEOMETRY_EX *)buf;

		*sector = g->Geometry.BytesPerSector;
		*disk_size = (uint64_t)g->DiskSize.QuadPart;
		ok = 1;
	}
	rs_free(buf);
	return ok;
}

static int rs_open_disk(int idx, int write, rs_disk *d)
{
	GET_LENGTH_INFORMATION li;
	uint64_t geo_size = 0;
	DWORD e, got = 0;

	memset(d, 0, sizeof *d);
	d->index = idx;
	d->h = rs_open_physical(idx, write ? (GENERIC_READ | GENERIC_WRITE) : GENERIC_READ,
				FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH);
	if (d->h == INVALID_HANDLE_VALUE) {
		e = GetLastError();
		rs_fail_win("open of the disk", e);
		return -1;
	}
	if (!rs_ioctl(d->h, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &li, sizeof li, &got)) {
		rs_fail_win("IOCTL_DISK_GET_LENGTH_INFO", GetLastError());
		CloseHandle(d->h);
		return -1;
	}
	d->length = (uint64_t)li.Length.QuadPart;
	if (!rs_geometry(d->h, &d->sector, &geo_size) || d->sector == 0) {
		rs_fail_win("IOCTL_DISK_GET_DRIVE_GEOMETRY_EX", GetLastError());
		CloseHandle(d->h);
		return -1;
	}
	if (write) {
		(void)rs_ioctl(d->h, FSCTL_ALLOW_EXTENDED_DASD_IO, NULL, 0, NULL, 0, NULL);
		if (!rs_ioctl(d->h, IOCTL_DISK_IS_WRITABLE, NULL, 0, NULL, 0, NULL)) {
			e = GetLastError();
			rs_emit("FAIL", "the disk is not writable (error %lu): clear the read-only attribute and bring it online first (rbdsmoke online)",
				(unsigned long)e);
			CloseHandle(d->h);
			return -1;
		}
	}
	return 0;
}

static int rs_read_at(HANDLE h, uint64_t off, void *buf, DWORD n, DWORD *err)
{
	LARGE_INTEGER p;
	DWORD got = 0;

	p.QuadPart = (LONGLONG)off;
	if (!SetFilePointerEx(h, p, NULL, FILE_BEGIN) || !ReadFile(h, buf, n, &got, NULL)) {
		*err = GetLastError();
		return -1;
	}
	if (got != n) {
		*err = ERROR_HANDLE_EOF;
		return -1;
	}
	return 0;
}

static int rs_write_at(HANDLE h, uint64_t off, const void *buf, DWORD n, DWORD *err)
{
	LARGE_INTEGER p;
	DWORD put = 0;

	p.QuadPart = (LONGLONG)off;
	if (!SetFilePointerEx(h, p, NULL, FILE_BEGIN) || !WriteFile(h, buf, n, &put, NULL)) {
		*err = GetLastError();
		return -1;
	}
	if (put != n) {
		*err = ERROR_WRITE_FAULT;
		return -1;
	}
	return 0;
}

/* ---- commands: find, info, online ---- */

static int cmd_find(const rs_opts *o)
{
	ULONGLONG wait_s = o->wait_s > 86400u ? 86400u : o->wait_s; /* a day at most: the sum below cannot wrap */
	ULONGLONG deadline = GetTickCount64() + wait_s * 1000u;
	int idx, count = 0, nodes;

	nodes = rs_adapter_nodes(o->rescan);
	for (;;) {
		idx = rs_find_disk(o->disk, &count);
		if (idx >= 0 || GetTickCount64() >= deadline) {
			break;
		}
		Sleep(1000);
	}
	if (idx >= 0) {
		rs_emit("PASS", "disk=%d count=%d device=\\\\.\\PhysicalDrive%d", idx, count, idx);
		return 0;
	}
	rs_emit("INFO", "adapter_nodes=%d", nodes);
	rs_scan_scsi_ports();
	rs_emit("FAIL", "no disk with INQUIRY vendor %s among PhysicalDrive0..%d%s", g_vendor, RS_MAX_DISKS - 1,
		nodes == 0 ? " (and no adapter node root\\winrbd: the driver is not installed)" : "");
	return 1;
}

static const char *rs_bus_name(unsigned b)
{
	switch (b) {
	case BusTypeScsi: return "SCSI";
	case BusTypeSas: return "SAS";
	case BusTypeSata: return "SATA";
	case BusTypeVirtual: return "Virtual";
	case BusTypeFileBackedVirtual: return "FileBackedVirtual";
	case BusTypeSpaces: return "Spaces";
	case BusTypeNvme: return "NVMe";
	case BusTypeiScsi: return "iSCSI";
	default: return "other";
	}
}

static void rs_print_guid(char *dst, size_t n, const GUID *g)
{
	snprintf(dst, n, "%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X", (unsigned long)g->Data1, (unsigned)g->Data2, (unsigned)g->Data3,
		 g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3], g->Data4[4], g->Data4[5], g->Data4[6], g->Data4[7]);
}

/* the checks shared by info and scsi: size, sector size, serial against what the caller expects. Returns the number of failures. */
static int rs_check_expect(const rs_opts *o, uint64_t size, unsigned sector, const char *serial)
{
	int bad = 0;

	if (o->have_expect_size && size != o->expect_size) {
		rs_emit("INFO", "mismatch size=%llu expected=%llu", (unsigned long long)size, (unsigned long long)o->expect_size);
		bad++;
	}
	if (o->have_expect_sector && sector != o->expect_sector) {
		rs_emit("INFO", "mismatch sector=%u expected=%llu", sector, (unsigned long long)o->expect_sector);
		bad++;
	}
	if (o->expect_serial != NULL && strcmp(serial, o->expect_serial) != 0) {
		rs_emit("INFO", "mismatch serial=\"%s\" expected=\"%s\"", serial, o->expect_serial);
		bad++;
	}
	return bad;
}

static int cmd_info(const rs_opts *o)
{
	int idx = rs_find_disk(o->disk, NULL);
	HANDLE h;
	rs_devinfo d;
	GET_LENGTH_INFORMATION li;
	uint8_t *buf;
	STORAGE_PROPERTY_QUERY q;
	DWORD got = 0;
	DWORD sector = 0;
	uint64_t geo_size = 0;
	int bad = 0;

	if (idx < 0) {
		rs_emit("FAIL", "no disk with INQUIRY vendor %s (run find)", g_vendor);
		return 1;
	}
	h = rs_open_physical(idx, GENERIC_READ, 0);
	if (h == INVALID_HANDLE_VALUE) {
		rs_fail_win("open of the disk", GetLastError());
		return 1;
	}
	buf = (uint8_t *)rs_alloc(8192);
	if (buf == NULL) {
		CloseHandle(h);
		rs_emit("FAIL", "out of memory");
		return 1;
	}
	rs_query_device(h, &d);
	rs_fill_vendor(idx, &d);
	rs_emit("INFO", "disk=%d vendor=\"%s\" product=\"%s\" revision=\"%s\" serial=\"%s\" bus=%s(%u)", idx, d.vendor, d.product, d.revision, d.serial,
		rs_bus_name(d.bus_type), d.bus_type);

	if (rs_ioctl(h, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &li, sizeof li, &got)) {
		rs_emit("INFO", "length_bytes=%llu", (unsigned long long)li.Length.QuadPart);
	} else {
		rs_info_win("IOCTL_DISK_GET_LENGTH_INFO", GetLastError());
		bad++;
		li.Length.QuadPart = 0;
	}
	if (rs_geometry(h, &sector, &geo_size)) {
		const DISK_GEOMETRY_EX *g;

		memset(buf, 0, 8192);
		if (rs_ioctl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, buf, 8192, &got) && got >= sizeof(DISK_GEOMETRY_EX)) {
			g = (const DISK_GEOMETRY_EX *)buf;
			rs_emit("INFO", "geometry bytes_per_sector=%lu sectors_per_track=%lu tracks_per_cylinder=%lu cylinders=%llu media_type=%d disk_size=%llu",
				(unsigned long)g->Geometry.BytesPerSector, (unsigned long)g->Geometry.SectorsPerTrack, (unsigned long)g->Geometry.TracksPerCylinder,
				(unsigned long long)g->Geometry.Cylinders.QuadPart, (int)g->Geometry.MediaType, (unsigned long long)g->DiskSize.QuadPart);
		}
	} else {
		rs_info_win("IOCTL_DISK_GET_DRIVE_GEOMETRY_EX", GetLastError());
		bad++;
	}

	memset(&q, 0, sizeof q);
	q.PropertyId = StorageAccessAlignmentProperty;
	q.QueryType = PropertyStandardQuery;
	if (rs_ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, 8192, &got) && got >= sizeof(STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR)) {
		const STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR *a = (const STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR *)buf;

		rs_emit("INFO", "alignment logical_sector=%lu physical_sector=%lu sector_alignment_offset=%lu", (unsigned long)a->BytesPerLogicalSector,
			(unsigned long)a->BytesPerPhysicalSector, (unsigned long)a->BytesOffsetForSectorAlignment);
	} else {
		rs_emit("INFO", "alignment unavailable (error %lu)", (unsigned long)GetLastError());
	}
	q.PropertyId = StorageAdapterProperty;
	if (rs_ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, 8192, &got) && got >= sizeof(STORAGE_ADAPTER_DESCRIPTOR)) {
		const STORAGE_ADAPTER_DESCRIPTOR *a = (const STORAGE_ADAPTER_DESCRIPTOR *)buf;

		rs_emit("INFO", "adapter max_transfer=%lu max_physical_pages=%lu alignment_mask=%lu bus=%s(%u) srb_type=%u",
			(unsigned long)a->MaximumTransferLength, (unsigned long)a->MaximumPhysicalPages, (unsigned long)a->AlignmentMask,
			rs_bus_name((unsigned)a->BusType), (unsigned)a->BusType, (unsigned)a->SrbType);
	}
	q.PropertyId = StorageDeviceIdProperty;
	if (rs_ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, 8192, &got) && got >= sizeof(STORAGE_DEVICE_ID_DESCRIPTOR)) {
		const STORAGE_DEVICE_ID_DESCRIPTOR *di = (const STORAGE_DEVICE_ID_DESCRIPTOR *)buf;
		size_t pos = offsetof(STORAGE_DEVICE_ID_DESCRIPTOR, Identifiers);
		ULONG k;

		/* every step stays inside what the driver returned: the offsets are the answer of the driver under test, not to be trusted */
		for (k = 0; k < di->NumberOfIdentifiers && k < 64u; k++) {
			const STORAGE_IDENTIFIER *id = (const STORAGE_IDENTIFIER *)(buf + pos);
			char txt[130];
			size_t shown;

			if (pos + offsetof(STORAGE_IDENTIFIER, Identifier) > got ||
			    pos + offsetof(STORAGE_IDENTIFIER, Identifier) + (size_t)id->IdentifierSize > got) {
				rs_emit("INFO", "identifier %lu runs past the %lu bytes the driver returned", (unsigned long)k, (unsigned long)got);
				break;
			}
			shown = id->IdentifierSize < 128u ? id->IdentifierSize : 128u;
			rs_ascii(txt, sizeof txt, id->Identifier, shown);
			rs_emit("INFO", "identifier code_set=%d type=%d association=%d size=%u value=\"%s\"", (int)id->CodeSet, (int)id->Type,
				(int)id->Association, (unsigned)id->IdentifierSize, txt);
			if (id->NextOffset == 0) {
				break;
			}
			pos += id->NextOffset;
		}
	} else {
		rs_emit("INFO", "identifiers unavailable (error %lu)", (unsigned long)GetLastError());
	}
	if (rs_ioctl(h, IOCTL_DISK_GET_DISK_ATTRIBUTES, NULL, 0, buf, 8192, &got) && got >= sizeof(GET_DISK_ATTRIBUTES)) {
		const GET_DISK_ATTRIBUTES *ga = (const GET_DISK_ATTRIBUTES *)buf;

		rs_emit("INFO", "attributes offline=%d read_only=%d", (ga->Attributes & DISK_ATTRIBUTE_OFFLINE) ? 1 : 0,
			(ga->Attributes & DISK_ATTRIBUTE_READ_ONLY) ? 1 : 0);
	}
	if (rs_ioctl(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, buf, 8192, &got) && got >= 8u) {
		/* a disk without a partition table answers with the two header fields only */
		const DRIVE_LAYOUT_INFORMATION_EX *dl = (const DRIVE_LAYOUT_INFORMATION_EX *)buf;

		if (dl->PartitionStyle == PARTITION_STYLE_GPT && got >= offsetof(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry)) {
			char g[48];

			rs_print_guid(g, sizeof g, &dl->Gpt.DiskId);
			rs_emit("INFO", "layout style=GPT partitions=%lu disk_guid=%s", (unsigned long)dl->PartitionCount, g);
		} else if (dl->PartitionStyle == PARTITION_STYLE_MBR && got >= offsetof(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry)) {
			rs_emit("INFO", "layout style=MBR partitions=%lu signature=0x%08lx", (unsigned long)dl->PartitionCount, (unsigned long)dl->Mbr.Signature);
		} else {
			rs_emit("INFO", "layout style=RAW");
		}
	} else {
		rs_emit("INFO", "layout unavailable (error %lu)", (unsigned long)GetLastError());
	}
	rs_free(buf);
	CloseHandle(h);

	bad += rs_check_expect(o, (uint64_t)li.Length.QuadPart, (unsigned)sector, d.serial);
	if (li.Length.QuadPart <= 0) {
		bad++;
	}
	if (bad != 0) {
		rs_emit("FAIL", "disk=%d does not look right (%d problem%s)", idx, bad, bad == 1 ? "" : "s");
		return 1;
	}
	rs_emit("PASS", "disk=%d size=%llu sector=%lu serial=\"%s\"", idx, (unsigned long long)li.Length.QuadPart, (unsigned long)sector, d.serial);
	return 0;
}

/* clear the offline and read-only attributes of the disk (what diskpart "online disk" and "attributes disk clear readonly" do) */
static int cmd_online(const rs_opts *o)
{
	int rc = 1;
	int idx = rs_pick_writable_disk(o->disk, &rc);
	HANDLE h;
	SET_DISK_ATTRIBUTES sa;
	GET_DISK_ATTRIBUTES ga;
	DWORD got = 0;

	if (idx < 0) {
		return rc;
	}
	h = rs_open_physical(idx, GENERIC_READ | GENERIC_WRITE, 0);
	if (h == INVALID_HANDLE_VALUE) {
		rs_fail_win("open of the disk", GetLastError());
		return 1;
	}
	memset(&sa, 0, sizeof sa);
	sa.Version = sizeof sa;
	sa.Persist = FALSE;
	sa.Attributes = 0;
	sa.AttributesMask = DISK_ATTRIBUTE_OFFLINE | DISK_ATTRIBUTE_READ_ONLY;
	if (!rs_ioctl(h, IOCTL_DISK_SET_DISK_ATTRIBUTES, &sa, sizeof sa, NULL, 0, NULL)) {
		rs_fail_win("IOCTL_DISK_SET_DISK_ATTRIBUTES", GetLastError());
		CloseHandle(h);
		return 1;
	}
	(void)rs_ioctl(h, IOCTL_DISK_UPDATE_PROPERTIES, NULL, 0, NULL, 0, NULL);
	memset(&ga, 0, sizeof ga);
	if (rs_ioctl(h, IOCTL_DISK_GET_DISK_ATTRIBUTES, NULL, 0, &ga, sizeof ga, &got)) {
		rs_emit("INFO", "attributes offline=%d read_only=%d", (ga.Attributes & DISK_ATTRIBUTE_OFFLINE) ? 1 : 0,
			(ga.Attributes & DISK_ATTRIBUTE_READ_ONLY) ? 1 : 0);
	}
	CloseHandle(h);
	rs_emit("PASS", "disk=%d online and writable", idx);
	return 0;
}

/* ---- commands: scsi (pass-through: what the LUN answers, including NOT READY) ---- */

typedef struct rs_sptd {
	SCSI_PASS_THROUGH_DIRECT p;
	ULONG pad;
	UCHAR sense[32];
} rs_sptd;

typedef struct rs_scsi_result {
	DWORD win_error;  /* the DeviceIoControl error, 0 = the command reached the target */
	UCHAR status;     /* SCSI status byte */
	UCHAR key, asc, ascq;
	int have_sense;
	ULONG transferred;
} rs_scsi_result;

static void rs_scsi_cmd(HANDLE h, const uint8_t *cdb, unsigned cdb_len, void *data, ULONG data_len, rs_scsi_result *r)
{
	rs_sptd s;
	DWORD got = 0;

	memset(&s, 0, sizeof s);
	memset(r, 0, sizeof *r);
	s.p.Length = sizeof s.p;
	s.p.CdbLength = (UCHAR)cdb_len;
	s.p.SenseInfoLength = (UCHAR)sizeof s.sense;
	s.p.DataIn = (data_len != 0) ? SCSI_IOCTL_DATA_IN : SCSI_IOCTL_DATA_UNSPECIFIED;
	s.p.DataTransferLength = data_len;
	s.p.TimeOutValue = 60;
	s.p.DataBuffer = (data_len != 0) ? data : NULL;
	s.p.SenseInfoOffset = (ULONG)offsetof(rs_sptd, sense);
	memcpy(s.p.Cdb, cdb, cdb_len);
	if (!DeviceIoControl(h, IOCTL_SCSI_PASS_THROUGH_DIRECT, &s, sizeof s, &s, sizeof s, &got, NULL)) {
		r->win_error = GetLastError();
		return;
	}
	r->status = s.p.ScsiStatus;
	r->transferred = s.p.DataTransferLength;
	if (s.p.ScsiStatus != 0 && s.sense[0] != 0) {
		uint8_t rc = (uint8_t)(s.sense[0] & 0x7f);

		if (rc == 0x70 || rc == 0x71) {
			r->key = (UCHAR)(s.sense[2] & 0x0f);
			r->asc = s.sense[12];
			r->ascq = s.sense[13];
			r->have_sense = 1;
		} else if (rc == 0x72 || rc == 0x73) {
			r->key = (UCHAR)(s.sense[1] & 0x0f);
			r->asc = s.sense[2];
			r->ascq = s.sense[3];
			r->have_sense = 1;
		}
	}
}

/* the storage descriptor has no vendor for some disks (an ATA disk behind a SATA port): ask the LUN itself with a standard INQUIRY */
static void rs_fill_vendor(int idx, rs_devinfo *d)
{
	HANDLE h;
	uint8_t *buf;
	uint8_t cdb[6];
	rs_scsi_result r;

	if (d->vendor[0] != '\0') {
		return;
	}
	h = rs_open_physical(idx, GENERIC_READ | GENERIC_WRITE, 0);
	if (h == INVALID_HANDLE_VALUE) {
		return;
	}
	buf = (uint8_t *)rs_alloc(4096);
	if (buf != NULL) {
		memset(cdb, 0, sizeof cdb);
		cdb[0] = 0x12;
		cdb[4] = 96;
		rs_scsi_cmd(h, cdb, 6, buf, 96, &r);
		if (r.win_error == 0 && r.status == 0 && r.transferred >= 36) {
			rs_ascii(d->vendor, sizeof d->vendor, buf + 8, 8);
			rs_trim(d->vendor);
		}
		rs_free(buf);
	}
	CloseHandle(h);
}

static void rs_scsi_text(const rs_scsi_result *r, char *out, size_t n)
{
	if (r->win_error != 0) {
		snprintf(out, n, "ioctl_error=%lu", (unsigned long)r->win_error);
	} else if (r->have_sense) {
		snprintf(out, n, "status=0x%02x sense=%x/%02x/%02x", (unsigned)r->status, (unsigned)r->key, (unsigned)r->asc, (unsigned)r->ascq);
	} else {
		snprintf(out, n, "status=0x%02x", (unsigned)r->status);
	}
}

static int cmd_scsi(const rs_opts *o)
{
	int idx = rs_find_disk(o->disk, NULL);
	HANDLE h;
	uint8_t *buf;
	uint8_t cdb[16];
	rs_scsi_result r;
	char t[96], vendor[16] = "", product[24] = "", serial[80] = "";
	int bad = 0, ready;
	unsigned lba_ok = 0, blen = 0;
	uint64_t last = 0, size = 0;

	if (idx < 0) {
		rs_emit("FAIL", "no disk with INQUIRY vendor %s (run find)", g_vendor);
		return 1;
	}
	h = rs_open_physical(idx, GENERIC_READ | GENERIC_WRITE, 0);
	if (h == INVALID_HANDLE_VALUE) {
		rs_fail_win("open of the disk for SCSI pass-through", GetLastError());
		return 1;
	}
	buf = (uint8_t *)rs_alloc(4096);
	if (buf == NULL) {
		CloseHandle(h);
		rs_emit("FAIL", "out of memory");
		return 1;
	}

	/* TEST UNIT READY */
	memset(cdb, 0, sizeof cdb);
	rs_scsi_cmd(h, cdb, 6, NULL, 0, &r);
	rs_scsi_text(&r, t, sizeof t);
	ready = (r.win_error == 0 && r.status == 0);
	rs_emit("INFO", "tur %s ready=%d", t, ready);

	/* INQUIRY, standard */
	memset(cdb, 0, sizeof cdb);
	cdb[0] = 0x12; cdb[3] = 0; cdb[4] = 96;
	rs_scsi_cmd(h, cdb, 6, buf, 96, &r);
	if (r.win_error == 0 && r.status == 0 && r.transferred >= 36) {
		rs_ascii(vendor, sizeof vendor, buf + 8, 8);
		rs_ascii(product, sizeof product, buf + 16, 16);
		rs_trim(vendor);
		rs_trim(product);
		rs_emit("INFO", "inquiry peripheral_qualifier=%u type=0x%02x vendor=\"%s\" product=\"%s\" version=%u", (unsigned)(buf[0] >> 5),
			(unsigned)(buf[0] & 0x1f), vendor, product, (unsigned)buf[2]);
	} else {
		rs_scsi_text(&r, t, sizeof t);
		rs_emit("INFO", "inquiry failed %s", t);
		bad++;
	}

	/* VPD 0x80: unit serial number */
	memset(cdb, 0, sizeof cdb);
	cdb[0] = 0x12; cdb[1] = 0x01; cdb[2] = 0x80; cdb[4] = 255;
	memset(buf, 0, 512);
	rs_scsi_cmd(h, cdb, 6, buf, 255, &r);
	if (r.win_error == 0 && r.status == 0 && r.transferred >= 4 && buf[2] == 0 && buf[3] + 4u <= r.transferred) {
		rs_ascii(serial, sizeof serial, buf + 4, buf[3] < sizeof serial - 1 ? buf[3] : sizeof serial - 1);
		rs_trim(serial);
		rs_emit("INFO", "vpd80 serial=\"%s\"", serial);
	} else {
		rs_scsi_text(&r, t, sizeof t);
		rs_emit("INFO", "vpd80 failed %s", t);
	}

	/* VPD 0x83: designators */
	cdb[2] = 0x83; cdb[3] = 0x01; cdb[4] = 0; /* allocation length 256 in cdb[3..4] */
	memset(buf, 0, 512);
	rs_scsi_cmd(h, cdb, 6, buf, 256, &r);
	if (r.win_error == 0 && r.status == 0 && r.transferred >= 4 && buf[1] == 0x83) {
		unsigned total = (unsigned)buf[2] * 256u + buf[3], pos = 4;

		if (total + 4u > r.transferred) {
			total = r.transferred - 4u;
		}
		while (pos + 4u <= total + 4u) {
			unsigned len = buf[pos + 3];
			char txt[130];

			if (pos + 4u + len > total + 4u) {
				break;
			}
			rs_ascii(txt, sizeof txt, buf + pos + 4, len < 128u ? len : 128u);
			rs_emit("INFO", "vpd83 code_set=%u association=%u type=%u length=%u value=\"%s\"", (unsigned)(buf[pos] & 0x0f),
				(unsigned)((buf[pos + 1] >> 4) & 3u), (unsigned)(buf[pos + 1] & 0x0f), len, txt);
			pos += 4u + len;
		}
	} else {
		rs_scsi_text(&r, t, sizeof t);
		rs_emit("INFO", "vpd83 failed %s", t);
	}

	/* READ CAPACITY (16) */
	memset(cdb, 0, sizeof cdb);
	cdb[0] = 0x9e; cdb[1] = 0x10; cdb[13] = 32;
	memset(buf, 0, 64);
	rs_scsi_cmd(h, cdb, 16, buf, 32, &r);
	if (r.win_error == 0 && r.status == 0 && r.transferred >= 15) {
		unsigned i;

		for (i = 0; i < 8; i++) {
			last = (last << 8) | buf[i];
		}
		blen = ((unsigned)buf[8] << 24) | ((unsigned)buf[9] << 16) | ((unsigned)buf[10] << 8) | buf[11];
		lba_ok = 1;
		size = (last == UINT64_MAX) ? 0 : (last + 1u) * (uint64_t)blen; /* 0 = a capacity that cannot be right: the expectations fail */
		rs_emit("INFO", "readcap16 last_lba=%llu block_length=%u size=%llu lbpme=%u lbprz=%u", (unsigned long long)last, blen,
			(unsigned long long)size, (unsigned)((buf[14] >> 7) & 1u), (unsigned)((buf[14] >> 6) & 1u));
	} else {
		rs_scsi_text(&r, t, sizeof t);
		rs_emit("INFO", "readcap16 failed %s%s", t, ready ? "" : " (the disk is not ready)");
	}
	rs_free(buf);
	CloseHandle(h);

	if (strcmp(g_vendor, "*") != 0 && strcmp(vendor, g_vendor) != 0) {
		rs_emit("INFO", "mismatch vendor=\"%s\" expected=\"%s\"", vendor, g_vendor);
		bad++;
	}
	if (o->expect != NULL) {
		if (strcmp(o->expect, "ready") == 0 && !ready) {
			rs_emit("INFO", "mismatch the disk is not ready");
			bad++;
		} else if (strcmp(o->expect, "notready") == 0 && ready) {
			rs_emit("INFO", "mismatch the disk is ready, NOT READY was expected");
			bad++;
		} else if (strcmp(o->expect, "ready") != 0 && strcmp(o->expect, "notready") != 0 && strcmp(o->expect, "any") != 0) {
			rs_emit("FAIL", "--expect takes ready, notready or any");
			return 2;
		}
	}
	if (lba_ok) {
		bad += rs_check_expect(o, size, blen, serial);
	} else {
		if (o->have_expect_size || o->have_expect_sector) {
			rs_emit("INFO", "mismatch READ CAPACITY gave no answer");
			bad++;
		}
		if (o->expect_serial != NULL && strcmp(serial, o->expect_serial) != 0) {
			rs_emit("INFO", "mismatch serial=\"%s\" expected=\"%s\"", serial, o->expect_serial);
			bad++;
		}
	}
	if (bad != 0) {
		rs_emit("FAIL", "disk=%d: %d problem%s", idx, bad, bad == 1 ? "" : "s");
		return 1;
	}
	rs_emit("PASS", "disk=%d ready=%d", idx, ready);
	return 0;
}

/* ---- commands: hash, verify, fill (raw disk ranges) ---- */

typedef enum { RS_M_HASH, RS_M_VERIFY, RS_M_FILL } rs_mode;

static const char *rs_mode_name(rs_mode m)
{
	return m == RS_M_HASH ? "hash" : (m == RS_M_VERIFY ? "verify" : "fill");
}

/* first offset (from the start of the buffers) where a and b differ; n if equal */
static size_t rs_first_diff(const uint8_t *a, const uint8_t *b, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		if (a[i] != b[i]) {
			return i;
		}
	}
	return n;
}

/* reads [off, off+len) in pieces of at most io bytes; hashes what it read; with seed, also compares against the pattern.
 * *mismatch is set to the absolute offset of the first differing byte, or UINT64_MAX. 0 = I/O ok. */
static int rs_read_range(const rs_disk *d, uint64_t off, uint64_t len, DWORD io, uint8_t *buf, uint8_t *exp, const uint64_t *seed,
			 uint8_t sha[32], uint64_t *mismatch, DWORD *err)
{
	rs_sha256 c;
	uint64_t done = 0;

	rs_sha256_init(&c);
	*mismatch = UINT64_MAX;
	while (done < len) {
		DWORD n = (len - done > io) ? io : (DWORD)(len - done);

		if (rs_read_at(d->h, off + done, buf, n, err) != 0) {
			return -1;
		}
		rs_sha256_update(&c, buf, n);
		if (seed != NULL && *mismatch == UINT64_MAX) {
			size_t at;

			rs_pattern(exp, off + done, n, *seed);
			at = rs_first_diff(buf, exp, n);
			if (at < n) {
				*mismatch = off + done + at;
			}
		}
		done += n;
	}
	rs_sha256_final(&c, sha);
	return 0;
}

static int cmd_ranges(const rs_opts *o, rs_mode mode)
{
	rs_range r[RS_MAX_RANGES];
	size_t n = 0, i, maxlen = 0;
	int idx, fails = 0;
	rs_disk d;
	uint8_t *buf = NULL, *exp = NULL;
	DWORD io, bufsz, err = 0;
	int write = (mode == RS_M_FILL);

	if (o->ranges == NULL || rs_parse_ranges(o->ranges, r, RS_MAX_RANGES, &n) != 0) {
		rs_emit("FAIL", "--ranges OFF:LEN[,OFF:LEN...] is required (numbers: 4M-512, 0x1000, 2M+512)");
		return 2;
	}
	if (mode != RS_M_HASH && !o->have_seed) {
		rs_emit("FAIL", "--seed is required");
		return 2;
	}
	if (o->io > RS_MAX_IO) {
		rs_emit("FAIL", "--io is at most %u bytes", (unsigned)RS_MAX_IO);
		return 2;
	}
	if (write) {
		int rc = 1;

		idx = rs_pick_writable_disk(o->disk, &rc);
		if (idx < 0) {
			return rc;
		}
	} else {
		idx = rs_find_disk(o->disk, NULL);
		if (idx < 0) {
			rs_emit("FAIL", "no disk with INQUIRY vendor %s (run find)", g_vendor);
			return 1;
		}
	}
	if (rs_open_disk(idx, write, &d) != 0) {
		return 1;
	}
	for (i = 0; i < n; i++) {
		if ((r[i].off % d.sector) != 0 || (r[i].len % d.sector) != 0) {
			rs_emit("FAIL", "range %u (off=%llu len=%llu) is not a multiple of the sector size %lu", (unsigned)i, (unsigned long long)r[i].off,
				(unsigned long long)r[i].len, (unsigned long)d.sector);
			CloseHandle(d.h);
			return 2;
		}
		if (r[i].off > d.length || r[i].len > d.length - r[i].off) {
			rs_emit("FAIL", "range %u (off=%llu len=%llu) is past the end of the disk (%llu bytes)", (unsigned)i, (unsigned long long)r[i].off,
				(unsigned long long)r[i].len, (unsigned long long)d.length);
			CloseHandle(d.h);
			return 2;
		}
		if (r[i].len > maxlen) {
			maxlen = (size_t)r[i].len;
		}
	}
	/* one request per piece of --io bytes; --io 0 = one request per range (at most 64 MiB) */
	if (o->io == 0) {
		if (maxlen > RS_MAX_IO) {
			rs_emit("FAIL", "--io 0 (one request per range) needs every range <= %u bytes", (unsigned)RS_MAX_IO);
			CloseHandle(d.h);
			return 2;
		}
		io = (DWORD)maxlen;
	} else {
		if ((o->io % d.sector) != 0) {
			rs_emit("FAIL", "--io must be a multiple of the sector size %lu", (unsigned long)d.sector);
			CloseHandle(d.h);
			return 2;
		}
		io = (DWORD)o->io;
	}
	bufsz = io;
	buf = (uint8_t *)rs_alloc(bufsz);
	exp = (uint8_t *)rs_alloc(bufsz);
	if (buf == NULL || exp == NULL) {
		rs_emit("FAIL", "out of memory for %lu-byte buffers", (unsigned long)bufsz);
		rs_free(buf);
		rs_free(exp);
		CloseHandle(d.h);
		return 1;
	}
	rs_emit("INFO", "%s disk=%d length=%llu sector=%lu ranges=%u io=%lu", rs_mode_name(mode), idx, (unsigned long long)d.length,
		(unsigned long)d.sector, (unsigned)n, (unsigned long)io);

	for (i = 0; i < n; i++) {
		ULONGLONG t0 = GetTickCount64();
		uint8_t sha[32], sha_written[32];
		char hex[65], hex_w[65];
		uint64_t mismatch = UINT64_MAX;
		int io_failed = 0;

		if (mode == RS_M_FILL) {
			rs_sha256 c;
			uint64_t done = 0;

			rs_sha256_init(&c);
			while (done < r[i].len) {
				DWORD m = (r[i].len - done > io) ? io : (DWORD)(r[i].len - done);

				rs_pattern(buf, r[i].off + done, m, o->seed);
				if (rs_write_at(d.h, r[i].off + done, buf, m, &err) != 0) {
					char t[200];

					rs_emit("INFO", "write of range %u at offset %llu failed: %s (%lu)", (unsigned)i, (unsigned long long)(r[i].off + done),
						rs_winerr(err, t, sizeof t), (unsigned long)err);
					io_failed = 1;
					break;
				}
				rs_sha256_update(&c, buf, m);
				done += m;
			}
			rs_sha256_final(&c, sha_written);
			if (io_failed) {
				fails++;
				break;
			}
			if (!FlushFileBuffers(d.h)) {
				rs_emit("INFO", "flush of the disk: error %lu (not fatal: every write was write-through)", (unsigned long)GetLastError());
			}
		}
		if (rs_read_range(&d, r[i].off, r[i].len, io, buf, exp, (mode == RS_M_HASH) ? NULL : &o->seed, sha, &mismatch, &err) != 0) {
			char t[200];

			rs_emit("INFO", "read of range %u (off=%llu len=%llu) failed: %s (%lu)", (unsigned)i, (unsigned long long)r[i].off,
				(unsigned long long)r[i].len, rs_winerr(err, t, sizeof t), (unsigned long)err);
			fails++;
			break;
		}
		rs_hex32(hex, sha);
		if (mode == RS_M_FILL) {
			rs_hex32(hex_w, sha_written);
		}
		if (mode == RS_M_HASH) {
			rs_emit("INFO", "range %u off=%llu len=%llu sha256=%s ms=%llu", (unsigned)i, (unsigned long long)r[i].off, (unsigned long long)r[i].len, hex,
				(unsigned long long)(GetTickCount64() - t0));
		} else if (mismatch != UINT64_MAX) {
			rs_emit("INFO", "range %u off=%llu len=%llu sha256=%s MISMATCH first_bad_offset=%llu", (unsigned)i, (unsigned long long)r[i].off,
				(unsigned long long)r[i].len, hex, (unsigned long long)mismatch);
			fails++;
		} else {
			rs_emit("INFO", "range %u off=%llu len=%llu sha256=%s match=seed:%llu ms=%llu", (unsigned)i, (unsigned long long)r[i].off,
				(unsigned long long)r[i].len, hex, (unsigned long long)o->seed, (unsigned long long)(GetTickCount64() - t0));
		}
		if (mode == RS_M_FILL && strcmp(hex, hex_w) != 0) {
			rs_emit("INFO", "range %u read-back differs from what was written (written sha256=%s)", (unsigned)i, hex_w);
			fails++;
		}
	}
	rs_free(buf);
	rs_free(exp);
	CloseHandle(d.h);
	if (fails != 0) {
		rs_emit("FAIL", "%s: a range did not %s", rs_mode_name(mode), mode == RS_M_FILL ? "read back as written" : "match");
		return 1;
	}
	rs_emit("PASS", "%s: %u range%s", rs_mode_name(mode), (unsigned)n, n == 1 ? "" : "s");
	return 0;
}

/* ---- commands: filegen, filecheck, cmp, sha256 (files on the volume made on the disk) ---- */

/* unbuffered reads need an aligned buffer, an aligned length and an aligned offset; the last piece may come back short */
#define RS_FILE_ALIGN 4096u

static HANDLE rs_open_file_read(const char *path, int cached)
{
	return CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
			   cached ? FILE_FLAG_SEQUENTIAL_SCAN : FILE_FLAG_NO_BUFFERING, NULL);
}

/* reads the next piece into buf; *got = bytes read (0 at the end); 0 = ok */
static int rs_file_next(HANDLE h, void *buf, DWORD want, DWORD *got, DWORD *err)
{
	if (!ReadFile(h, buf, want, got, NULL)) {
		*err = GetLastError();
		return -1;
	}
	return 0;
}

static int cmd_filegen(const rs_opts *o)
{
	HANDLE h;
	uint8_t *buf;
	rs_sha256 c;
	uint8_t sha[32];
	char hex[65];
	uint64_t done = 0;
	ULONGLONG t0 = GetTickCount64();

	if (o->file == NULL || !o->have_size || !o->have_seed) {
		rs_emit("FAIL", "filegen needs --file, --size and --seed");
		return 2;
	}
	h = CreateFileA(o->file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
	if (h == INVALID_HANDLE_VALUE) {
		rs_fail_win("create of the file", GetLastError());
		return 1;
	}
	buf = (uint8_t *)rs_alloc(RS_FILE_CHUNK);
	if (buf == NULL) {
		CloseHandle(h);
		rs_emit("FAIL", "out of memory");
		return 1;
	}
	rs_sha256_init(&c);
	while (done < o->size) {
		DWORD m = (o->size - done > RS_FILE_CHUNK) ? RS_FILE_CHUNK : (DWORD)(o->size - done), put = 0;

		rs_pattern(buf, done, m, o->seed);
		if (!WriteFile(h, buf, m, &put, NULL) || put != m) {
			rs_fail_win("write of the file", GetLastError());
			rs_free(buf);
			CloseHandle(h);
			return 1;
		}
		rs_sha256_update(&c, buf, m);
		done += m;
	}
	if (!FlushFileBuffers(h)) {
		rs_fail_win("flush of the file", GetLastError());
		rs_free(buf);
		CloseHandle(h);
		return 1;
	}
	rs_free(buf);
	CloseHandle(h);
	rs_sha256_final(&c, sha);
	rs_hex32(hex, sha);
	rs_emit("PASS", "file=%s size=%llu seed=%llu sha256=%s ms=%llu", o->file, (unsigned long long)o->size, (unsigned long long)o->seed, hex,
		(unsigned long long)(GetTickCount64() - t0));
	return 0;
}

static int cmd_filecheck(const rs_opts *o)
{
	HANDLE h;
	uint8_t *buf, *exp;
	rs_sha256 c;
	uint8_t sha[32];
	char hex[65];
	uint64_t done = 0, mismatch = UINT64_MAX;
	ULONGLONG t0 = GetTickCount64();
	DWORD got = 0, err = 0;

	if (o->file == NULL || !o->have_seed) {
		rs_emit("FAIL", "filecheck needs --file and --seed");
		return 2;
	}
	h = rs_open_file_read(o->file, o->cached);
	if (h == INVALID_HANDLE_VALUE) {
		rs_fail_win("open of the file", GetLastError());
		return 1;
	}
	buf = (uint8_t *)rs_alloc(RS_FILE_CHUNK);
	exp = (uint8_t *)rs_alloc(RS_FILE_CHUNK);
	if (buf == NULL || exp == NULL) {
		rs_free(buf);
		rs_free(exp);
		CloseHandle(h);
		rs_emit("FAIL", "out of memory");
		return 1;
	}
	rs_sha256_init(&c);
	for (;;) {
		if (rs_file_next(h, buf, RS_FILE_CHUNK, &got, &err) != 0) {
			rs_fail_win("read of the file", err);
			rs_free(buf);
			rs_free(exp);
			CloseHandle(h);
			return 1;
		}
		if (got == 0) {
			break;
		}
		rs_sha256_update(&c, buf, got);
		if (mismatch == UINT64_MAX) {
			size_t at;

			rs_pattern(exp, done, got, o->seed);
			at = rs_first_diff(buf, exp, got);
			if (at < got) {
				mismatch = done + at;
			}
		}
		done += got;
	}
	rs_free(buf);
	rs_free(exp);
	CloseHandle(h);
	rs_sha256_final(&c, sha);
	rs_hex32(hex, sha);
	if (done == 0 && !o->have_size) {
		/* an empty file equals every pattern: a truncated file must not pass for a good one */
		rs_emit("FAIL", "file=%s is empty (give --size 0 when that is what is expected)", o->file);
		return 1;
	}
	if (o->have_size && done != o->size) {
		rs_emit("FAIL", "file=%s has %llu bytes, expected %llu (sha256=%s)", o->file, (unsigned long long)done, (unsigned long long)o->size, hex);
		return 1;
	}
	if (mismatch != UINT64_MAX) {
		rs_emit("FAIL", "file=%s differs from seed %llu at offset %llu (size=%llu sha256=%s)", o->file, (unsigned long long)o->seed,
			(unsigned long long)mismatch, (unsigned long long)done, hex);
		return 1;
	}
	rs_emit("PASS", "file=%s size=%llu seed=%llu sha256=%s read=%s ms=%llu", o->file, (unsigned long long)done, (unsigned long long)o->seed, hex,
		o->cached ? "cached" : "unbuffered", (unsigned long long)(GetTickCount64() - t0));
	return 0;
}

static int cmd_cmp(const rs_opts *o)
{
	HANDLE a, b;
	uint8_t *ba, *bb;
	rs_sha256 ca, cb;
	uint8_t sa[32], sb[32];
	char ha[65], hb[65];
	uint64_t pos = 0, size_a = 0, size_b = 0, diff = UINT64_MAX;
	DWORD ga = 0, gb = 0, err = 0;

	if (o->npos != 2) {
		rs_emit("FAIL", "cmp needs two file names");
		return 2;
	}
	a = rs_open_file_read(o->pos[0], o->cached);
	if (a == INVALID_HANDLE_VALUE) {
		rs_fail_win("open of the first file", GetLastError());
		return 1;
	}
	b = rs_open_file_read(o->pos[1], o->cached);
	if (b == INVALID_HANDLE_VALUE) {
		rs_fail_win("open of the second file", GetLastError());
		CloseHandle(a);
		return 1;
	}
	ba = (uint8_t *)rs_alloc(RS_FILE_CHUNK);
	bb = (uint8_t *)rs_alloc(RS_FILE_CHUNK);
	if (ba == NULL || bb == NULL) {
		rs_free(ba);
		rs_free(bb);
		CloseHandle(a);
		CloseHandle(b);
		rs_emit("FAIL", "out of memory");
		return 1;
	}
	rs_sha256_init(&ca);
	rs_sha256_init(&cb);
	for (;;) {
		size_t common, at;

		if (rs_file_next(a, ba, RS_FILE_CHUNK, &ga, &err) != 0 || rs_file_next(b, bb, RS_FILE_CHUNK, &gb, &err) != 0) {
			rs_fail_win("read", err);
			rs_free(ba);
			rs_free(bb);
			CloseHandle(a);
			CloseHandle(b);
			return 1;
		}
		if (ga == 0 && gb == 0) {
			break;
		}
		rs_sha256_update(&ca, ba, ga);
		rs_sha256_update(&cb, bb, gb);
		size_a += ga;
		size_b += gb;
		common = ga < gb ? ga : gb;
		if (diff == UINT64_MAX) {
			at = rs_first_diff(ba, bb, common);
			if (at < common) {
				diff = pos + at;
			} else if (ga != gb) {
				diff = pos + common; /* one file ends here */
			}
		}
		pos += common;
	}
	rs_free(ba);
	rs_free(bb);
	CloseHandle(a);
	CloseHandle(b);
	rs_sha256_final(&ca, sa);
	rs_sha256_final(&cb, sb);
	rs_hex32(ha, sa);
	rs_hex32(hb, sb);
	if (diff != UINT64_MAX) {
		rs_emit("FAIL", "the files differ at offset %llu (a: size=%llu sha256=%s, b: size=%llu sha256=%s)", (unsigned long long)diff,
			(unsigned long long)size_a, ha, (unsigned long long)size_b, hb);
		return 1;
	}
	rs_emit("PASS", "the files are identical: size=%llu sha256=%s", (unsigned long long)size_a, ha);
	return 0;
}

static int cmd_sha256(const rs_opts *o)
{
	HANDLE h;
	uint8_t *buf;
	rs_sha256 c;
	uint8_t sha[32];
	char hex[65];
	uint64_t done = 0;
	DWORD got = 0, err = 0;

	if (o->npos != 1) {
		rs_emit("FAIL", "sha256 needs one file name");
		return 2;
	}
	h = rs_open_file_read(o->pos[0], o->cached);
	if (h == INVALID_HANDLE_VALUE) {
		rs_fail_win("open of the file", GetLastError());
		return 1;
	}
	buf = (uint8_t *)rs_alloc(RS_FILE_CHUNK);
	if (buf == NULL) {
		CloseHandle(h);
		rs_emit("FAIL", "out of memory");
		return 1;
	}
	rs_sha256_init(&c);
	while (rs_file_next(h, buf, RS_FILE_CHUNK, &got, &err) == 0 && got != 0) {
		rs_sha256_update(&c, buf, got);
		done += got;
	}
	rs_free(buf);
	CloseHandle(h);
	if (err != 0) {
		rs_fail_win("read of the file", err);
		return 1;
	}
	rs_sha256_final(&c, sha);
	rs_hex32(hex, sha);
	rs_emit("PASS", "size=%llu sha256=%s", (unsigned long long)done, hex);
	return 0;
}

static int cmd_selftest(void)
{
	const char *bad = rs_selftest_core();

	if (bad != NULL) {
		rs_emit("FAIL", "%s", bad);
		return 1;
	}
	rs_emit("PASS", "sha256 vectors, pattern, number and range parsing");
	return 0;
}

static void rs_usage(void)
{
	static const char *const text[] = {
		"rbdsmoke - smoke tests for the winrbd data disk (LGPL-2.1-or-later)",
		"",
		"  rbdsmoke find      [--wait S] [--rescan] [--disk N]",
		"  rbdsmoke info      [--disk N] [--expect-size B] [--expect-sector B] [--expect-serial S]",
		"  rbdsmoke scsi      [--disk N] [--expect ready|notready|any] [--expect-size B] [--expect-sector B] [--expect-serial S]",
		"  rbdsmoke online    [--disk N]",
		"  rbdsmoke hash      [--disk N] --ranges OFF:LEN[,OFF:LEN...] [--io B]",
		"  rbdsmoke verify    [--disk N] --ranges ... --seed S [--io B]",
		"  rbdsmoke fill      [--disk N] --ranges ... --seed S [--io B]      (writes: the disk must be online and writable)",
		"  rbdsmoke filegen   --file F --size B --seed S",
		"  rbdsmoke filecheck --file F --seed S [--size B] [--cached]",
		"  rbdsmoke cmp       FILE_A FILE_B [--cached]",
		"  rbdsmoke sha256    FILE [--cached]",
		"  rbdsmoke selftest",
		"",
		"  --step NAME   the step name in the WRB-SMOKE lines (default: the command)",
		"  --log PATH    also append every line to PATH (a file, or COM1 / \\\\.\\COM1)",
		"  --vendor V    the INQUIRY vendor to look for (default WINRBD); '*' with --disk N accepts any disk: LAB USE, to test the tool",
		"                (fill and online, which write, need --disk N whenever the vendor is not WINRBD and whenever two disks match)",
		"  --io B        bytes per request, a multiple of the sector size (default 1M); 0 = one request per range",
		"  numbers       decimal or 0x hex, suffix K M G T (binary), + and - between terms: 4M-512",
		"",
		"Lines: WRB-SMOKE <step> INFO|PASS|FAIL <text>. Exit code 0 = PASS, 1 = FAIL, 2 = wrong arguments.",
	};
	size_t i;

	for (i = 0; i < sizeof text / sizeof text[0]; i++) {
		fprintf(stderr, "%s\n", text[i]);
	}
}

int main(int argc, char **argv)
{
	rs_opts o;
	const char *bad = NULL;
	int rc;

	if (argc < 2) {
		rs_usage();
		return 2;
	}
	g_cmd = argv[1];
	g_step = g_cmd;
	if (rs_parse_args(argc - 2, argv + 2, &o, &bad) != 0) {
		fprintf(stderr, "rbdsmoke: bad argument: %s\n", bad);
		rs_usage();
		return 2;
	}
	if (o.vendor != NULL) {
		if (o.vendor[0] == '\0' || strlen(o.vendor) > 8) {
			fprintf(stderr, "rbdsmoke: --vendor takes 1 to 8 characters or *\n");
			return 2;
		}
		g_vendor = o.vendor;
	}
	if (o.log != NULL && rs_open_log(o.log) != 0) {
		fprintf(stderr, "rbdsmoke: cannot open the log %s (error %lu)\n", o.log, (unsigned long)GetLastError());
		return 2;
	}
	if (strcmp(g_vendor, "*") == 0 && o.disk < 0 && strcmp(g_cmd, "selftest") != 0 && strcmp(g_cmd, "filegen") != 0 &&
	    strcmp(g_cmd, "filecheck") != 0 && strcmp(g_cmd, "cmp") != 0 && strcmp(g_cmd, "sha256") != 0) {
		rs_emit("FAIL", "--vendor * is accepted only together with --disk N");
		if (g_mirror != INVALID_HANDLE_VALUE) {
			CloseHandle(g_mirror);
		}
		return 2;
	}
	if (strcmp(g_cmd, "find") == 0) rc = cmd_find(&o);
	else if (strcmp(g_cmd, "info") == 0) rc = cmd_info(&o);
	else if (strcmp(g_cmd, "scsi") == 0) rc = cmd_scsi(&o);
	else if (strcmp(g_cmd, "online") == 0) rc = cmd_online(&o);
	else if (strcmp(g_cmd, "hash") == 0) rc = cmd_ranges(&o, RS_M_HASH);
	else if (strcmp(g_cmd, "verify") == 0) rc = cmd_ranges(&o, RS_M_VERIFY);
	else if (strcmp(g_cmd, "fill") == 0) rc = cmd_ranges(&o, RS_M_FILL);
	else if (strcmp(g_cmd, "filegen") == 0) rc = cmd_filegen(&o);
	else if (strcmp(g_cmd, "filecheck") == 0) rc = cmd_filecheck(&o);
	else if (strcmp(g_cmd, "cmp") == 0) rc = cmd_cmp(&o);
	else if (strcmp(g_cmd, "sha256") == 0) rc = cmd_sha256(&o);
	else if (strcmp(g_cmd, "selftest") == 0) rc = cmd_selftest();
	else {
		fprintf(stderr, "rbdsmoke: unknown command: %s\n", g_cmd);
		rs_usage();
		rc = 2;
	}
	if (g_mirror != INVALID_HANDLE_VALUE) {
		CloseHandle(g_mirror);
	}
	return rc;
}

#endif /* _WIN32 */
