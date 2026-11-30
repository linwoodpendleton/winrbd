/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * pure_test.c - host test for the portable half of rbdsmoke.c (SHA-256, the seeded pattern, the number and range parsers).
 *
 * It includes the tool's source file: on a non-Windows host only part 1 is compiled, which is the point. The program has two uses:
 *   pure_test                       run the built-in self test (the same one "rbdsmoke selftest" runs) and a few more checks
 *   pure_test pattern SEED OFF LEN  print the SHA-256 of the pattern bytes [OFF, OFF+LEN) of the stream SEED, so run.sh can
 *                                   compare it with an independent implementation (Python's hashlib and a SplitMix64 written
 *                                   there); numbers take the tool's own expression syntax
 */
#include "../rbdsmoke.c"

#include <stdlib.h>

static int fail(const char *what)
{
	fprintf(stderr, "pure_test: FAIL %s\n", what);
	return 1;
}

static int check_selftest(void)
{
	const char *bad = rs_selftest_core();

	if (bad != NULL) {
		return fail(bad);
	}
	return 0;
}

/* streaming the pattern through the hash in odd-sized pieces equals hashing one big buffer */
static int check_piecewise(void)
{
	enum { N = 70000 };
	uint8_t *whole = (uint8_t *)malloc(N);
	uint8_t piece[1000];
	rs_sha256 a, b;
	uint8_t ha[32], hb[32];
	size_t done = 0, step = 1;

	if (whole == NULL) {
		return fail("malloc");
	}
	rs_pattern(whole, 4194304u - 512u, N, 12345);
	rs_sha256_init(&a);
	rs_sha256_update(&a, whole, N);
	rs_sha256_final(&a, ha);
	rs_sha256_init(&b);
	while (done < N) {
		size_t m = step < sizeof piece ? step : sizeof piece;

		if (m > N - done) {
			m = N - done;
		}
		rs_pattern(piece, 4194304u - 512u + done, m, 12345);
		rs_sha256_update(&b, piece, m);
		done += m;
		step = step * 3u % 997u + 1u;
	}
	rs_sha256_final(&b, hb);
	free(whole);
	if (memcmp(ha, hb, 32) != 0) {
		return fail("piecewise pattern hash");
	}
	return 0;
}

/* different seeds and different positions give different bytes (a pattern that ignored either would pass the checks above) */
static int check_distinct(void)
{
	uint8_t a[64], b[64], c[64];

	rs_pattern(a, 0, sizeof a, 1);
	rs_pattern(b, 0, sizeof b, 2);
	rs_pattern(c, 512, sizeof c, 1);
	if (memcmp(a, b, sizeof a) == 0) {
		return fail("seed ignored");
	}
	if (memcmp(a, c, sizeof a) == 0) {
		return fail("position ignored");
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc == 5 && strcmp(argv[1], "pattern") == 0) {
		uint64_t seed, off, len, i;
		rs_sha256 c;
		uint8_t h[32];
		char hex[65];
		uint8_t buf[4096];

		if (rs_parse_expr(argv[2], strlen(argv[2]), &seed) != 0 || rs_parse_expr(argv[3], strlen(argv[3]), &off) != 0 ||
		    rs_parse_expr(argv[4], strlen(argv[4]), &len) != 0) {
			return fail("arguments");
		}
		rs_sha256_init(&c);
		for (i = 0; i < len;) {
			size_t m = (len - i > sizeof buf) ? sizeof buf : (size_t)(len - i);

			rs_pattern(buf, off + i, m, seed);
			rs_sha256_update(&c, buf, m);
			i += m;
		}
		rs_sha256_final(&c, h);
		rs_hex32(hex, h);
		printf("%s\n", hex);
		return 0;
	}
	if (check_selftest() || check_piecewise() || check_distinct()) {
		return 1;
	}
	printf("pure_test: ok\n");
	return 0;
}
