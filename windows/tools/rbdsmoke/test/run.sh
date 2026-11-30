#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# run.sh - build and run the host test of rbdsmoke's portable half with gcc and clang (plain and with ASan + UBSan), and compare the
# pattern bytes with an independent implementation (Python: hashlib and a SplitMix64 written from the definition in rbdsmoke.c).
#
#   windows/tools/rbdsmoke/test/run.sh [work-dir]      work-dir defaults to a fresh mktemp -d, removed at the end
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=${1:-}
if [ -z "$work" ]; then
	work=$(mktemp -d "${TMPDIR:-/tmp}/rbdsmoke_test.XXXXXX")
	trap 'rm -rf "$work"' EXIT
else
	mkdir -p "$work"
fi

cflags="-std=c99 -O2 -Wall -Wextra -Werror -Wshadow -Wconversion -Wstrict-prototypes"
fail=0
for cc in gcc clang; do
	command -v "$cc" >/dev/null 2>&1 || { echo "run.sh: $cc not found, skipped"; continue; }
	for san in "" "-fsanitize=address,undefined -fno-sanitize-recover=all"; do
		exe="$work/pure_test_${cc}_$(echo "$san" | tr -c 'a-z' '_' | cut -c1-8)"
		# shellcheck disable=SC2086
		if ! "$cc" $cflags $san -o "$exe" "$here/pure_test.c"; then echo "run.sh: build failed: $cc $san"; fail=1; continue; fi
		if ! "$exe"; then echo "run.sh: test failed: $cc $san"; fail=1; fi
	done
done

# the independent check: the same ranges through Python
exe=$(ls "$work"/pure_test_* 2>/dev/null | head -n 1)
if [ -n "$exe" ]; then
	if ! python3 - "$exe" <<'PY'
import hashlib, struct, subprocess, sys
exe = sys.argv[1]
M = (1 << 64) - 1
def word(seed, i):
    z = (seed + (i + 1) * 0x9E3779B97F4A7C15) & M
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M
    return z ^ (z >> 31)
def pattern(seed, off, n):
    out = bytearray()
    first = off >> 3
    last = (off + n - 1) >> 3
    for i in range(first, last + 1):
        out += struct.pack("<Q", word(seed, i))
    skip = off & 7
    return bytes(out[skip:skip + n])
cases = [(0, 0, 512), (1, 4 * 1048576 - 512, 2621440), (0xdeadbeef, 1000, 7), (42, 8 * 1048576 - 3, 1048576 + 5), (7, 0, 1)]
bad = 0
for seed, off, n in cases:
    want = hashlib.sha256(pattern(seed, off, n)).hexdigest()
    got = subprocess.check_output([exe, "pattern", str(seed), str(off), str(n)]).decode().strip()
    if want != got:
        print("MISMATCH seed=%d off=%d len=%d want=%s got=%s" % (seed, off, n, want, got))
        bad = 1
print("python cross-check:", "FAIL" if bad else "ok (%d ranges)" % len(cases))
sys.exit(bad)
PY
	then fail=1; fi
fi
[ "$fail" -eq 0 ] && echo "run.sh: all ok" || { echo "run.sh: FAILED"; exit 1; }
