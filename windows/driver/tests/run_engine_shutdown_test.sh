#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# run_engine_shutdown_test.sh - build and run the host test of the request lifetime after the adapter's shutdown function (wrb_engine_calc.h, design 31.2) with every
# compiler given (default: gcc and clang), plain and with ASan + UBSan, at -O0 and -O2. The kernel headers are the harness's shim (harness/test/win_kshim.h), put behind
# stub header files in a temporary directory the way harness/CMakeLists.txt does it. No Windows, no network, no CMake.
#   usage: run_engine_shutdown_test.sh [compiler ...]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src="$here/../src"
core="$here/../../../core/include"
shim="$here/../../../harness/test"
out=$(mktemp -d "${TMPDIR:-/tmp}/wrb_engine_shutdown.XXXXXX")
trap 'rm -rf "$out"' EXIT
for k in ntddk storport srbhelper ntddscsi ntintsafe ntstrsafe; do
	printf '#include "win_kshim.h"\n' > "$out/$k.h"
done
[ $# -gt 0 ] || set -- gcc clang
rc=0
for cc in "$@"; do
	command -v "$cc" >/dev/null 2>&1 || { echo "run_engine_shutdown_test: $cc not found, skipped"; continue; }
	for opt in -O0 -O2; do
		for san in "" "-fsanitize=address,undefined -fno-sanitize-recover=undefined"; do
			# shellcheck disable=SC2086
			"$cc" -std=gnu99 -Wall -Wextra -Werror -Wno-multichar -Wno-unknown-pragmas -Wno-ignored-pragmas -Wno-unused-function $opt $san -g \
				-I"$out" -I"$shim" -I"$src" -I"$core" "$here/wrb_engine_shutdown_test.c" -o "$out/t" || { rc=1; continue; }
			echo "run_engine_shutdown_test: $cc $opt ${san:+sanitizers}"
			"$out/t" || rc=1
		done
	done
done
exit $rc
