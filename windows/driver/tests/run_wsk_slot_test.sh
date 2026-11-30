#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# run_wsk_slot_test.sh - build and run the host test of the WSK shim's pure part (wrb_wsk_slot.c) with every compiler given
# (default: gcc and clang), plain and with ASan + UBSan, at -O0 and -O2, warnings as errors. No Windows, no network.
#   usage: run_wsk_slot_test.sh [compiler ...]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src="$here/../src"
core="$here/../../../core/include"
out=$(mktemp -d "${TMPDIR:-/tmp}/wrb_wsk_slot.XXXXXX")
trap 'rm -rf "$out"' EXIT
[ $# -gt 0 ] || set -- gcc clang
rc=0
for cc in "$@"; do
	command -v "$cc" >/dev/null 2>&1 || { echo "run_wsk_slot_test: $cc not found, skipped"; continue; }
	for opt in -O0 -O2; do
		for san in "" "-fsanitize=address,undefined -fno-sanitize-recover=undefined"; do
			# shellcheck disable=SC2086
			"$cc" -std=c99 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror $opt $san -g \
				-I"$src" -I"$core" "$here/wrb_wsk_slot_test.c" "$src/wrb_wsk_slot.c" -o "$out/t" || { rc=1; continue; }
			echo "run_wsk_slot_test: $cc $opt ${san:+sanitizers}"
			"$out/t" || rc=1
		done
	done
done
exit $rc
