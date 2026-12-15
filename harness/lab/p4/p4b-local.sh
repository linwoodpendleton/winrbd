#!/bin/bash
# SPDX-License-Identifier: MIT
# p4b-local.sh - Phase 4 part B: boot an injected image from a LOCAL (AHCI) disk, as m2-run.sh --mode local, but from a raw target through a throwaway qcow2 overlay,
# so that the same target can be booted again. Used for the ordering experiments (design 28.5): the system disk does not depend on the network, so the boot
# always ends, and the driver log, ntbtlog and the Kernel-PnP events say when the adapter started relative to the network.
#   p4b-local.sh TARGET.raw OUTDIR [m2-run.sh options]
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../p3b/lib.sh"
p3b_need_box
t=${1:?TARGET.raw}; out=${2:?OUTDIR}; shift 2
case $(readlink -f "$t") in "$P3B_RAM"/*) ;; *) p3b_die "$t is not below $P3B_RAM";; esac
ov=$P3B_RAM/p4/local-overlay.qcow2
rm -f "$ov"
qemu-img create -q -f qcow2 -b "$t" -F raw "$ov"
trap 'rm -f "$ov"' EXIT
"$HERE/m2-run.sh" --mode local --disk "$ov" --out "$out" "$@"
