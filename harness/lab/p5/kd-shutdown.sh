#!/bin/bash
# SPDX-License-Identifier: MIT
# kd-shutdown.sh - Phase 5 part C, follow-up of 2026-12-17 (design 31.9): ONE boot of the cluster image `p4-NAME` (an image made with `p5-image.sh --kd`, so that its BCD has kernel
# debugging over COM1) with Microsoft's kernel debugger attached, the verified workload, and the shutdown or restart; kd-s2-drive.sh sets the breakpoints of KD_SETUP while the guest is
# idle. The debugger's whole transcript is DIR/kd-TAG.log. The debugger guest (`../p4/kdctl.sh guest-start` and `install`, WinDbg from Microsoft's download point into that throwaway guest
# only) must be running.
#
#   kd-shutdown.sh --name NAME --tag TAG --out DIR --setup FILE [--mode shutdown|restart] [--first] [--mem MB]
#   --first   the cluster image does not exist yet: import the raw image $P3B_RAM/p4/NAME.raw first (`p4b-pxe.sh --reuse-raw`); without it `--reuse-image` boots the image the last run left
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
P4=$HERE/../p4
. "$HERE/../p3b/lib.sh"
p3b_need_box
name="" tag="" out="" setup="" mode=shutdown first=0 mem=3072
while [ $# -gt 0 ]; do case $1 in
  --name) name=$2; shift 2;; --tag) tag=$2; shift 2;; --out) out=$2; shift 2;; --setup) setup=$2; shift 2;; --mode) mode=$2; shift 2;; --first) first=1; shift;; --mem) mem=$2; shift 2;;
  *) p3b_die "unknown option $1";; esac; done
[ -n "$name" ] && [ -n "$tag" ] && [ -n "$out" ] && [ -f "$setup" ] || p3b_die "usage: see the header"
[[ $tag =~ ^[A-Za-z0-9]{1,12}$ ]] || p3b_die "TAG: letters and digits"
KDSOCK=${KD_SOCK:-$P3B_RAM/p4/kd/kd.sock}
src=(--reuse-image)
[ "$first" = 0 ] || src=(--reuse-raw)
mkdir -p "$out"
"$P4/kdctl.sh" start "$tag" | tail -n 1
rc=0
KD_TAG=$tag KD_SETUP=$setup S2_MODE=$mode S2_ETW=0 S2_SECS=${S2_SECS:-30} S2_WAIT=${S2_WAIT:-300} \
    "$P4/p4b-pxe.sh" --name "$name" "${src[@]}" --keep-image --kd "$KDSOCK" --out "$out" --mem "$mem" --secs 900 \
    --drive "$HERE/kd-s2-drive.sh" --drive-secs 1500 > "$out.run" 2>&1 || rc=$?
"$P4/kdctl.sh" log "$tag" "$out/kd-$tag.log" || true
"$P4/kdctl.sh" stop | tail -n 1
echo "kd-shutdown: rc $rc; $(cat "$out/shutdown.txt" 2>/dev/null || echo 'no shutdown.txt'); transcript $(wc -l < "$out/kd-$tag.log" 2>/dev/null || echo 0) lines"
exit "$rc"
