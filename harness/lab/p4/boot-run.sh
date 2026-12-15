#!/bin/bash
# SPDX-License-Identifier: MIT
# boot-run.sh - Phase 4 part A, milestone 1: boot a QEMU guest through iPXE `sanboot rbd://...` into a Windows image on RBD and record how far
# it gets. One guest per run, no local disk, a PXE guest of harness/lab/p2/qemu (UEFI: run-uefi-pxe.sh, BIOS: run-bios-pxe.sh) with a sampler
# that takes a QMP screendump every few seconds, because a Windows that loses its disk shows a stop screen for only a moment and then restarts.
#
#   boot-run.sh --fw uefi|bios --image NAME --user U --key-file F --out DIR [--ipxe-dir D] [--secs 420] [--every 4] [--mem 4096] [--cpus 4]
#               [--opt N=V ...] [--ip 10.77.0.2X] [--extra-arg ARG ...]
#
# NAME is an image of the pool winrbd-boot (cluster.sh import). Output in DIR: command.txt, console.log (the serial line: iPXE and the driver
# markers WRRUN-*, the 5-second counters of an RBD_STACK_MONITOR build), result.txt (the RESULT line of the run script), shots/*.png (a frame is
# written when the screen changed), shots.txt (second -> hash -> file). The key is never printed or kept: the run script deletes its copy.
set -u -o pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../p3b/lib.sh"
p3b_need_box
Q=$HERE/../p2/qemu
fw=uefi image="" user="" keyf="" out="" ipxe_dir="" secs=420 every=4 mem=4096 cpus=4 ip=10.77.0.31
opts=() extra=()
while [ $# -gt 0 ]; do case $1 in
  --fw) fw=$2; shift 2;; --image) image=$2; shift 2;; --user) user=$2; shift 2;; --key-file) keyf=$2; shift 2;; --out) out=$2; shift 2;;
  --ipxe-dir) ipxe_dir=$2; shift 2;; --secs) secs=$2; shift 2;; --every) every=$2; shift 2;; --mem) mem=$2; shift 2;; --cpus) cpus=$2; shift 2;;
  --opt) opts+=(--opt "$2"); shift 2;; --ip) ip=$2; shift 2;; --extra-arg) extra+=(--qemu-arg "$2"); shift 2;;
  *) p3b_die "unknown option $1";; esac; done
[ -n "$image" ] && [ -n "$user" ] && [ -n "$keyf" ] && [ -n "$out" ] || p3b_die "usage: see the header"
case $fw in uefi) run=$Q/run-uefi-pxe.sh; bin=ipxe.efi;; bios) run=$Q/run-bios-pxe.sh; bin=ipxe-stub.pxe;; *) p3b_die "--fw uefi|bios";; esac
export P2Q_WORK=${P2Q_WORK:-$P3B_RAM/p4/q}
[ -n "$ipxe_dir" ] || ipxe_dir=$P2Q_WORK/ipxe
[ -f "$ipxe_dir/$bin" ] || p3b_die "no $ipxe_dir/$bin"
mkdir -p "$out/shots"; chmod 700 "$out"
cmd=("$run" --pool winrbd-boot --image "$image" --user "$user" --key-file "$keyf" --ip "$ip" --action sanboot --expect none --stay --timeout "$secs"
     --cpus "$cpus" --mem "$mem" --ipxe-dir "$ipxe_dir" "${opts[@]}" "${extra[@]}")
printf '%q ' "${cmd[@]}" > "$out/command.txt"; echo >> "$out/command.txt"
p3b_load > "$out/box-load-before.txt"
"${cmd[@]}" > "$out/run.out" 2> "$out/run.err" &
rpid=$!
sock=$P2Q_WORK/s/$rpid.sock
# one persistent QMP connection samples the screen (shots.py) until the guest is gone
python3 -I "$HERE/shots.py" "$sock" "$out/shots" "$every" "$((secs + 60))" &
spid=$!
wait $rpid; rc=$?
kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null

echo "$rc" > "$out/exit-status.txt"
grep '^RESULT' "$out/run.out" > "$out/result.txt" 2>/dev/null || true
# the console log of the run is kept by the run script under P2Q_WORK/logs/*.console
latest=$(ls -t "$P2Q_WORK"/logs/*.console 2>/dev/null | head -n 1); [ -n "$latest" ] && cp "$latest" "$out/console.log"
p3b_load > "$out/box-load-after.txt"
cat "$out/result.txt" 2>/dev/null; echo "exit $rc, $(grep -c . "$out/shots/shots.txt" 2>/dev/null || echo 0) distinct frames"
