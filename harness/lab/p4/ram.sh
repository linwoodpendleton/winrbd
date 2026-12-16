#!/bin/bash
# SPDX-License-Identifier: MIT
# ram.sh - the RAM disk of the lab box as the lab uses it (Phase 4 part C, design 29.2): one block of lines to keep before and after a run.
#   ram.sh            prints the RAM disk's size and use, the OSD disk files of the lab VM (bytes allocated in the RAM disk, virtual size), the other big files, and the cluster's raw use
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../p3b/lib.sh"
p3b_need_box
echo "ram-disk: $(df -B1 --output=size,used,avail "$P3B_RAM" | tail -n 1 | awk '{printf "size %.1f GiB, used %.1f GiB, free %.1f GiB", $1/2^30, $2/2^30, $3/2^30}')"
tot=0
for f in "$P3B_RAM"/lab-p2/*.qcow2; do
    [ -f "$f" ] || continue
    a=$(du -B1 "$f" | cut -f1); v=$(qemu-img info -U --output=json "$f" 2>/dev/null | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["virtual-size"])' 2>/dev/null || echo 0)
    printf 'file %-10s allocated %6.2f GiB of %5.1f GiB virtual\n' "$(basename "$f")" "$(echo "$a" | awk '{print $1/2^30}')" "$(echo "$v" | awk '{print $1/2^30}')"
    case $(basename "$f") in osd*) tot=$(( tot + a ));; esac
done
echo "osd-files-allocated: $(echo "$tot" | awk '{printf "%.2f GiB", $1/2^30}')"
for f in "$P3B_RAM"/p4/*.raw "$P3B_RAM"/w11/overlay.qcow2 "$P3B_RAM"/w11-*/overlay.qcow2; do
    [ -e "$f" ] || continue
    printf 'other %s %s allocated\n' "$(basename "$f")" "$(du -h "$f" | cut -f1)"
done
echo "load: $(p3b_load)"
LABVM=${P4_LABVM:-$HERE/../p3b/lab-vm.sh}
"$LABVM" ssh 'sudo ceph df 2>/dev/null | head -n 4; sudo ceph osd df 2>/dev/null | tail -n 9' 2>/dev/null || echo "(the lab VM does not answer)"
