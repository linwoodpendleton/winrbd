#!/bin/bash
# SPDX-License-Identifier: MIT
# image.sh - raw disk images for the Phase 4 runs, on the lab box (no root: plain files and sgdisk, which works on a file).
#
#   image.sh raw-from SRC OUT.raw GIB   convert the guest disk SRC (any format qemu-img reads, usually the qcow2 overlay of a stopped guest) to a
#                                        sparse raw file of GIB GiB: the disk's last partition must end below GIB GiB (prep-image.ps1 makes it so);
#                                        the backup GPT is moved to the new end (sgdisk -e) and the table verified (sgdisk -v)
#   image.sh guid FILE                  print the disk GUID of a GPT raw image
#   image.sh set-guid FILE GUID         set the disk GUID (both GPT headers are rewritten): the offline-injection guest needs the target disk to
#                                        differ from its own boot disk, because Windows puts a disk with the same GUID offline; the original
#                                        GUID is restored afterwards, the BCD names the disk by it
#   image.sh part-guids FILE            print "N GUID" for every partition's unique GUID
#   image.sh set-part-guid FILE N GUID  set the unique GUID of partition N
#   image.sh isolate FILE               print a "restore" line (disk and partition GUIDs, for `image.sh restore`) and give the disk and every partition a
#                                        random GUID: Windows regenerates the partition GUIDs of a second disk that has the same ones as its own boot disk,
#                                        and the BCD of the image names the OS partition by its GUID, so a booted image whose GUIDs changed does not boot
#   image.sh restore FILE GUIDS...      put back what `isolate` printed (the arguments after "restore:")
#   image.sh sha FILE                   sha256 of the whole image (a long read: use for the record, not in a loop)
#   image.sh copy SRC DST               sparse copy (cp --sparse=always)
#
# Every file must be below $P3B_RAM (the RAM tmpfs of the lab box): these images are writable VM disks.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../p3b/lib.sh
if [ -f "$HERE/../p3b/lib.sh" ]; then . "$HERE/../p3b/lib.sh"; else . "$HERE/lib.sh"; fi
p3b_need_box
inram() { case $(readlink -f "$1") in "$P3B_RAM"/*) ;; *) p3b_die "$1 is not below $P3B_RAM" ;; esac; }
case ${1:-} in
  raw-from)
    src=${2:?SRC}; out=${3:?OUT.raw}; gib=${4:?GIB}
    inram "$out"; [ ! -e "$out" ] || p3b_die "$out exists"
    [[ $gib =~ ^[0-9]{1,3}$ ]] || p3b_die "GIB must be a number"
    qemu-img convert -f "$(qemu-img info --output=json "$src" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["format"])')" -O raw -S 4096 "$src" "$out"
    truncate -s "${gib}G" "$out"
    sgdisk -e "$out" >/dev/null
    sgdisk -v "$out" | tail -n 4
    sgdisk -p "$out" | sed -n '1,4p;/^Number/,$p'
    du -h "$out" | cut -f1 | sed 's/^/data on tmpfs: /' ;;
  guid) sgdisk -p "${2:?FILE}" | awk '/^Disk identifier/{print $NF}' ;;
  set-guid) inram "${2:?FILE}"; sgdisk -U "${3:?GUID}" "$2" >/dev/null; sgdisk -v "$2" | tail -n 2; sgdisk -p "$2" | awk '/^Disk identifier/{print}' ;;
  part-guids) sgdisk -p "${2:?FILE}" | awk '$1 ~ /^[0-9]+$/ {print $1}' | while read -r n; do printf '%s %s\n' "$n" "$(sgdisk -i "$n" "$2" | awk -F': ' '/Partition unique GUID/{print $2}')"; done ;;
  set-part-guid) inram "${2:?FILE}"; sgdisk -u "${3:?N}:${4:?GUID}" "$2" >/dev/null ;;
  isolate)
    f=${2:?FILE}; inram "$f"
    r="$("$0" guid "$f")"; for n in $("$0" part-guids "$f" | cut -d' ' -f1); do r="$r $n:$("$0" part-guids "$f" | awk -v n="$n" '$1==n{print $2}')"; done
    sgdisk -U "$(cat /proc/sys/kernel/random/uuid)" "$f" >/dev/null
    for n in $("$0" part-guids "$f" | cut -d' ' -f1); do sgdisk -u "$n:$(cat /proc/sys/kernel/random/uuid)" "$f" >/dev/null; done
    echo "restore: $r" ;;
  restore)
    f=${2:?FILE}; inram "$f"; shift 2
    sgdisk -U "$1" "$f" >/dev/null; shift
    for g in "$@"; do sgdisk -u "${g%%:*}:${g#*:}" "$f" >/dev/null; done
    sgdisk -v "$f" | tail -n 2 ;;
  sha) sha256sum "${2:?FILE}" ;;
  copy) inram "${3:?DST}"; cp --sparse=always "${2:?SRC}" "$3"; du -h "$3" | cut -f1 ;;
  *) sed -n '2,17p' "$0"; exit 2 ;;
esac
