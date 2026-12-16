#!/bin/bash
# SPDX-License-Identifier: MIT
# stage-inject.sh - run ONE stage of guest/inject.ps1 on the target image in the tool guest (the throwaway Windows guest of ../p3b/w11.sh with the target as its
# second disk), then put the target image back as it should boot. Used to bisect a boot problem of the injected image: every stage leaves a copy.
#
#   stage-inject.sh TARGET.raw STAGE [MODE [EXPMIB]]      STAGE is dism, reg, bcd or all; MODE ram|ivshmem|rbd|handoff (default ivshmem), EXPMIB (default 32768)
#   stage-inject.sh TARGET.raw hive KEY NAME VALUE       one DWORD in the offline SYSTEM hive (guest/hive-set.ps1), e.g. Services\\e1i68x64 Start 0
#   stage-inject.sh TARGET.raw run 'COMMAND'              any command line in the tool guest with the target as its second disk (guest/*.ps1 and ../p3b/guest/sign.ps1 are in C:\\lab\\p4)
#   stage-inject.sh TARGET.raw fresh PREP.raw             TARGET.raw becomes a sparse copy of the prepared image (nothing is injected)
#
# The target's disk GUID and partition GUIDs are changed while the tool guest has it (a second disk with its own boot disk's GUID goes offline; partitions with
# its own GUIDs get new ones) and restored afterwards. Uses ../p3b/w11.sh (start --reuse: the tool guest's overlay already has the signed package and the online template install).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../p3b/lib.sh"
p3b_need_box
target=${1:?TARGET.raw}; stage=${2:?STAGE}
IMG=$HERE/image.sh
if [ "$stage" = fresh ]; then
    prep=${3:?PREP.raw}
    # the target is deleted below: it must be inside the RAM disk before anything is removed (image.sh copy checks again)
    case $(readlink -f "$target") in "$P3B_RAM"/*) ;; *) p3b_die "$target is not below $P3B_RAM" ;; esac
    rm -f "$target"; "$IMG" copy "$prep" "$target"; exit 0
fi
mode=${3:-ivshmem}; mib=${4:-32768}
extra_ps=${P4_INJECT_ARGS:-}      # more arguments of inject.ps1, e.g. "-Monitors 10.77.0.10 -User U -Pool P -Image I -KeyFile C:\\lab\\p4\\u.keyring" (mode rbd)
guestcmd="powershell -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\p4\\inject.ps1 -Mode $mode -ExpMiB $mib -Stage $stage -Pkg ${P4_PKG:-C:\\lab\\p4\\pkg\\LabBootExp} $extra_ps"
if [ "$stage" = run ]; then guestcmd=$3; fi
if [ "$stage" = hive ]; then guestcmd="powershell -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\p4\\hive-set.ps1 -Key $3 -Name $4 -Value $5"; fi
# disk GUID AND partition GUIDs: Windows regenerates the partition GUIDs of a second disk whose GUIDs equal its own boot disk's, and the image's BCD names the
# OS partition by GUID (found the hard way: an image injected without this hangs in the boot manager). `isolate` prints what `restore` needs.
restore=$("$IMG" isolate "$target" | sed -n 's/^restore: //p')
[ -n "$restore" ] || p3b_die "could not read the GUIDs of $target"
W=$HERE/../p3b/w11.sh
# from here on the target has random GUIDs: whatever fails below, they are put back and the tool guest is stopped (best effort)
# shellcheck disable=SC2086
trap '"$W" stop >/dev/null 2>&1 || true; "$IMG" restore "$target" $restore' EXIT
export W11_EXTRA="-drive if=none,id=tgt,file=$target,format=raw,discard=unmap -device ide-hd,drive=tgt,bus=ahci.1,serial=P4TARGET"
"$W" start --reuse --wait | tail -n 1
"$W" put "$HERE"/guest/*.ps1 "$HERE"/../p5/guest/*.ps1 "$HERE/../p3b/guest/sign.ps1" "$HERE/../../../windows/tools/winrbd-config.ps1" C:/lab/p4/    # sign-pkg.ps1 calls the sign.ps1 of part B (C:\lab\p4\sign.ps1)
# P4_KEYFILE: a mode-600 file with the throwaway user's key, for `-ExtraConfig '-KeyFile C:\lab\p4\u.key'` (the key stays in this throwaway guest and its RAM-disk overlay)
if [ -n "${P4_KEYFILE:-}" ]; then "$W" put "$P4_KEYFILE" C:/lab/p4/u.key; fi
rc=0
"$W" ssh "$guestcmd" | tee "${P4_INJECT_LOG:-/dev/null}" | grep -v 'bcd:' | cut -c1-220 || rc=$?
if [ -n "${P4_AFTER:-}" ]; then "$W" ssh "$P4_AFTER" | cut -c1-220 || rc=$?; fi    # a second command in the same session (e.g. guest/net-static.ps1)
# the throwaway user's key must not stay in the reused overlay of the tool guest (it is a lab user in a RAM disk, but later runs sign other packages there)
if [ -n "${P4_KEYFILE:-}" ]; then "$W" ssh "powershell -NoProfile -Command Remove-Item -Force -ErrorAction SilentlyContinue C:\\lab\\p4\\u.key" >/dev/null 2>&1 || true; fi
"$W" stop | tail -n 1
exit $rc
