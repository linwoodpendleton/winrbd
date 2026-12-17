#!/bin/bash
# SPDX-License-Identifier: MIT
# p5-image.sh - Phase 5 part A (design 30.4): one injected boot image for the network-floor experiments, as a raw file on the box: the image of Phase 4 part C's recipe (handoff mode,
# the late load group, a boot-start afd.sys, the boot NIC boot-start with its static address, AttachWaitMs from the driver's default of 60 s) plus, on request,
#   --etw        an ETW AutoLogger session (guest/etw-inject.ps1: Microsoft-Windows-TCPIP, -NDIS, -Kernel-PnP, -NetworkProfile) that records this boot
#   --kd         kernel debugging over COM1 in the image's BCD (p4b-image.sh --kd)
#   --kd-net "IP PORT KEYFILE B.D.F"   kernel debugging over the network (KDNET, design 31.10) on the NIC at PCI B.D.F: the host and port of the debugger, the key from a mode-600 file (p4b-image.sh --kd-net)
#   --hive 'KEY NAME VALUE'   one DWORD of the offline SYSTEM hive (guest/hive-set.ps1 -Key KEY -Name NAME -Value VALUE), repeatable: THE ONE CHANGE of an experiment
#   --from RAW   start from this raw image (a copy; the first stage, the injection, is skipped): a variant of an image that was made before
#   --pagefile MB    (step 2, design 30.9) a fixed pagefile of MB MiB on C: (guest/h-inject.ps1)
#   --verifier FLAGS Driver Verifier settings for winrbd.sys only, FLAGS in hex (what `verifier /flags FLAGS /driver winrbd.sys` writes), --storport-verify: Storport Verification (VerifyLevel 1), --no-auto-reboot: a bugcheck stays on the screen
#   --pkg DIR    the signed package in the tool guest (default C:\lab\p4\pkg\LabRelease)
# The image goes to --out (below $P3B_RAM); import and boot are `../p4/p4b-pxe.sh --reuse-raw`.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../p3b/lib.sh"
p3b_need_box
P4=$HERE/../p4
out="" etw=0 kd=0 kdnet="" pagefile=0 verifier="" spv=0 nar=0 from="" pkg='C:\lab\p4\pkg\LabRelease' hives=()
while [ $# -gt 0 ]; do case $1 in
  --out) out=$2; shift 2;; --etw) etw=1; shift;; --kd) kd=1; shift;; --kd-net) kdnet=$2; shift 2;; --hive) hives+=("$2"); shift 2;; --from) from=$2; shift 2;; --pagefile) pagefile=$2; shift 2;; --verifier) verifier=$2; shift 2;; --storport-verify) spv=1; shift;; --no-auto-reboot) nar=1; shift;; --pkg) pkg=$2; shift 2;;
  *) p3b_die "unknown option $1";; esac; done
[ -n "$out" ] || p3b_die "usage: see the header"
case $(readlink -f "$(dirname "$out")") in "$P3B_RAM"/*) ;; *) p3b_die "--out must be below $P3B_RAM";; esac
if [ -n "$from" ]; then
    "$P4/image.sh" copy "$from" "$out"
else
    a=(--prep "$P3B_RAM/p4/prep.raw" --out "$out" --mode handoff --pkg "$pkg" --attach-wait 60000 --load-group 'winrbd late' --tag 1 --nic "52:54:00:77:12:97,10.77.0.97" --svc Afd=0 --log "$out.inject.log")
    [ "$kd" = 0 ] || a+=(--kd)
    [ -z "$kdnet" ] || a+=(--kd-net "$kdnet")
    "$P4/p4b-image.sh" "${a[@]}"
fi
if [ "$etw" = 1 ]; then
    "$P4/stage-inject.sh" "$out" run 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\lab\p4\etw-inject.ps1' | cut -c1-200
fi
for h in "${hives[@]+"${hives[@]}"}"; do
    read -r k n v <<< "$h"
    [[ $k =~ ^[A-Za-z0-9_\\.{}-]{1,120}$ && $n =~ ^[A-Za-z0-9_]{1,60}$ && $v =~ ^[0-9]{1,10}$ ]] || p3b_die "--hive 'KEY NAME VALUE': plain names and a number"
    "$P4/stage-inject.sh" "$out" hive "$k" "$n" "$v" | cut -c1-200
done
if [ "$pagefile" != 0 ] || [ -n "$verifier" ]; then
    [[ $pagefile =~ ^[0-9]{1,5}$ && $verifier =~ ^(0x)?[0-9A-Fa-f]{0,8}$ ]] || p3b_die "--pagefile MB, --verifier HEXFLAGS"
    hargs=""
    [ "$pagefile" = 0 ] || hargs="$hargs -PageFileMB $pagefile"
    [ -z "$verifier" ] || hargs="$hargs -VerifierFlags $verifier"
    [ "$spv" = 0 ] || hargs="$hargs -StorportVerify"
    [ "$nar" = 0 ] || hargs="$hargs -NoAutoReboot"
    "$P4/stage-inject.sh" "$out" run "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\p4\\h-inject.ps1$hargs" | cut -c1-220
fi
echo "image: $out ($(du -h "$out" | cut -f1) of data)"
