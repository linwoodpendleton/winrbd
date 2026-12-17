#!/bin/bash
# SPDX-License-Identifier: MIT
# p4b-image.sh - Phase 4 part B: make one injected boot image from the prepared image (prep.raw), in the throwaway tool guest, and print what was written.
#
#   p4b-image.sh --prep PREP.raw --out TARGET.raw --mode handoff|rbd [options]
#     --pkg DIR            the signed package in the tool guest (default C:\lab\p4\pkg\LabRelease)
#     --attach-wait MS     Parameters\AttachWaitMs (default 0)          --open-timeout MS   Parameters\OpenTimeoutMs (default 240000)
#     --load-group NAME    the service's Group (appended to ServiceGroupOrder\List when not in it), with --tag N
#     --registry-key FILE  put the key in Parameters\Secret\Key from FILE (a mode-600 key file on this box) instead of carrying it in the rBFT table
#     --rbd "M U P I KEYFILE"  (mode rbd) monitors, user, pool, image and the key file: the cluster configuration in the registry, as part A did
#     --nic MAC,IP[,PREFIX]    the boot NIC: its miniport boot-start, its static address, no gateway (guest/nic-inject.ps1); --nic-boot-flags N; --nic-start 3 (control)
#     --exp 'ExpAttachMode=1,...'  lab-only DWORDs of Parameters (the LabBootExp flavour reads them: wrb_attachexp.c)
#     --svc 'Afd=0,...'    the start type of other services of the image (guest/nic-inject.ps1 -Services; needs --nic)
#     --kd-net "IP PORT KEYFILE B.D.F"   (Phase 5 part C, design 31.10) kernel debugging over the network (KDNET) on the NIC at PCI B.D.F; the key is read from the mode-600 file KEYFILE
#     --kd                 (Phase 4 part C) the image's BCD gets kernel debugging over COM1 (`debug on`, serial, 115200): inject.ps1 -KernelDebug serial
#     --log FILE           where the output of the tool guest goes (default: next to TARGET)
# The result is TARGET.raw (a sparse raw image, GUIDs as the prepared image has them). Nothing is printed of a key.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../p3b/lib.sh"
p3b_need_box
prep="" out="" mode="" pkg='C:\lab\p4\pkg\LabRelease' aw=0 ot=240000 lg="" tag=0 rkey="" rbd="" nic="" nbf=0 nstart=0 log="" exp="" svc="" kd=0 kdnet=""
while [ $# -gt 0 ]; do case $1 in
  --prep) prep=$2; shift 2;; --out) out=$2; shift 2;; --mode) mode=$2; shift 2;; --pkg) pkg=$2; shift 2;;
  --attach-wait) aw=$2; shift 2;; --open-timeout) ot=$2; shift 2;; --load-group) lg=$2; shift 2;; --tag) tag=$2; shift 2;;
  --registry-key) rkey=$2; shift 2;; --rbd) rbd=$2; shift 2;; --nic) nic=$2; shift 2;; --nic-boot-flags) nbf=$2; shift 2;; --nic-start) nstart=$2; shift 2;;
  --exp) exp=$2; shift 2;; --kd) kd=1; shift;; --kd-net) kdnet=$2; shift 2;; --svc) svc=$2; shift 2;; --log) log=$2; shift 2;; *) p3b_die "unknown option $1";; esac; done
[ -n "$prep" ] && [ -n "$out" ] && [ -n "$mode" ] || p3b_die "usage: see the header"
[[ $aw =~ ^[0-9]{1,6}$ && $ot =~ ^[0-9]{1,7}$ && $tag =~ ^[0-9]{1,3}$ && $nbf =~ ^[0-9]{1,3}$ && $nstart =~ ^[03]$ ]] || p3b_die "numbers expected"
[[ -z $lg || $lg =~ ^[A-Za-z0-9\ _-]{1,40}$ ]] || p3b_die "bad group name"
# these are pasted into single-quoted strings of a command line that runs in the tool guest: only plain characters may pass
[[ $exp =~ ^[A-Za-z0-9=,]*$ && $svc =~ ^[A-Za-z0-9_=,]*$ ]] || p3b_die "--exp / --svc: letters, digits, '=', ',' and '_' only"
[[ $pkg =~ ^[A-Za-z0-9:\\._-]{1,120}$ ]] || p3b_die "bad --pkg"
# a key file left in the environment by the caller must not be uploaded to the guest unless an option below asks for it
unset P4_KEYFILE
log=${log:-$out.inject.log}
extra="-AttachWaitMs $aw -OpenTimeoutMs $ot"
args=""
[ -z "$exp" ] || args="$args -ExpValues '$exp'"
[ "$kd" = 0 ] || args="$args -KernelDebug serial"
if [ -n "$kdnet" ]; then
    read -r kh kp kf kb <<< "$kdnet"
    [[ $kh =~ ^[0-9.]{7,15}$ && $kp =~ ^[0-9]{4,5}$ && $kb =~ ^[0-9.]{5,11}$ && -f $kf && $(stat -c %a "$kf") = 600 ]] || p3b_die "--kd-net \"IP PORT KEYFILE B.D.F\": the key file must be mode 600"
    args="$args -KernelDebug net -KdHost $kh -KdPort $kp -KdKey $(cat "$kf") -KdBus $kb"
fi
[ -n "$lg" ] && args="$args -LoadGroup '$lg' -Tag $tag"
if [ "$mode" = handoff ]; then
    [ -z "$rkey" ] || { extra="$extra -KeyFile C:\\lab\\p4\\u.key"; export P4_KEYFILE=$rkey; }
    args="$args -ExtraConfig '$extra'"
else
    read -r M U P I K <<< "$rbd"
    [ -n "${K:-}" ] || p3b_die "--rbd \"MONITORS USER POOL IMAGE KEYFILE\""
    [[ $M =~ ^[A-Za-z0-9.:,_-]{1,200}$ && $U =~ ^[A-Za-z0-9._-]{1,60}$ && $P =~ ^[A-Za-z0-9._-]{1,60}$ && $I =~ ^[A-Za-z0-9._-]{1,60}$ ]] || p3b_die "--rbd: plain names only"
    export P4_KEYFILE=$K
    args="$args -Monitors $M -User $U -Pool $P -Image $I -KeyFile C:\\lab\\p4\\u.key -ExtraConfig '$extra'"
fi
export P4_INJECT_ARGS=$args P4_PKG=$pkg P4_INJECT_LOG=$log
if [ -n "$nic" ]; then
    IFS=, read -r mac ip pfx <<< "$nic"
    [[ $mac =~ ^[0-9A-Fa-f:-]{17}$ && $ip =~ ^[0-9.]{7,15}$ ]] || p3b_die "--nic MAC,IP[,PREFIX]"
    export P4_AFTER="powershell -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\p4\\nic-inject.ps1 -Mac ${mac//:/-} -Address $ip -Prefix ${pfx:-24} -NicStart $nstart -BootFlags $nbf${svc:+ -Services '$svc'}"
fi
"$HERE/stage-inject.sh" "$out" fresh "$prep"
"$HERE/stage-inject.sh" "$out" all "$mode" 0
echo "image: $out ($(du -h "$out" | cut -f1) of data); inject log: $log"
