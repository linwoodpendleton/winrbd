#!/bin/bash
# SPDX-License-Identifier: MIT
# p4b-pxe.sh - Phase 4 part B: the whole chain in QEMU. Make an injected image in the HANDOFF mode (no identity in the registry: the rBFT table of iPXE says where the
# disk is), import it into the lab cluster, and boot a guest with NO local disk through iPXE `sanboot rbd://` with that image (m2-run.sh --mode pxe). The image and the
# cluster copy are deleted at the end.
#
#   p4b-pxe.sh --name NAME --out DIR [--attach-wait MS] [--exp 'ExpAttachMode=2,...'] [--svc 'Afd=0'] [--load-group G --tag N] [--pkg PKG] [--key-in-registry]
#              [--opt readahead=0 ...] [--secs N] [--hold S] [--keep-image] [--reuse-image] [--shutdown S] [--default-readahead] [--kd SOCKET] [--image-ip A.B.C.D] [--login PWFILE] [--extra SCRIPT,...] [--mem MB] [--cpus N] [--drive SCRIPT --drive-secs N] [--scratch RAW] [--mon HOSTS] [--kdnet-nic]
#   --image-ip: the address the IMAGE gives the boot NIC (Tcpip key), default the address of the table (10.77.0.97); another one is the run of the bind fallback (design 29.5)
#   --reuse-image: the cluster image p4-NAME exists already (an earlier run with --keep-image): boot it again, make nothing (cold boots of one image, B4)
#   The guest writes to the image (the guest's own boot); a --keep-image run's image is therefore not the injected one any more: B4 repeats it with a fresh copy
#   made by `cluster.sh` from a snapshot-less raw copy kept on the box (--keep-raw), see the README.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../p3b/lib.sh"
p3b_need_box
name="" out="" aw=60000 exp="" svc="Afd=0" lg="" tag=0 pkg='C:\lab\p4\pkg\LabBootExp' regkey=0 secs=420 hold=0 keepimg=0 reuse=0 keepraw=0 reuseraw=0 shut=0 kdsock="" imgip=10.77.0.97 login="" extra="" mem=8192 cpus=4 drive="" drivesecs=0 scratch="" mons="" kdnic=0
opts=(--opt readahead=0 --opt handoff=key)
while [ $# -gt 0 ]; do case $1 in
  --name) name=$2; shift 2;; --out) out=$2; shift 2;; --attach-wait) aw=$2; shift 2;; --exp) exp=$2; shift 2;; --svc) svc=$2; shift 2;;
  --load-group) lg=$2; shift 2;; --tag) tag=$2; shift 2;; --pkg) pkg=$2; shift 2;; --key-in-registry) regkey=1; shift;;
  --opt) opts+=(--opt "$2"); shift 2;; --secs) secs=$2; shift 2;; --hold) hold=$2; shift 2;; --keep-image) keepimg=1; shift;; --reuse-image) reuse=1; shift;;
  --shutdown) shut=$2; shift 2;; --default-readahead) opts=(--opt handoff=key); shift;; --keep-raw) keepraw=1; shift;; --kd) kdsock=$2; shift 2;; --image-ip) imgip=$2; shift 2;; --reuse-raw) reuseraw=1; shift;; --login) login=$2; shift 2;; --extra) extra=$2; shift 2;; --mem) mem=$2; shift 2;; --cpus) cpus=$2; shift 2;; --drive) drive=$2; shift 2;; --drive-secs) drivesecs=$2; shift 2;; --scratch) scratch=$2; shift 2;; --mon) mons=$2; shift 2;; --kdnet-nic) kdnic=1; shift;; *) p3b_die "unknown option $1";; esac; done
[[ $name =~ ^[a-z0-9][a-z0-9-]{0,20}$ ]] && [ -n "$out" ] || p3b_die "usage: see the header"
R=$P3B_RAM/p4
raw=$R/$name.raw
KEYF=$P3B_RAM/keys/wrtest-p4-b.key
# A failed or interrupted run must not leave a 12 GiB raw image in the RAM disk or a half-imported image in the cluster (a full RAM disk kills the lab VM).
imported=0
cleanup() {
    if [ "$reuse" = 0 ] && [ "$keepraw" = 0 ]; then rm -f "$raw"; fi
    if [ "$keepimg" = 0 ] && { [ "$reuse" = 1 ] || [ "$imported" = 1 ]; }; then "$HERE/cluster.sh" image-delete "$name" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
if [ "$reuse" = 0 ]; then
    if [ "$reuseraw" = 0 ]; then
        a=(--prep "$R/prep.raw" --out "$raw" --mode handoff --pkg "$pkg" --attach-wait "$aw" --nic "52:54:00:77:12:97,$imgip" --svc "$svc" --log "$out.inject.log")
        [ -z "$exp" ] || a+=(--exp "$exp")
        [ -z "$kdsock" ] || a+=(--kd)
        [ -z "$lg" ] || a+=(--load-group "$lg" --tag "$tag")
        [ "$regkey" = 0 ] || a+=(--registry-key "$KEYF")
        mkdir -p "$(dirname "$out")"
        "$HERE/p4b-image.sh" "${a[@]}"
    fi
    "$HERE/cluster.sh" image-delete "$name" >/dev/null 2>&1 || true
    imported=1
    "$HERE/cluster.sh" import "$name" "$raw"
    [ "$keepraw" = 1 ] || rm -f "$raw"
fi
rc=0
kdnicopt=(); [ "$kdnic" = 0 ] || kdnicopt=(--kdnet-nic)
"$HERE/m2-run.sh" --mode pxe --image "p4-$name" --user wrtest-p4-b --key-file "$KEYF" "${opts[@]}" --out "$out" --secs "$secs" --every 2 --hold "$hold" --shutdown "$shut" ${kdsock:+--kd-socket "$kdsock"} ${login:+--login "$login"} ${extra:+--extra "$extra"} --mem "$mem" --cpus "$cpus" ${drive:+--drive "$drive" --drive-secs "$drivesecs"} ${scratch:+--scratch "$scratch"} ${mons:+--mon "$mons"} "${kdnicopt[@]}" --label "p4b-pxe $name attach-wait $aw exp [$exp] svc [$svc] group [$lg]" || rc=$?
exit $rc
