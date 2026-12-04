#!/bin/bash
# SPDX-License-Identifier: MIT
# run.sh - the stages of a part B run on the lab box: put the built driver into the throwaway guest, sign it there, attach an image,
# detach it, collect evidence. The checks E1 to E7 (README.md) are built from these stages and the guest scripts below; this script
# keeps no verdict of its own: every guest script prints "P3B-LAB <step> INFO|PASS|FAIL <text>" and every Linux oracle line is a hash.
#
#   run.sh preflight                      the box (load, memory, guard, RAM disk), the lab cluster, the guest
#   run.sh guest-stage [Release|Debug|LabRelease|LabDebug]    copy the package, rbdsmoke, devcon, winrbd-config.ps1 and the guest scripts into C:\lab\p3b
#                                         and check the SHA-256 of winrbd.sys against $P3B_RAM/artifacts.sha256
#   run.sh guest-sign  [Release|Debug|LabRelease|LabDebug]    guest/sign.ps1: a throwaway certificate, sign inside the guest, delete the private key
#   run.sh attach NAME BLOCKSIZE [Release|Debug|LabRelease|LabDebug] [EXTRA]   create the image wrtest-p3b-NAME (size P3B_SIZE, default 1G) and its user, copy the key
#                                         in, install + configure + restart the adapter, wait for the disk (guest/attach.ps1)
#   run.sh detach [--uninstall]           guest/detach.ps1
#   run.sh guest SCRIPT [ARGS...]         run another guest script from C:\lab\p3b with PowerShell, elevated (ssh sessions are)
#   run.sh evidence DIR                   copy the guest's small logs and the box's load log into DIR (never keys, never images)
#   run.sh teardown                       detach, delete every wrtest-p3b-* image and user and key file, the guest's certificates of the run
#                                         (the overlay itself is removed with `w11.sh clean`)
# Environment: P3B_ARTIFACTS ($P3B_RAM/artifacts: Release/winrbd/, Debug/winrbd/, tools/), P3B_SIZE (1G), P3B_MON (10.77.0.10).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "$HERE/lib.sh"
p3b_need_box
ART=${P3B_ARTIFACTS:-$P3B_RAM/artifacts}
SIZE=${P3B_SIZE:-1G}
MON=${P3B_MON:-10.77.0.10}
G=C:/lab/p3b
GW='C:\lab\p3b'
CFG=${P3B_CONFIG_PS1:-$HERE/../../../windows/tools/winrbd-config.ps1}
[ -f "$CFG" ] || CFG=$HERE/winrbd-config.ps1        # a copy next to the scripts when they run outside the repository

w11() { "$HERE/w11.sh" "$@"; }
gps() { # SCRIPT ARGS... : a guest script, with the output as it is; the exit code of the script is the exit code here
    local s=$1; shift
    w11 ssh "powershell -NoProfile -ExecutionPolicy Bypass -File $GW\\$s $*"
}
cfgname() { case ${1:-Release} in Release|Debug|LabRelease|LabDebug) echo "$1" ;; *) p3b_die "configuration must be Release, Debug, LabRelease or LabDebug (the lab builds have the driver log on COM2: msbuild /p:WrbLabSerial=true)" ;; esac; }

case ${1:-} in
  preflight)
    p3b_load
    [ -n "$P3B_GUARD" ] && "$P3B_GUARD" status | tail -n 4
    "$HERE/lab-vm.sh" status; w11 status
    "$HERE/lab-vm.sh" ssh 'sudo ceph health | head -n 1; sudo ceph osd stat'
    [ -d "$ART" ] && (cd "$ART" && find . -type f | sort | xargs sha256sum | diff -q - <(sed 's#  \./#  ./#' "$P3B_RAM/artifacts.sha256") >/dev/null && echo "artifacts match their manifest") ;;
  guest-stage)
    c=$(cfgname "${2:-Release}")
    for f in "$ART/$c/winrbd/winrbd.sys" "$ART/$c/winrbd/winrbd.inf" "$ART/$c/winrbd/winrbd.cat" "$ART/tools/rbdsmoke-${c#Lab}.exe" "$ART/tools/devcon.exe" "$CFG"; do [ -f "$f" ] || p3b_die "missing $f"; done
    w11 ssh "New-Item -Force -ItemType Directory $GW\\pkg\\$c, $GW\\bin, $GW\\logs | Out-Null"
    w11 put "$ART/$c/winrbd/winrbd.sys" "$ART/$c/winrbd/winrbd.inf" "$ART/$c/winrbd/winrbd.cat" "$G/pkg/$c/"
    w11 put "$ART/tools/rbdsmoke-${c#Lab}.exe" "$G/bin/rbdsmoke.exe"
    w11 put "$ART/tools/devcon.exe" "$G/bin/"
    w11 put "$CFG" "$G/"
    w11 put "$HERE"/guest/*.ps1 "$G/"
    want=$(sha256sum "$ART/$c/winrbd/winrbd.sys" | cut -d' ' -f1)
    got=$(w11 ssh "(Get-FileHash $GW\\pkg\\$c\\winrbd.sys -Algorithm SHA256).Hash" | tr -d '\r' | tr '[:upper:]' '[:lower:]')
    [ "$want" = "$got" ] || p3b_die "winrbd.sys in the guest ($got) is not the built one ($want)"
    echo "staged $c: winrbd.sys sha256 $got" ;;
  guest-sign) c=$(cfgname "${2:-Release}"); gps sign.ps1 -Dir "$GW\\pkg\\$c" ;;
  attach)
    name=${2:?NAME}; bs=${3:?BLOCKSIZE 512|4096}; c=$(cfgname "${4:-Release}"); extra=${5:-}
    "$HERE/cluster.sh" create "$name" "$SIZE" aes
    img=wrtest-p3b-$name; img=${img/wrtest-p3b-wrtest-p3b-/wrtest-p3b-}
    w11 put "$("$HERE/cluster.sh" keyfile "$name")" "$G/$img.keyring"
    gps attach.ps1 -Pkg "$GW\\pkg\\$c" -Monitors "$MON" -User "$img" -Image "$img" -KeyFile "$GW\\$img.keyring" -BlockSize "$bs" ${extra:+-ExtraConfig "'$extra'"} ;;
  detach) gps detach.ps1 "${2:+-Uninstall}" ;;
  guest) shift; s=${1:?SCRIPT}; shift; gps "$s" "$@" ;;
  evidence)
    d=${2:?DIR}; mkdir -p "$d"; p3b_load > "$d/box-load.txt"
    w11 get "$G/logs" "$d/" 2>/dev/null || true
    [ -f "$P3B_RAM/w11/serial.log" ] && cp "$P3B_RAM/w11/serial.log" "$d/guest-serial.log"
    echo "evidence in $d" ;;
  teardown)
    gps detach.ps1 -Uninstall || true
    "$HERE/cluster.sh" delete-all
    # shellcheck disable=SC2016  # PowerShell variables
    w11 ssh '$c = Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\TrustedPublisher, Cert:\LocalMachine\My | Where-Object { $_.Subject -like "*winrbd lab test*" }; foreach ($i in $c) { if ($i.HasPrivateKey) { Remove-Item -Path ("Cert:\LocalMachine\My\" + $i.Thumbprint) -DeleteKey -Force -ErrorAction Continue } else { Remove-Item -Path $i.PSPath -Force -ErrorAction Continue } }; $left = @(Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\TrustedPublisher, Cert:\LocalMachine\My | Where-Object { $_.Subject -like "*winrbd lab test*" }).Count; "P3B-LAB teardown INFO test certificates removed: $($c.Count), left: $left"; Remove-Item -Recurse -Force C:\lab\p3b -ErrorAction SilentlyContinue' || true
    echo "teardown done (the overlay: w11.sh stop; w11.sh clean)" ;;
  *) sed -n '2,24p' "$0"; exit 2 ;;
esac
