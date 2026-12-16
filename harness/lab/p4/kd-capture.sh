#!/bin/bash
# SPDX-License-Identifier: MIT
# kd-capture.sh - Phase 4 part C, exit criterion (design 29.1): one boot of the kept lab image `p4-NAME` (made by `p4b-pxe.sh --name NAME --kd SOCKET --keep-image`: its BCD has
# kernel debugging over COM1) with Microsoft's kernel debugger attached over the serial line, and the debugger's transcript as the evidence.
#
#   kd-capture.sh --name NAME --tag TAG --out DIR --early FILE [--ld MODULE] [--stop1 SYMBOL --at1 FILE] [--stop2 SYMBOL --at2 FILE] [--hold S]
#   --ld MODULE    the first debugger runs to the load of MODULE.sys (`sxe ld`), notes it (`.lastevent`) and goes on with the breakpoint of --stop1
#   --early FILE   debugger commands (one per line) run at the first kernel module load after the reboot of the target, when the loader's block is still in memory
#   --stopN SYMBOL a breakpoint that the boot reaches once (nt!Name, or a symbol of the driver after --ld); --atN FILE: the commands run there. They end with `bc *`, the
#                  breakpoint of the next stop and `g`.
#   --hold S       the guest is kept S seconds after the facts were collected over ssh (m2-run.sh --hold)
# One debugger for the whole boot: it sets the breakpoints, the boot runs on, and at each stop the commands of that stop are sent. (In the first attempts of part C the
# debugger went silent after a few KB of output: its stdout pipe was never read. kdrun.ps1 leaves stdout alone now.)
# Symbols: only the debugger guest's cache (kdctl.sh install / guest/kd-symfetch.ps1); the debugger never goes to a symbol server on this line.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../p3b/lib.sh"
p3b_need_box
name="" tag="" out="" early="" s1="" a1="" s2="" a2="" hold=60 ld=""
while [ $# -gt 0 ]; do case $1 in
  --name) name=$2; shift 2;; --tag) tag=$2; shift 2;; --out) out=$2; shift 2;; --early) early=$2; shift 2;;
  --ld) ld=$2; shift 2;; --stop1) s1=$2; shift 2;; --at1) a1=$2; shift 2;; --stop2) s2=$2; shift 2;; --at2) a2=$2; shift 2;; --hold) hold=$2; shift 2;;
  *) p3b_die "unknown option $1";; esac; done
[ -n "$name" ] && [ -n "$tag" ] && [ -n "$out" ] && [ -n "$early" ] || p3b_die "usage: see the header"
[[ -z $s1 || -n $a1 ]] && [[ -z $s2 || -n $a2 ]] || p3b_die "--stopN needs --atN"
[[ $s1$s2$ld =~ ^[A-Za-z0-9_!\ ]*$ ]] || p3b_die 'plain symbols only (a pass count after a space: winrbd!WrbWskAction 0n40)'
KD=$HERE/kdctl.sh
mkdir -p "$out"
"$KD" start "$tag" -Early | tail -n 1
"$HERE/p4b-pxe.sh" --name "$name" --reuse-image --keep-image --out "$out" --kd "${KD_SOCK:-$P3B_RAM/p4/kd/kd.sock}" --hold "$hold" --secs 1500 --shutdown 150 > "$out.run" 2>&1 &
runpid=$!
echo "run started (pid $runpid)"
"$KD" wait "$tag" 'DebugService2' 420 | grep -q FOUND || { echo "no first break"; kill "$runpid" 2>/dev/null; exit 1; }
echo "first break"
mapfile -t cmds < <(grep -v '^[[:space:]]*$' "$early")
"$KD" send "$tag" 15 "${cmds[@]}" > /dev/null
if [ -n "$ld" ]; then
    "$KD" send "$tag" 5 'ed nt!Kd_SCSIMINIPORT_Mask 0xf' "sxe ld:$ld" 'g' > /dev/null
    "$KD" wait "$tag" '(?s)DebugService2.*DebugService2' 300 | grep -q FOUND || { echo "$ld.sys never loaded"; exit 1; }
    echo "$ld.sys loaded"
    "$KD" send "$tag" 5 ".echo ==== $ld.sys is loaded by the boot loader's driver list" '.lastevent' "sxd ld" ${s1:+"bp $s1"} 'g' > /dev/null
else
    "$KD" send "$tag" 5 'ed nt!Kd_SCSIMINIPORT_Mask 0xf' ${s1:+"bp $s1"} 'g' > /dev/null
fi
echo "breakpoints set, the boot runs on"
# a stop: the same debugger reports the breakpoint (its transcript gets "Breakpoint N hit"), then the commands of the stop go in
stop() {
    local n=$1 file=$2
    if ! "$KD" wait "$tag" "(?s)(Breakpoint [0-9]+ hit.*){$n}" 600 | grep -q FOUND; then echo "stop $n never reported"; return 1; fi
    echo "stop $n reached"
    # @@DRVOBJ@@ in a later file is the DRIVER_OBJECT address that an earlier stop printed (`r rcx` at DriverEntry)
    [ "$n" = 1 ] || drv=$("$KD" log "$tag" 2>/dev/null | grep -a -o 'rcx=[0-9a-f`]*' | head -n 1 | cut -d= -f2 | tr -d '`')
    mapfile -t cmds < <(grep -v '^[[:space:]]*$' "$file" | sed "s/@@DRVOBJ@@/${drv:-0}/g")
    "$KD" send "$tag" 40 "${cmds[@]}" > /dev/null
}
[ -z "$s1" ] || stop 1 "$a1"
[ -z "$s2" ] || stop 2 "$a2"
wait "$runpid"
"$KD" log "$tag" "$out/kd-$tag.log"
echo "done; transcripts in $out/kd-*.log"
