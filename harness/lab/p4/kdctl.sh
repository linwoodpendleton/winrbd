#!/bin/bash
# SPDX-License-Identifier: MIT
# kdctl.sh - the kernel debugger side of the Phase 4 part C runs (design 29.1): a SECOND throwaway Windows 11 guest (the debugger guest, ../p3b/w11.sh with its own
# directory, ssh port, MACs and a layer 2 of its own) runs Microsoft's kd.exe against COM1, which the guest under test reaches through a unix socket (m2-run.sh --kd-socket).
# WinDbg is downloaded from Microsoft INTO THE DEBUGGER GUEST ONLY (never onto the lab box, the build host or any other machine) and goes with the guest when it is cleaned.
#
#   kdctl.sh guest-start        start the debugger guest (overlay of the base image, COM1 = the server side of $KD_SOCK); first use: `install` next
#   kdctl.sh install            download Microsoft's WinDbg bundle in the guest (signature checked, sha256 printed), unpack it (not installed), make C:\lab\sym, C:\lab\pdb
#   kdctl.sh put-pdb FILE...    copy symbol files of the driver builds into C:\lab\pdb of the guest
#   kdctl.sh guest-stop         stop the debugger guest (ACPI); guest-clean deletes its overlay (and with it WinDbg and the symbols)
#   kdctl.sh start TAG [-Early] kd in the guest on COM1, log of the whole session = C:\lab\kd-TAG.log; -Early: break at the first kernel module load after a reboot of the target
#   kdctl.sh send TAG WAIT CMD...   append debugger commands to the session and print what the log got in the next WAIT seconds
#   kdctl.sh wait TAG REGEX SECS    wait until the session log matches the regex (FOUND / TIMEOUT)
#   kdctl.sh nmi RUNDIR         inject an NMI into the guest under test (through the screenshot sampler of m2-run.sh, which owns the QMP connection): with a debugger attached it breaks in
#   kdctl.sh log TAG [OUT]      print (or copy to OUT on the box) the session log
#   kdctl.sh stop               end kd and its feeder in the guest
# Environment: P3B_ENV as for the other lab scripts; KD_SOCK (default $P3B_RAM/p4/kd/kd.sock).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../p3b/lib.sh"
p3b_need_box
export W11_NAME=winrbd-w11kd W11_DIR=w11kd W11_PORT=22342 W11_MAC1=52:54:00:77:13:11 W11_MAC2=52:54:00:77:13:97 W11_LAB_MCAST=230.77.13.1:7713 W11_CPUS=2 W11_MEM_MB=6144
KD_SOCK=${KD_SOCK:-$P3B_RAM/p4/kd/kd.sock}
W=$HERE/../p3b/w11.sh
G=C:/lab
gssh() { "$W" ssh "$@"; }
gps1() { gssh "powershell -NoProfile -ExecutionPolicy Bypass -File $1" 2>&1; }       # run a script that is already in the guest
# put a generated script into the guest and run it: $1 = file name in C:\lab, stdin = its text
grun() { local f=$1 t; t=$(mktemp "${TMPDIR:-/tmp}/kdctl.XXXXXX"); cat > "$t"; timeout 120 "$W" put "$t" "$G/$f" || { rm -f "$t"; return 1; }; rm -f "$t"; gps1 "C:\\lab\\$f"; }
# a debugger command goes into a PowerShell single-quoted string: double the quotes
q() { printf '%s' "${1//\'/\'\'}"; }

case ${1:-} in
  guest-start)
    mkdir -p "$(dirname "$KD_SOCK")"; rm -f "$KD_SOCK"
    reuse=(); [ -e "$P3B_RAM/w11kd/overlay.qcow2" ] && reuse=(--reuse)
    W11_KD_SOCKET=$KD_SOCK "$W" start "${reuse[@]}" --wait | tail -n 2 ;;
  guest-stop) "$W" stop | tail -n 1 ;;
  guest-clean) "$W" clean ;;
  install)
    "$W" put "$HERE/guest/kd-install.ps1" "$G/kd-install.ps1" && gps1 'C:\lab\kd-install.ps1' ;;
  put-pdb)
    shift; gssh 'powershell -NoProfile -Command New-Item -Force -ItemType Directory C:\lab\sym,C:\lab\pdb' >/dev/null 2>&1 || true
    for f in "$@"; do "$W" put "$f" "$G/pdb/" && echo "put $(basename "$f")"; done ;;
  stop)
    # the debugger ends when its process does (its feeder loop sees the exit); no file has to be copied for this
    gssh 'taskkill /F /IM kd.exe' >/dev/null 2>&1
    pkill -f 'w11.sh ssh.*kdrun' 2>/dev/null
    sleep 2; echo stopped ;;
  start)
    tag=${2:?TAG}; fl=${3:-}
    "$0" stop >/dev/null 2>&1
    timeout 120 "$W" put "$HERE/guest/kdrun.ps1" "$G/kdrun.ps1" || exit 1
    # the ssh session that carries the debugger stays open in the background: the debugger lives as long as it does
    nohup "$W" ssh "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\kdrun.ps1 -Tag $tag $fl" > "$P3B_RAM/p4/kd/kdssh-$tag.out" 2>&1 < /dev/null &
    sleep 5; echo "kd started ($tag $fl)" ;;
  send)
    tag=${2:?TAG}; w=${3:?WAIT}; shift 3
    {
        echo "\$log = 'C:\\lab\\kd-$tag.log'; \$before = (Get-Item \$log).Length"
        for c in "$@"; do echo "Add-Content -Encoding ASCII C:\\lab\\kdin.txt -Value '$(q "$c")'"; done
        echo "Start-Sleep $w"
        echo '$fs = [IO.File]::Open($log, "Open", "Read", "ReadWrite"); $fs.Seek($before, "Begin") | Out-Null; $sr = New-Object IO.StreamReader($fs); $sr.ReadToEnd(); $sr.Close()'
    } | grun kd-send.ps1 ;;
  wait)
    tag=${2:?TAG}; pat=${3:?REGEX}; to=${4:?SECS}
    grun kd-wait.ps1 <<PS
\$log = 'C:\\lab\\kd-$tag.log'; \$t = 0
while (\$t -lt $to) {
  try { \$fs = [IO.File]::Open(\$log, 'Open', 'Read', 'ReadWrite'); \$sr = New-Object IO.StreamReader(\$fs); \$txt = \$sr.ReadToEnd(); \$sr.Close() } catch { \$txt = '' }
  if (\$txt -match '$pat') { 'FOUND'; exit 0 }
  Start-Sleep 1; \$t++
}
'TIMEOUT'
PS
    ;;
  nmi)
    # the screenshot sampler of m2-run.sh holds the one QMP connection of the guest: it sends the NMI when it sees this file next to its frames
    d=${2:?DIR of the run (the one m2-run.sh was given as --out)}; : > "$d/shots/inject-nmi"
    for _ in $(seq 1 20); do [ -e "$d/shots/inject-nmi" ] || { echo "NMI sent"; exit 0; }; sleep 1; done
    echo "the sampler did not take the trigger"; exit 1 ;;
  log)
    tag=${2:?TAG}
    if [ -n "${3:-}" ]; then "$W" get "C:/lab/kd-$tag.log" "$3"; else gssh "type C:\\lab\\kd-$tag.log"; fi ;;
  *) sed -n '2,24p' "$0"; exit 2 ;;
esac
