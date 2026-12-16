#!/bin/bash
# SPDX-License-Identifier: MIT
# collect-results.sh - Phase 4 part C (extended in Phase 5 part A): copy the evidence of runs out of the lab box's RAM disk into one directory ready to be committed under results/.
#
#   collect-results.sh OUTDIR RUNDIR[=NEWNAME]...
#     for every RUNDIR (a directory written by m2-run.sh / p4b-pxe.sh / kd-capture.sh below $P3B_RAM/p4/runs): its small text files (command.txt, driver.log, stop-reason.txt,
#     shutdown.txt, ssh-up-at.txt, box-load-*.txt, guest/*.txt, kd-*.log, shots/shots.txt, shots/qmp-events.txt) and the LAST frame of shots/ and the LARGEST one (the last frame after a
#     power-off is black); never qemu.log (megabytes of guest errors), never serial1.log of a debugger run (the debug line itself), never a key.
#     P5_NO_FRAMES=1: no frame at all (the runs of Phase 5 part A's network-floor experiments: a boot screen says nothing there).
#     The lab box's directories and user are rewritten in the copies ($P3B_RAM, $P3B_BASE, ~, "labuser"): the repository carries no lab host path or account name.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../p3b/lib.sh"
p3b_need_box
out=${1:?OUTDIR}; shift
mkdir -p "$out"
# The substitutions are built from values that are checked and escaped for sed (a short or common account name must not rewrite other words: it is matched as a whole word),
# and after the copy the directory is searched for what was meant to go: a leftover is an error, not a warning.
user=$(id -un)
[ -n "${P3B_RAM:-}" ] && [ -n "${P3B_BASE:-}" ] && [ -n "${HOME:-}" ] && [ -n "$user" ] || p3b_die "P3B_RAM, P3B_BASE, HOME and the user name must all be set"
sedq() { printf '%s' "$1" | sed -e 's/[][\\.*^$#\/]/\\&/g'; }
# the guest's own names (the throwaway guest's account and computer name come from the base image's unattended install) are written neutrally too
scrub() { sed -e "s#$(sedq "$P3B_RAM")#\$P3B_RAM#g" -e "s#$(sedq "$P3B_BASE")#\$P3B_BASE#g" -e "s#$(sedq "$HOME")#~#g" -e "s#\\b$(sedq "$user")\\b#labuser#g" -e 's#NKW11#GUESTPC#g' -e 's#labadmin#guestadmin#g' "$@"; }
leftovers() { # $1 = directory
    grep -rIl -F -e "$P3B_RAM" -e "$P3B_BASE" -e "$HOME" "$1" 2>/dev/null || true
    grep -rIlw -F -e "$user" "$1" 2>/dev/null || true
}
for a in "$@"; do
    src=$P3B_RAM/p4/runs/${a%%=*}; dst=$out/${a#*=}
    [ -d "$src" ] || p3b_die "no run directory $src"
    mkdir -p "$dst/guest" "$dst/shots"
    for f in command.txt driver.log stop-reason.txt shutdown.txt ssh-up-at.txt box-load-before.txt box-load-after.txt; do [ -f "$src/$f" ] && scrub "$src/$f" > "$dst/$f"; done
    for f in "$src"/guest/*.txt; do [ -f "$f" ] && scrub "$f" > "$dst/guest/$(basename "$f")"; done
    for f in "$src"/kd-*.log; do [ -f "$f" ] && tr -d '\r' < "$f" | scrub > "$dst/$(basename "$f")"; done
    for f in shots.txt qmp-events.txt; do [ -f "$src/shots/$f" ] && scrub "$src/shots/$f" > "$dst/shots/$f"; done
    # a run with the named frames of a console login (below) keeps those; any other run keeps the LAST frame and the LARGEST one
    if [ "${P5_NO_FRAMES:-0}" != 1 ] && ! ls "$src"/shots/01-*.png >/dev/null 2>&1; then
        last=$(ls "$src"/shots/t*.png 2>/dev/null | tail -n 1 || true)
        [ -z "$last" ] || cp "$last" "$dst/shots/"
        # the last frame of a boot that ends with a power-off is black: the largest frame (a screen with something on it, the lock screen or a stop screen) is kept as well
        big=$(ls -S "$src"/shots/t*.png 2>/dev/null | head -n 1 || true)
        [ -z "$big" ] || [ "$big" = "$last" ] || cp "$big" "$dst/shots/"
    fi
    # Phase 5 part A (console login, design 30.3): the named frames of the login (the lock screen and the desktop; the sign-in and a later desktop are the same pictures again and stay on the box), the key script's
    # record (the password's file name and every character are NOT in it) and what the guest says of the console session
    for f in "$src"/shots/01-*.png "$src"/shots/03-*.png; do [ -f "$f" ] && cp "$f" "$dst/shots/"; done
    # Phase 5 part A step 2 (design 30.9 to 30.13): what the drive scripts leave (the script's own log, its times, the phases of a fault run, the driver's log with the box's clock, the
    # workload's and the counters' logs of the guest, the lab VM's side of the faults)
    for f in drive.log drive-times.txt phases.txt driver-ts.log; do [ -f "$src/$f" ] && scrub "$src/$f" > "$dst/$f"; done
    for f in "$src"/guest/*.log "$src"/guest/*.csv; do [ -f "$f" ] && scrub "$f" > "$dst/guest/$(basename "$f")"; done
    if [ -d "$src/vm" ]; then mkdir -p "$dst/vm"; for f in "$src"/vm/*.txt; do [ -f "$f" ] && scrub "$f" > "$dst/vm/$(basename "$f")"; done; fi
    [ -f "$src/login-keys.txt" ] && scrub "$src/login-keys.txt" > "$dst/login-keys.txt"
    # run-level text results of Phase 5 part A (the ETW and debugger digests the scripts of ../p5 write next to the run): etw-*.txt, kd-*.txt
    for f in "$src"/etw-*.txt "$src"/kd-*.txt "$src"/note-*.txt; do [ -f "$f" ] && scrub "$f" > "$dst/$(basename "$f")"; done
    [ -s "$dst/guest/collect.txt" ] || [ -s "$dst/guest/login-facts.txt" ] || ls "$dst"/guest/* >/dev/null 2>&1 || rmdir "$dst/guest" 2>/dev/null || true
    left=$(leftovers "$dst")
    [ -z "$left" ] || p3b_die "the copy still has the lab's paths or account name in: $left"
    echo "$(basename "$dst"): $(du -sh "$dst" | cut -f1)"
done
