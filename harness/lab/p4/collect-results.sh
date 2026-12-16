#!/bin/bash
# SPDX-License-Identifier: MIT
# collect-results.sh - Phase 4 part C: copy the evidence of runs out of the lab box's RAM disk into one directory ready to be committed under results/.
#
#   collect-results.sh OUTDIR RUNDIR[=NEWNAME]...
#     for every RUNDIR (a directory written by m2-run.sh / p4b-pxe.sh / kd-capture.sh below $P3B_RAM/p4/runs): its small text files (command.txt, driver.log, stop-reason.txt,
#     shutdown.txt, ssh-up-at.txt, box-load-*.txt, guest/*.txt, kd-*.log, shots/shots.txt, shots/qmp-events.txt) and the LAST frame of shots/ and the LARGEST one (the last frame after a
#     power-off is black); never qemu.log (megabytes of guest errors), never serial1.log of a debugger run (the debug line itself), never a key.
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
scrub() { sed -e "s#$(sedq "$P3B_RAM")#\$P3B_RAM#g" -e "s#$(sedq "$P3B_BASE")#\$P3B_BASE#g" -e "s#$(sedq "$HOME")#~#g" -e "s#\\b$(sedq "$user")\\b#labuser#g" "$@"; }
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
    last=$(ls "$src"/shots/t*.png 2>/dev/null | tail -n 1 || true)
    [ -z "$last" ] || cp "$last" "$dst/shots/"
    # the last frame of a boot that ends with a power-off is black: the largest frame (a screen with something on it, the lock screen or a stop screen) is kept as well
    big=$(ls -S "$src"/shots/t*.png 2>/dev/null | head -n 1 || true)
    [ -z "$big" ] || [ "$big" = "$last" ] || cp "$big" "$dst/shots/"
    [ -s "$dst/guest/collect.txt" ] || rmdir "$dst/guest" 2>/dev/null || true
    left=$(leftovers "$dst")
    [ -z "$left" ] || p3b_die "the copy still has the lab's paths or account name in: $left"
    echo "$(basename "$dst"): $(du -sh "$dst" | cut -f1)"
done
