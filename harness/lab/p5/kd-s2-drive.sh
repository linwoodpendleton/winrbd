#!/bin/bash
# SPDX-License-Identifier: MIT
# kd-s2-drive.sh - Phase 5 part C, follow-up of 2026-12-17 (design 31.9): the shutdown (or restart) after a disk workload with Microsoft's kernel debugger attached over COM1,
# to see the ORDER of the shutdown of the NIC's miniport (NDIS) against the stuck read and the adapter's own shutdown functions. Run by `m2-run.sh --drive` through `p4b-pxe.sh --kd SOCKET`,
# with the debugger already started in the debugger guest (`../p4/kdctl.sh start TAG`; the target's image has `debug on` in its BCD: `p5-image.sh --kd`).
#
#   KD_TAG=TAG KD_SETUP=FILE [KD_SETUP_WAIT=S] [S2_MODE=shutdown|restart] [S2_SECS=30] [S2_WAIT=300]
#   KD_SETUP   debugger commands (one per line, `$$` lines are comments) sent after a break-in by NMI, while the guest is idle: symbols and the breakpoints of the experiment; the last one is `g`.
#              The breakpoints print and go on (`bu ... ".time; ...; g"`), so the debugger does not hold the guest while the workload and the shutdown run
# The workload, the shutdown request and the watching are those of s2-drive.sh. What the debugger printed is copied to the run directory as kd-TAG.log by the caller (`../p4/kdctl.sh log`).
set -u
. "$P5_HERE/../p3b/lib.sh"
. "$P5_HERE/../p5/drive-lib.sh"
KD=$P5_HERE/kdctl.sh
TAG=${KD_TAG:?KD_TAG}
SETUP=${KD_SETUP:?KD_SETUP}
SECS=${S2_SECS:-30}
ts_driver_log; trap stop_ts EXIT
g_tools || { say "FAIL tools"; exit 1; }
g_ps h-facts.ps1 -Label before-shutdown-test > "$P5_OUT/guest/h-facts-before.txt" 2>&1
say "clock offset guest minus box: $(clock_offset) s"
# break in while the guest is idle, set the breakpoints, let it go
"$KD" nmi "$P5_OUT" || { say "FAIL nmi"; exit 1; }
"$KD" wait "$TAG" 'Break instruction exception|NMI_HARDWARE_FAILURE|Fatal System Error' 180 | grep -q FOUND || { say "FAIL no break-in"; exit 1; }
say "broke in at $(stamp)"
mapfile -t cmds < <(grep -v -e '^[[:space:]]*$' -e '^\$\$' "$SETUP")
"$KD" send "$TAG" "${KD_SETUP_WAIT:-90}" "${cmds[@]}" > "$P5_OUT/kd-setup-output.txt" 2>&1
say "debugger set up at $(stamp), the guest goes on"
g_detach "cmd /c C:\\lab\\p5\\wrbverify.exe --file C:\\lab\\p5\\data.bin --size-mb 1024 --block-kb 64 --threads 4 --secs $SECS --mmap-mb 128 --mmap-threads 1 --seed 9 --log C:\\lab\\p5\\wv.log > C:\\lab\\p5\\wv.out 2>&1" | tail -n 1
wait_line 'C:\lab\p5\wv.log' 'RESULT' $(( SECS + 300 )); say "workload ended (rc $?)"
g_get "C:/lab/p5/wv.log" "$P5_OUT/guest/wv.log" 2>/dev/null || true
grep -h RESULT "$P5_OUT/guest/wv.log" 2>/dev/null | cut -c1-250
mode=${S2_MODE:-shutdown}; flag=/s; [ "$mode" = restart ] && flag=/r
t0=$(date +%s)
say "asking for shutdown $flag at $(stamp) (box epoch $t0)"
g_ssh "shutdown $flag /t 0" >/dev/null 2>&1 || say "the shutdown command's ssh did not return cleanly"
res="no power-off or reset event within ${S2_WAIT:-300} s"
for ((i = 0; i < ${S2_WAIT:-300}; i += 5)); do
    if guest_down_event; then res="power-off or reset event after $(( $(date +%s) - t0 )) s"; break; fi
    say "t+$(( $(date +%s) - t0 )) s: driver log $(wc -l < "$P5_OUT/driver.log") lines, last: $(tail -n 1 "$P5_OUT/driver.log" | cut -c1-120)"
    sleep 4
done
say "$res"
echo "$res" > "$P5_OUT/shutdown.txt"
