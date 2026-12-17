#!/bin/bash
# SPDX-License-Identifier: MIT
# s2-drive.sh - Phase 5 part C (design 31.1): the shutdown (or restart) after a disk workload, with an ETW session on a local scratch disk. Run by `m2-run.sh --drive` with `--scratch RAW` and a
# `--secs` as long as the whole run (so that the screen sampler covers the shutdown). The script formats the scratch disk, starts the trace (guest/s-etw-start.ps1; S2_ETW=0 leaves it out), runs the
# verified workload for S2_SECS seconds (default 60), then asks for `shutdown /s /t 0` itself (S2_MODE=restart: `/r`), writes the time of it, and watches (every 5 s: ssh, the last line of the
# driver's log) for up to S2_WAIT seconds (default 240) for the power-off or reset event of QEMU; the result is in shutdown.txt. The driver's "diag" lines are in driver.log.
set -u
. "$P5_HERE/../p3b/lib.sh"
. "$P5_HERE/../p5/drive-lib.sh"
SECS=${S2_SECS:-60}
ts_driver_log; trap stop_ts EXIT
g_tools || { say "FAIL tools"; exit 1; }
g_put "$D5"/guest/s-etw-start.ps1 C:/lab/p5/
if [ "${S2_ETW:-1}" = 1 ]; then g_ps s-etw-start.ps1 > "$P5_OUT/guest/s-etw-start.txt" 2>&1; cat "$P5_OUT/guest/s-etw-start.txt" | cut -c1-200; fi
g_ps h-facts.ps1 -Label before-shutdown-test > "$P5_OUT/guest/h-facts-before.txt" 2>&1
say "clock offset guest minus box: $(clock_offset) s"
g_detach "cmd /c C:\\lab\\p5\\wrbverify.exe --file C:\\lab\\p5\\data.bin --size-mb 1024 --block-kb 64 --threads 4 --secs $SECS --mmap-mb 128 --mmap-threads 1 --seed 9 --log C:\\lab\\p5\\wv.log > C:\\lab\\p5\\wv.out 2>&1" | tail -n 1
wait_line 'C:\lab\p5\wv.log' 'RESULT' $(( SECS + 300 )); say "workload ended (rc $?)"
g_get "C:/lab/p5/wv.log" "$P5_OUT/guest/wv.log" 2>/dev/null || true
grep -h RESULT "$P5_OUT/guest/wv.log" 2>/dev/null | cut -c1-250
say "workload done at $(stamp), box epoch $(date +%s.%N)"
# the shutdown (or the restart) is asked for here, so that the time is known, and then watched: a power-off or reset event of QEMU ends the wait; every 5 s the guest's ssh and the
# driver log's last line are recorded, so that the log says when the guest stopped answering
mode=${S2_MODE:-shutdown}; flag=/s; [ "$mode" = restart ] && flag=/r
t0=$(date +%s)
say "asking for shutdown $flag at $(stamp) (box epoch $t0)"
g_ssh "shutdown $flag /t 0" >/dev/null 2>&1 || say "the shutdown command's ssh did not return cleanly"
res="no power-off or reset event within ${S2_WAIT:-240} s"
for ((i = 0; i < ${S2_WAIT:-240}; i += 5)); do
    if guest_down_event; then res="power-off or reset event after $(( $(date +%s) - t0 )) s"; break; fi
    up=$(G_TIMEOUT=8 g_ssh 'echo up' 2>/dev/null | tr -d '\r\n ')
    say "t+$(( $(date +%s) - t0 )) s: ssh ${up:-no answer}; driver log $(wc -l < "$P5_OUT/driver.log") lines, last: $(tail -n 1 "$P5_OUT/driver.log" | cut -c1-120)"
    sleep 3
done
say "$res"
echo "$res" > "$P5_OUT/shutdown.txt"
