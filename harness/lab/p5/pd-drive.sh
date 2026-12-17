#!/bin/bash
# SPDX-License-Identifier: MIT
# pd-drive.sh - Phase 5 part C (design 31.10): the shutdown of a guest WITHOUT ssh and without a workload, for a debugged run whose guest does not answer ssh: waits until the driver's log shows the disk
# attached and PD_WAIT seconds more (default 120), then asks for ACPI power-down through the screen sampler's QMP connection (shots.py: the file inject-powerdown), and watches for QEMU's
# power-off or reset event for up to S2_WAIT seconds (default 300). The result is in shutdown.txt as in s2-drive.sh. `m2-run.sh --drive` only starts a script when ssh answered, so this one is started BESIDE the run, by hand
# or by a wrapper, with P5_HERE (harness/lab/p4), P5_OUT (the run's --out), P5_PIDF and P5_NAME (the guest's pid file and QEMU name, as m2-run.sh has them); the run needs `--secs` as long as the whole run.
set -u
: "${P5_KEY:=/dev/null}" "${P5_SSH_PORT:=0}" "${P5_GUEST_USER:=none}"   # drive-lib.sh names a way into the guest; this script has none
. "$P5_HERE/../p3b/lib.sh"
. "$P5_HERE/../p5/drive-lib.sh"
ts_driver_log; trap stop_ts EXIT
for ((i = 0; i < 900; i += 5)); do grep -q "ntrol: counters\|stats io" "$P5_OUT/driver.log" 2>/dev/null && break; sleep 5; done
say "the driver is up (its stats lines are in the log); waiting ${PD_WAIT:-120} s"
sleep "${PD_WAIT:-120}"
t0=$(date +%s)
say "asking for ACPI power-down at $(stamp) (box epoch $t0)"
: > "$P5_OUT/shots/inject-powerdown"
res="no power-off or reset event within ${S2_WAIT:-300} s"
for ((i = 0; i < ${S2_WAIT:-300}; i += 5)); do
    if guest_down_event; then res="power-off or reset event after $(( $(date +%s) - t0 )) s"; break; fi
    say "t+$(( $(date +%s) - t0 )) s: driver log $(wc -l < "$P5_OUT/driver.log") lines, last: $(tail -n 1 "$P5_OUT/driver.log" | cut -c1-120)"
    sleep 4
done
say "$res"
echo "$res" > "$P5_OUT/shutdown.txt"
