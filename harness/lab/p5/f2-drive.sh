#!/bin/bash
# SPDX-License-Identifier: MIT
# f2-drive.sh - Phase 5 part C (design 31.3): a dead monitor must not give the bound address up. Run by `m2-run.sh --drive` / `p4b-pxe.sh --drive` on a boot of the normal image (the table's address is the image's).
# After the boot, once the workload runs, EVERY monitor of the lab cluster is stopped for F2_HOLD seconds (default 120: the driver's bound connects to a monitor are refused for that long, far more than
# three in a row, and long after the 45 s grace), then started again. The verdict is read in driver.log: no "bound to the table's address" fallback line (the rule of design 31.3 counts only the
# stack's refusal of the local address), the driver's monitor-session lines with this box's clock in driver-ts.log, and the workload's own log. The same script run against the driver of
# design 30.2 (every failed bound connect counts) is the control.
# F2_SYSTEMD=1: the monitors are stopped with systemctl (the orchestrator needs a monitor quorum to answer, so a stopped quorum cannot be started with `ceph orch`).
set -u
. "$P5_HERE/../p3b/lib.sh"
. "$P5_HERE/../p5/drive-lib.sh"
VM="$P5_HERE/../p3b/lab-vm.sh"
vm() { "$VM" ssh "$@"; }
PH="$P5_OUT/phases.txt"; : > "$PH"
phase() { echo "PHASE $1 $2 $(date +%s.%N)" >> "$PH"; say "PHASE $1 $2"; }
HOLD=${F2_HOLD:-120}
ts_driver_log; trap 'stop_ts' EXIT
mkdir -p "$P5_OUT/vm"
g_tools || { say "FAIL: the tools could not be built in the guest"; exit 1; }
say "clock offset guest minus box: $(clock_offset) s"
FSID=$(vm 'sudo ceph fsid' | tr -d '\r\n ')
g_ssh 'powershell -NoProfile -Command "Remove-Item -Force -ErrorAction SilentlyContinue C:\lab\p5\wv.log,C:\lab\p5\stop"' >/dev/null 2>&1
g_ps h-facts.ps1 -Label before > "$P5_OUT/guest/h-facts-before.txt" 2>&1
g_detach "cmd /c C:\\lab\\p5\\wrbverify.exe --file C:\\lab\\p5\\data.bin --size-mb 1024 --block-kb 64 --threads 4 --secs $(( HOLD + 360 )) --stop-file C:\\lab\\p5\\stop --mmap-mb 128 --mmap-threads 1 --seed 44 --log C:\\lab\\p5\\wv.log > C:\\lab\\p5\\wv.out 2>&1" | tail -n 1
wait_line 'C:\lab\p5\wv.log' 'mapped file' 900 || { say "FAIL: wrbverify did not get to the workload"; exit 1; }
sleep 60
phase baseline begin; sleep 30; phase baseline end
vm 'sudo ceph mon dump' > "$P5_OUT/vm/monmap.txt" 2>&1
phase monitors-down begin
vm "sudo systemctl stop ceph-$FSID@mon.winrbd-p2-ceph.service ceph-$FSID@mon.b.service ceph-$FSID@mon.c.service" 2>&1 | tail -n 2
say "all monitors stopped at $(stamp); holding $HOLD s"
sleep "$HOLD"
phase monitors-down end
vm "sudo systemctl start ceph-$FSID@mon.winrbd-p2-ceph.service ceph-$FSID@mon.b.service ceph-$FSID@mon.c.service" 2>&1 | tail -n 2
for _ in $(seq 1 40); do [ "$(vm "sudo ceph quorum_status 2>/dev/null | python3 -c 'import sys,json; print(len(json.load(sys.stdin)[\"quorum\"]))'" 2>/dev/null)" = 3 ] && break; sleep 5; done
say "quorum again at $(stamp)"
sleep 60
phase finish begin
g_ssh 'powershell -NoProfile -Command "New-Item -Force -ItemType File C:\lab\p5\stop | Out-Null"' >/dev/null 2>&1
for _ in 1 2 3 4 5 6; do wait_line 'C:\lab\p5\wv.log' 'RESULT' 60 && break; done
for f in wv.log wv.out; do g_get "C:/lab/p5/$f" "$P5_OUT/guest/$f" 2>/dev/null || say "no $f"; done
grep -h RESULT "$P5_OUT/guest/wv.log" | cut -c1-300
vm 'sudo ceph -s' > "$P5_OUT/vm/ceph-after.txt" 2>&1
phase finish end
say "F2 drive done"
