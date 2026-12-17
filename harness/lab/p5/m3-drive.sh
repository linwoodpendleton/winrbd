#!/bin/bash
# SPDX-License-Identifier: MIT
# m3-drive.sh - Phase 5 part C (design 31.4): monitor failover under I/O on the SYSTEM disk, against a lab cluster with THREE monitors (made by hand in the lab VM, the commands are in design 31.4 and harness/lab/p5/README.md; there is no script for it). Run by `m2-run.sh --drive` /
# `p4b-pxe.sh --drive --mon A,B,C` (the iPXE script and the rBFT table carry all three monitor addresses) while the guest is up. The verified workload (wrbverify.exe) runs for the whole script.
# Each phase finds the monitor the driver is connected to (the lab VM's `ss`: the one with a session from the guest's lab address), then
#   stop1    stops that monitor cleanly (`systemctl stop` of its unit), holds 60 s, starts it again
#   kill1    SIGKILLs it (systemd starts it again about 10 s later)
#   stop2    stops that monitor, waits until the driver is connected to ANOTHER one, stops that one too (one monitor of three is left: no quorum), holds 45 s, starts both again
# Each phase is a line "PHASE name begin|end <epoch seconds of this box>" in phases.txt, the monitor the driver was connected to before and after is in `vm/mon-*.txt`; the times of the driver's
# monitor-session lines are read afterwards from driver-ts.log (box clock), the stalls of the workload from wv.log.
set -u
. "$P5_HERE/../p3b/lib.sh"
. "$P5_HERE/../p5/drive-lib.sh"
VM="$P5_HERE/../p3b/lab-vm.sh"
vm() { "$VM" ssh "$@"; }
PH="$P5_OUT/phases.txt"; : > "$PH"
phase() { echo "PHASE $1 $2 $(date +%s.%N)" >> "$PH"; say "PHASE $1 $2"; }
settle() { say "settle $1 s"; sleep "$1"; }
alive_or_exit() { if guest_down_event; then say "FAIL: the guest is gone (QEMU event or process)"; phase "guest-gone" begin; exit 1; fi; }
heartbeat() { local w; w=$(G_TIMEOUT=60 pull_tail 'C:\lab\p5\wv.log' 1 | cut -c1-250); say "wv: ${w:-no answer}"; }
GUEST_IP=${M3_GUEST_IP:-10.77.0.97}
# mon_now: the local address of the monitor that has a session from the guest ("" when none)
mon_now() { vm "sudo ss -tnH state established '( sport = :3300 or sport = :6789 )'" 2>/dev/null | awk -v g="$GUEST_IP" '$4 ~ "^" g ":" { split($3, a, ":"); print a[1]; exit }'; }
# mon_name IP: the monitor's name from the monmap
mon_name() { vm "sudo ceph mon dump 2>/dev/null" | awk -v ip="$1" '$0 ~ "v2:" ip ":3300" { for (i = 1; i <= NF; i++) if ($i ~ /^mon\./) { sub(/^mon\./, "", $i); print $i; exit } }'; }
quorum_n() { vm "sudo ceph quorum_status 2>/dev/null | python3 -c 'import sys,json; print(len(json.load(sys.stdin)[\"quorum\"]))'" 2>/dev/null; }
wait_quorum() { local _; for _ in $(seq 1 60); do [ "$(quorum_n)" = 3 ] && return 0; sleep 5; done; return 1; }
note() { echo "$*" >> "$P5_OUT/vm/mon-notes.txt"; say "$*"; }

ts_driver_log; trap 'stop_ts' EXIT
mkdir -p "$P5_OUT/vm"; : > "$P5_OUT/vm/mon-notes.txt"
g_tools || { say "FAIL: the tools could not be built in the guest"; exit 1; }
say "clock offset guest minus box: $(clock_offset) s"
FSID=$(vm 'sudo ceph fsid' | tr -d '\r\n ')
vm 'sudo ceph mon dump' > "$P5_OUT/vm/monmap-before.txt" 2>&1
quorum_n > /dev/null
[ "$(quorum_n)" = 3 ] || { say "FAIL: the lab has no 3-monitor quorum"; exit 1; }
g_ssh 'powershell -NoProfile -Command "Remove-Item -Force -ErrorAction SilentlyContinue C:\lab\p5\wv.log,C:\lab\p5\stop"' >/dev/null 2>&1
g_ps h-facts.ps1 -Label before > "$P5_OUT/guest/h-facts-before.txt" 2>&1
g_detach "cmd /c C:\\lab\\p5\\wrbverify.exe --file C:\\lab\\p5\\data.bin --size-mb 1024 --block-kb 64 --threads 4 --secs $(( P5_SECS - 400 )) --stop-file C:\\lab\\p5\\stop --mmap-mb 128 --mmap-threads 1 --seed 33 --log C:\\lab\\p5\\wv.log > C:\\lab\\p5\\wv.out 2>&1" | tail -n 1
wait_line 'C:\lab\p5\wv.log' 'mapped file' 900 || { say "FAIL: wrbverify did not get to the workload"; exit 1; }
phase baseline begin; settle 60; heartbeat
M=$(mon_now); note "baseline: the driver's monitor session is with ${M:-none}"; phase baseline end

# a clean stop of one monitor is `systemctl stop` of its unit at once (`ceph orch daemon stop` only schedules the stop for the orchestrator's next pass and did not act within 60 s in the first run)
stop_it() { vm "sudo systemctl stop ceph-$FSID@mon.$1.service" 2>&1 | tail -n 1; }
start_it() { vm "sudo systemctl start ceph-$FSID@mon.$1.service" 2>&1 | tail -n 1; }

# ---- stop1: the monitor the driver is on is stopped cleanly ----
alive_or_exit; M=$(mon_now); N=$(mon_name "$M"); note "stop1: the driver is on $M (mon.$N)"
phase stop1 begin; stop_it "$N"; sleep 20; M2=$(mon_now); note "stop1: 20 s after the stop the driver is on ${M2:-none}"; sleep 40; M3=$(mon_now); note "stop1: 60 s after: ${M3:-none}; quorum $(quorum_n)"
start_it "$N"; wait_quorum; phase stop1 end; note "stop1: quorum back $(quorum_n)"; settle 60; heartbeat

# ---- kill1: SIGKILL of the monitor the driver is on ----
alive_or_exit; M=$(mon_now); N=$(mon_name "$M"); note "kill1: the driver is on $M (mon.$N)"
phase kill1 begin; vm "sudo systemctl kill -s KILL ceph-$FSID@mon.$N.service"; sleep 20; M2=$(mon_now); note "kill1: 20 s after the kill the driver is on ${M2:-none}; quorum $(quorum_n)"
wait_quorum; phase kill1 end; note "kill1: quorum back $(quorum_n)"; settle 60; heartbeat

# ---- stop2: the monitor the driver is on, then the one it moved to: one monitor of three is left ----
alive_or_exit; M=$(mon_now); N=$(mon_name "$M"); note "stop2: the driver is on $M (mon.$N)"
phase stop2 begin; stop_it "$N"
for _ in $(seq 1 30); do M2=$(mon_now); [ -n "$M2" ] && [ "$M2" != "$M" ] && break; sleep 2; done
N2=$(mon_name "$M2"); note "stop2: the driver moved to ${M2:-none} (mon.${N2:-?})"
if [ -n "$N2" ]; then stop_it "$N2"; fi
sleep 45; M3=$(mon_now); note "stop2: 45 s with one monitor left: the driver is on ${M3:-none}; quorum $(quorum_n)"
start_it "$N"; [ -z "$N2" ] || start_it "$N2"; wait_quorum; phase stop2 end; note "stop2: quorum back $(quorum_n)"; settle 90; heartbeat

# ---- end ----
phase finish begin
g_ssh 'powershell -NoProfile -Command "New-Item -Force -ItemType File C:\lab\p5\stop | Out-Null"' >/dev/null 2>&1
for _ in 1 2 3 4 5 6; do wait_line 'C:\lab\p5\wv.log' 'RESULT' 60 && break; done
for f in wv.log wv.out; do g_get "C:/lab/p5/$f" "$P5_OUT/guest/$f" 2>/dev/null || say "no $f"; done
g_ps h-facts.ps1 -Label after > "$P5_OUT/guest/h-facts-after.txt" 2>&1
say "clock offset guest minus box: $(clock_offset) s"
vm 'sudo ceph -s; sudo ceph mon dump' > "$P5_OUT/vm/ceph-after.txt" 2>&1
grep -h RESULT "$P5_OUT/guest/wv.log" | cut -c1-300
phase finish end
say "M3 drive done"
