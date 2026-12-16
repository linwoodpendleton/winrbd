#!/bin/bash
# SPDX-License-Identifier: MIT
# h2t-drive.sh - Phase 5 part A step 2, H2 (design 30.12): the cephx ticket rollover on its own. The first H2 run set the tickets' time to live to 60 s while the client's tickets, obtained at
# boot, were still the long ones: they did not roll over (one renewal in 65 minutes). This run makes the client authenticate AGAIN after the change (the monitor is restarted, so the
# client's monitor session is new and its tickets carry the short time to live) and then keeps the verified workload going for 10 minutes while the tickets and the OSDs' rotating keys
# roll over every minute. The configuration is put back at the end.
set -u
. "$P5_HERE/../p3b/lib.sh"
. "$P5_HERE/../p5/drive-lib.sh"
VM="$P5_HERE/../p3b/lab-vm.sh"
vm() { "$VM" ssh "$@"; }
PH="$P5_OUT/phases.txt"; : > "$PH"
phase() { echo "PHASE $1 $2 $(date +%s.%N)" >> "$PH"; say "PHASE $1 $2"; }
mkdir -p "$P5_OUT/vm"
ts_driver_log; trap 'stop_ts; vm "sudo ceph config rm global auth_service_ticket_ttl; sudo ceph config rm global auth_mon_ticket_ttl" >/dev/null 2>&1' EXIT
g_tools || { say "FAIL: the tools could not be built in the guest"; exit 1; }
say "clock offset guest minus box: $(clock_offset) s"
g_ssh 'powershell -NoProfile -Command "Remove-Item -Force -ErrorAction SilentlyContinue C:\lab\p5\wv.log,C:\lab\p5\stop"' >/dev/null 2>&1
g_ps h-facts.ps1 -Label before > "$P5_OUT/guest/h-facts-before.txt" 2>&1
g_detach "cmd /c C:\\lab\\p5\\wrbverify.exe --file C:\\lab\\p5\\data.bin --size-mb 2048 --block-kb 64 --threads 4 --secs $(( P5_SECS - 300 )) --stop-file C:\\lab\\p5\\stop --mmap-mb 256 --mmap-threads 1 --seed 33 --log C:\\lab\\p5\\wv.log > C:\\lab\\p5\\wv.out 2>&1" | tail -n 1
wait_line 'C:\lab\p5\wv.log' 'mapped file' 900 || { say "FAIL: wrbverify did not get to the workload"; exit 1; }
phase baseline begin; sleep 90; phase baseline end
phase ticket begin
vm 'sudo ceph config set global auth_service_ticket_ttl 60; sudo ceph config set global auth_mon_ticket_ttl 60; sudo ceph config get mon auth_service_ticket_ttl; sudo ceph config show mon.winrbd-p2-ceph auth_service_ticket_ttl 2>&1 | head -2' | tee "$P5_OUT/vm/ticket-ttl.txt"
# the client authenticates again: its new tickets are the short ones
phase mon-restart begin; vm 'sudo ceph orch daemon restart mon.winrbd-p2-ceph --force' 2>&1 | tail -n 1 | tee "$P5_OUT/vm/mon-restart.txt"; sleep 20; phase mon-restart end; say "client renewals so far: $(grep -c 'tickets renewed' "$P5_OUT/driver.log")"
sleep 600
vm 'sudo ceph config rm global auth_service_ticket_ttl; sudo ceph config rm global auth_mon_ticket_ttl; sudo ceph config get mon auth_service_ticket_ttl' | tee -a "$P5_OUT/vm/ticket-ttl.txt"
phase ticket end
sleep 60
# the OSD that the first H2 run removed (its re-creation failed there: the disk still had the LVM of the old OSD): wiped again and made again under the workload (the map gains an OSD, data moves to it)
if vm 'sudo ceph osd stat' | grep -Eq '6 osds: 6 up .*6 in'; then say "the cluster has six OSDs: no OSD to add"; else
phase osdadd begin
vm 'sudo cephadm shell -- ceph-volume lvm zap --destroy /dev/vdh' 2>&1 | tail -n 3 | tee "$P5_OUT/vm/osdadd.txt"
vm 'sudo ceph orch device zap winrbd-p2-ceph /dev/vdh --force; sleep 5; sudo ceph orch daemon add osd winrbd-p2-ceph:/dev/vdh' 2>&1 | tail -n 3 | tee -a "$P5_OUT/vm/osdadd.txt"
for _ in $(seq 1 60); do vm 'sudo ceph osd stat' | grep -Eq '6 osds: 6 up .*6 in' && break; sleep 10; done
for _ in $(seq 1 90); do vm 'sudo ceph pg stat' | grep -q 'active+clean' && ! vm 'sudo ceph pg stat' | grep -Eq 'remapped|backfill|degraded|recover' && break; sleep 10; done
vm 'sudo ceph osd stat' | tee -a "$P5_OUT/vm/osdadd.txt"
phase osdadd end
fi
sleep 60
phase finish begin
g_ssh 'powershell -NoProfile -Command "New-Item -Force -ItemType File C:\lab\p5\stop | Out-Null"' >/dev/null 2>&1
for _ in 1 2 3 4 5 6; do wait_line 'C:\lab\p5\wv.log' 'RESULT' 60 && break; done
for f in wv.log wv.out; do g_get "C:/lab/p5/$f" "$P5_OUT/guest/$f" 2>/dev/null || say "no $f"; done
vm 'sudo ceph -s; sudo ceph health detail | head -12' > "$P5_OUT/vm/ceph-after.txt" 2>&1
grep -h RESULT "$P5_OUT/guest/wv.log" | cut -c1-300
phase finish end
say "H2t drive done"
