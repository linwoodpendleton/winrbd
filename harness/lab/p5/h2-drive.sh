#!/bin/bash
# SPDX-License-Identifier: MIT
# h2-drive.sh - Phase 5 part A step 2, H2 (design 30.9): cluster changes under I/O on the SYSTEM disk. Run by `m2-run.sh --drive` / `p4b-pxe.sh --drive` while the guest is up.
# wrbverify.exe (the verified workload: unbuffered write-through file, a mapped file, a scanner) runs for the whole script while the cluster is hurt in turn:
#   osdkill     the Phase 1 injector (harness/tools/fault_inject.sh --only osdkill): SIGKILL of an OSD, held down, started again, wait for active+clean
#   monkill / monclean   the injector's monitor kill (SIGKILL) and clean restart; the lab has ONE monitor, so this is an outage of the monitor, not a failover to another
#   outin / upmap        the injector's `osd out` / `osd in` and a PG moved with pg-upmap (map changes)
#   reweight    `ceph osd crush reweight` of one OSD to a quarter and back, twice (CRUSH changes, data moves)
#   osdreplace  an OSD is removed (out, drained, purged, its daemon and disk wiped) and made again on the same disk (the map loses and gains an OSD, data moves twice)
#   ticket      auth_service_ticket_ttl and auth_mon_ticket_ttl 60 s for 8 minutes (the tickets of the client and the OSDs' rotating keys roll over every minute)
#   netem       tc netem on the lab layer 2 (vm/netem.sh): delay, loss, reorder, then outages of 10 and 20 s
# Each phase is a line "PHASE name begin|end <epoch seconds of this box>" in phases.txt. The recovery times are read afterwards from driver-ts.log (the driver's lines with this box's
# clock), the workload's own log (wv.log: a line a second, the slowest operation of the second) and the injector's events files.
set -u
. "$P5_HERE/../p3b/lib.sh"
. "$P5_HERE/../p5/drive-lib.sh"
VM="$P5_HERE/../p3b/lab-vm.sh"
vm() { "$VM" ssh "$@"; }
PH="$P5_OUT/phases.txt"; : > "$PH"
phase() { echo "PHASE $1 $2 $(date +%s.%N)" >> "$PH"; say "PHASE $1 $2"; }
settle() { say "settle $1 s"; sleep "$1"; }
alive_or_exit() { if guest_down_event; then say "FAIL: the guest is gone (QEMU event or process)"; phase "guest-gone" begin; exit 1; fi; }
heartbeat() { local w; w=$(G_TIMEOUT=60 pull_tail 'C:\lab\p5\wv.log' 1 | cut -c1-250); say "wv: ${w:-no answer}"; say "clock offset guest minus box: $(G_TIMEOUT=60 clock_offset) s"; }

ts_driver_log; trap 'stop_ts' EXIT
mkdir -p "$P5_OUT/vm"
g_tools || { say "FAIL: the tools could not be built in the guest"; exit 1; }
say "clock offset guest minus box: $(clock_offset) s"
# the injector and the netem script go into the lab VM (never any key: both are plain scripts)
vm 'mkdir -p $HOME/p5/work' ; cat "$P5_HERE/../../tools/fault_inject.sh" | vm 'cat > $HOME/p5/fault_inject.sh && chmod +x $HOME/p5/fault_inject.sh'
cat "$D5/vm/netem.sh" | vm 'cat > $HOME/p5/netem.sh && chmod +x $HOME/p5/netem.sh'
say "VM clock minus box: $(( $(vm 'date +%s') - $(date +%s) )) s"
inj() { # inj KIND [extra args]: ONE injector fault of that kind, then it restores and compares the state
    local kind=$1; shift
    vm "WR_LAB_POOL=winrbd-boot WR_LAB_WORK=\$HOME/p5/work FI_HEALTH_IGNORE=BLUESTORE_SLOW_OP_ALERT,SLOW_OPS,PG_NOT_DEEP_SCRUBBED,PG_NOT_SCRUBBED,RECENT_CRASH,OSD_UPGRADE_FINISHED,AUTH_INSECURE_GLOBAL_ID_RECLAIM,AUTH_INSECURE_GLOBAL_ID_RECLAIM_ALLOWED \
        bash \$HOME/p5/fault_inject.sh --only $kind --osd-kills 1 --mon-restarts 2 --outins 1 --upmaps 1 --seed ${SEED:-7} --initial-delay 1 --run-for 4 --pause-cap 30 --min-gap 5 --max-gap 6 \
        --events \$HOME/p5/work/ev-$kind.log --summary \$HOME/p5/work/sum-$kind.log" 2>&1 | tail -n 5
    vm "cat \$HOME/p5/work/ev-$kind.log" > "$P5_OUT/vm/events-$kind.txt" 2>/dev/null
    vm "cat \$HOME/p5/work/sum-$kind.log" >> "$P5_OUT/vm/events-$kind.txt" 2>/dev/null
}

g_ssh 'powershell -NoProfile -Command "Remove-Item -Force -ErrorAction SilentlyContinue C:\lab\p5\wv.log,C:\lab\p5\stop"' >/dev/null 2>&1
g_ps h-facts.ps1 -Label before > "$P5_OUT/guest/h-facts-before.txt" 2>&1
n=$(( P5_SECS / 5 + 120 ))
g_put "$D5"/guest/counters.txt C:/lab/p5/
g_detach "typeperf -cf C:\\lab\\p5\\counters.txt -si 5 -sc $n -o C:\\lab\\p5\\perf.csv -f CSV -y" | tail -n 1
g_detach "cmd /c C:\\lab\\p5\\wrbverify.exe --file C:\\lab\\p5\\data.bin --size-mb 2048 --block-kb 64 --threads 4 --secs $(( P5_SECS - 300 )) --stop-file C:\\lab\\p5\\stop --mmap-mb 256 --mmap-threads 1 --seed 22 --log C:\\lab\\p5\\wv.log > C:\\lab\\p5\\wv.out 2>&1" | tail -n 1
wait_line 'C:\lab\p5\wv.log' 'mapped file' 900 || { say "FAIL: wrbverify did not get to the workload"; exit 1; }
phase baseline begin; settle 120; heartbeat; phase baseline end

# ---- OSD kill and restart (two OSDs: two seeds) ----
for s in 7 19; do SEED=$s; alive_or_exit; phase "osdkill-seed$s" begin; inj osdkill; phase "osdkill-seed$s" end; settle 60; heartbeat; done
# ---- monitor ----
# the seeds are chosen so that the FIRST fault of the plan is the kind asked for (fault_inject.sh --dry-run: seed 1 = a clean restart of the monitor, seed 5 = a SIGKILL of it)
SEED=1; alive_or_exit; phase monclean begin; inj monclean; phase monclean end; settle 60; heartbeat
SEED=5; alive_or_exit; phase monkill begin; inj monkill; phase monkill end; settle 60; heartbeat
# ---- map churn ----
SEED=7
alive_or_exit; phase outin begin; inj outin; phase outin end; settle 60; heartbeat
alive_or_exit; phase upmap begin; inj upmap; phase upmap end; settle 60; heartbeat
alive_or_exit; phase reweight begin
for _ in 1 2; do
    vm 'sudo ceph osd crush reweight osd.2 0.003 >/dev/null; sleep 45; sudo ceph osd crush reweight osd.2 0.01169 >/dev/null; sleep 45'
done
for _ in $(seq 1 40); do vm 'sudo ceph pg stat' | grep -q 'active+clean' && ! vm 'sudo ceph pg stat' | grep -Eq 'remapped|backfill|degraded|recover' && break; sleep 10; done
phase reweight end; settle 60; heartbeat
alive_or_exit; phase osdreplace begin
vm 'sudo ceph osd out 5 >/dev/null'
for _ in $(seq 1 90); do vm 'sudo ceph osd safe-to-destroy 5 2>&1' | grep -q 'safe to destroy' && break; sleep 10; done
vm 'sudo ceph orch daemon rm osd.5 --force; sleep 5; sudo ceph osd purge 5 --yes-i-really-mean-it; sleep 5; sudo ceph orch device zap winrbd-p2-ceph /dev/vdh --force' 2>&1 | tail -n 4
vm 'sudo ceph orch daemon add osd winrbd-p2-ceph:/dev/vdh' 2>&1 | tail -n 2
for _ in $(seq 1 60); do vm 'sudo ceph osd stat' | grep -Eq '6 osds: 6 up .*6 in' && break; sleep 10; done
for _ in $(seq 1 60); do vm 'sudo ceph pg stat' | grep -q 'active+clean' && ! vm 'sudo ceph pg stat' | grep -Eq 'remapped|backfill|degraded|recover' && break; sleep 10; done
phase osdreplace end; settle 60; heartbeat
# ---- cephx ticket rollover ----
alive_or_exit; phase ticket begin
vm 'sudo ceph config set global auth_service_ticket_ttl 60; sudo ceph config set global auth_mon_ticket_ttl 60; sudo ceph config get mon auth_service_ticket_ttl; sudo ceph config show mon.winrbd-p2-ceph auth_service_ticket_ttl 2>&1 | head -2' | tee "$P5_OUT/vm/ticket-ttl.txt"
sleep 480
vm 'sudo ceph config rm global auth_service_ticket_ttl; sudo ceph config rm global auth_mon_ticket_ttl; sudo ceph config get mon auth_service_ticket_ttl' | tee -a "$P5_OUT/vm/ticket-ttl.txt"
phase ticket end; settle 90; heartbeat
# ---- network faults on the lab layer 2 ----
alive_or_exit; vm '$HOME/p5/netem.sh up'
netem_phase() { # name hold netem-args...
    local name=$1 hold=$2; shift 2
    alive_or_exit; phase "netem-$name" begin; vm "\$HOME/p5/netem.sh set $*"; sleep "$hold"; vm '$HOME/p5/netem.sh clear'; phase "netem-$name" end; settle 60; heartbeat
}
netem_phase delay50 60 delay 50ms 20ms
netem_phase loss3 60 loss 3%
netem_phase reorder 60 delay 10ms reorder 25% 50%
netem_phase outage10 10 loss 100%
netem_phase outage20 20 loss 100%
vm '$HOME/p5/netem.sh down'
vm '$HOME/p5/netem.sh show' > "$P5_OUT/vm/netem-after.txt" 2>&1
# ---- end ----
phase finish begin
g_ssh 'powershell -NoProfile -Command "New-Item -Force -ItemType File C:\lab\p5\stop | Out-Null"' >/dev/null 2>&1
for _ in 1 2 3 4 5 6; do wait_line 'C:\lab\p5\wv.log' 'RESULT' 60 && break; done
for f in wv.log wv.out perf.csv; do g_get "C:/lab/p5/$f" "$P5_OUT/guest/$f" 2>/dev/null || say "no $f"; done
g_ps h-facts.ps1 -Label after > "$P5_OUT/guest/h-facts-after.txt" 2>&1
say "clock offset guest minus box: $(clock_offset) s"
vm 'sudo ceph -s; sudo ceph health detail | head -20' > "$P5_OUT/vm/ceph-after.txt" 2>&1
grep -h RESULT "$P5_OUT/guest/wv.log" | cut -c1-300
phase finish end
say "H2 drive done"
