#!/bin/bash
# SPDX-License-Identifier: MIT
# h1-drive.sh - Phase 5 part A step 2, H1 (design 30.9): the network system disk with the pagefile ON it, under memory pressure and a verified disk workload. Run by
# `m2-run.sh --drive` / `p4b-pxe.sh --drive` while the guest is up (the guest has 3 GiB of memory and a fixed 8 GiB pagefile on C:, which is the network disk).
#   wrbverify.exe: 2 GiB file, 4 threads, 64 KiB blocks in runs of 1 to 4, unbuffered and write-through, plus a 512 MiB mapped file with 2 threads, a scanner thread
#   wrbmem.exe:    commits 5.2 GiB (1.7 times the memory) over 3 minutes and keeps touching it with 4 threads, plus 4 CPU-bound threads at normal priority
#   typeperf:      the memory, pagefile and disk counters every 5 s
# P5_SECS is the whole budget of this script; the workload runs P5_SECS - 900 seconds (the guest's boot, the tools' build, the fill of the file and the final check come out of it).
set -u
. "$P5_HERE/../p3b/lib.sh"
. "$P5_HERE/../p5/drive-lib.sh"
RUN=$(( P5_SECS - 900 ))
[ "$RUN" -ge 300 ] || { say "the budget $P5_SECS s is too short"; exit 2; }
say "H1: workload $RUN s, budget $P5_SECS s"
ts_driver_log; trap stop_ts EXIT
g_tools || { say "FAIL: the tools could not be built in the guest"; exit 1; }
g_put "$D5"/guest/counters.txt C:/lab/p5/
say "clock offset guest minus box: $(clock_offset) s"
g_ps h-facts.ps1 -Label before > "$P5_OUT/guest/h-facts-before.txt" 2>&1
g_ssh 'powershell -NoProfile -Command "Remove-Item -Force -ErrorAction SilentlyContinue C:\lab\p5\wv.log,C:\lab\p5\wm.log,C:\lab\p5\perf.csv"' >/dev/null 2>&1
n=$(( (RUN + 900) / 5 ))
g_detach "typeperf -cf C:\\lab\\p5\\counters.txt -si 5 -sc $n -o C:\\lab\\p5\\perf.csv -f CSV -y" | tail -n 1
g_detach "cmd /c C:\\lab\\p5\\wrbverify.exe --file C:\\lab\\p5\\data.bin --size-mb 2048 --block-kb 64 --threads 4 --secs $RUN --mmap-mb 512 --mmap-threads 2 --seed 11 --log C:\\lab\\p5\\wv.log > C:\\lab\\p5\\wv.out 2>&1" | tail -n 1
if wait_line 'C:\lab\p5\wv.log' 'mapped file' 900; then say "the files are filled"; else say "FAIL: wrbverify did not get to the workload (rc $?)"; fi
g_detach "cmd /c C:\\lab\\p5\\wrbmem.exe --commit-mb 5200 --ramp-secs 180 --secs $(( RUN - 120 )) --threads 4 --spin 4 --log C:\\lab\\p5\\wm.log > C:\\lab\\p5\\wm.out 2>&1" | tail -n 1
end=$(( $(date +%s) + RUN + 120 ))
while [ "$(date +%s)" -lt "$end" ]; do
    sleep 60
    if guest_down_event; then say "the guest is gone (QEMU event or process)"; break; fi
    w=$(G_TIMEOUT=60 pull_tail 'C:\lab\p5\wv.log' 1 | cut -c1-230); m=$(G_TIMEOUT=60 pull_tail 'C:\lab\p5\wm.log' 1 | cut -c1-230)
    say "wv: ${w:-no answer}"; say "wm: ${m:-no answer}"
    if echo "$w" | grep -q RESULT; then break; fi
done
say "the workload ended or the time is up: collecting"
for _ in 1 2 3; do wait_line 'C:\lab\p5\wv.log' 'RESULT' 60 && break; done
for f in wv.log wm.log perf.csv wv.out wm.out; do g_get "C:/lab/p5/$f" "$P5_OUT/guest/$f" 2>/dev/null || say "no $f"; done
g_ps h-facts.ps1 -Label after > "$P5_OUT/guest/h-facts-after.txt" 2>&1
say "clock offset guest minus box: $(clock_offset) s"
grep -h RESULT "$P5_OUT/guest/wv.log" "$P5_OUT/guest/wm.log" 2>/dev/null | cut -c1-300
say "H1 drive done"
