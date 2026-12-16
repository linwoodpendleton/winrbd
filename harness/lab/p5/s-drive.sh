#!/bin/bash
# SPDX-License-Identifier: MIT
# s-drive.sh - Phase 5 part A step 2 (design 30.11): the clean shutdown of the network system disk after a disk workload. Run by `m2-run.sh --drive` with `--shutdown S`: this script writes for
# a while (the verified workload, optionally with the memory pressure of H1) and ends; m2-run.sh then asks the guest for `shutdown /s /t 0` right away and times the power-off.
#   S_MODE=dirty   wrbverify.exe only, 60 s          S_MODE=pressure   wrbverify.exe and wrbmem.exe (5.2 GiB committed) for 90 s      (default: dirty)
set -u
. "$P5_HERE/../p3b/lib.sh"
. "$P5_HERE/../p5/drive-lib.sh"
MODE=${S_MODE:-dirty}
ts_driver_log; trap stop_ts EXIT
g_tools || { say "FAIL tools"; exit 1; }
g_ps h-facts.ps1 -Label "before-$MODE" > "$P5_OUT/guest/h-facts-before.txt" 2>&1
g_detach "cmd /c C:\\lab\\p5\\wrbverify.exe --file C:\\lab\\p5\\data.bin --size-mb 1024 --block-kb 64 --threads 4 --secs 60 --mmap-mb 128 --mmap-threads 1 --seed 9 --log C:\\lab\\p5\\wv.log > C:\\lab\\p5\\wv.out 2>&1" | tail -n 1
if [ "$MODE" = pressure ]; then
    wait_line 'C:\lab\p5\wv.log' 'mapped file' 300
    g_detach "cmd /c C:\\lab\\p5\\wrbmem.exe --commit-mb 5200 --ramp-secs 40 --secs 50 --threads 4 --spin 4 --log C:\\lab\\p5\\wm.log > C:\\lab\\p5\\wm.out 2>&1" | tail -n 1
fi
wait_line 'C:\lab\p5\wv.log' 'RESULT' 400; say "workload ended (rc $?)"
[ "$MODE" != pressure ] || wait_line 'C:\lab\p5\wm.log' 'RESULT' 200
for f in wv.log wm.log; do g_get "C:/lab/p5/$f" "$P5_OUT/guest/$f" 2>/dev/null || true; done
grep -h RESULT "$P5_OUT/guest/wv.log" "$P5_OUT/guest/wm.log" 2>/dev/null | cut -c1-250
say "drive done at $(stamp): the shutdown follows at once"
