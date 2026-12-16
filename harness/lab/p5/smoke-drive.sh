#!/bin/bash
# SPDX-License-Identifier: MIT
# smoke-drive.sh - Phase 5 part A step 2: a short drive script (m2-run.sh --drive) that checks the tools and the helpers on a freshly booted guest before a long run: builds the tools, reads the
# facts, runs the verified workload for 90 seconds under a small memory load and fetches the logs.
set -u
. "$P5_HERE/../p3b/lib.sh"
. "$P5_HERE/../p5/drive-lib.sh"
ts_driver_log; trap stop_ts EXIT
g_tools || { say "FAIL tools"; exit 1; }
say "clock offset guest minus box: $(clock_offset) s"
g_ps h-facts.ps1 -Label smoke > "$P5_OUT/guest/h-facts-smoke.txt" 2>&1
g_detach "cmd /c C:\\lab\\p5\\wrbverify.exe --file C:\\lab\\p5\\data.bin --size-mb 512 --block-kb 64 --threads 4 --secs 90 --mmap-mb 128 --mmap-threads 1 --seed 5 --log C:\\lab\\p5\\wv.log > C:\\lab\\p5\\wv.out 2>&1" | tail -n 1
wait_line 'C:\lab\p5\wv.log' 'mapped file' 300 && say "workload running"
g_detach "cmd /c C:\\lab\\p5\\wrbmem.exe --commit-mb 2500 --ramp-secs 30 --secs 60 --threads 2 --log C:\\lab\\p5\\wm.log > C:\\lab\\p5\\wm.out 2>&1" | tail -n 1
wait_line 'C:\lab\p5\wv.log' 'RESULT' 200; say "wv result wait rc $?"
sleep 5
for f in wv.log wm.log; do g_get "C:/lab/p5/$f" "$P5_OUT/guest/$f" 2>/dev/null || say "no $f"; done
tail -n 3 "$P5_OUT/guest/wv.log" | cut -c1-250; tail -n 3 "$P5_OUT/guest/wm.log" | cut -c1-250
