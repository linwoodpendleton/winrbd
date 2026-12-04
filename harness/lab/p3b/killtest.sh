#!/bin/bash
# SPDX-License-Identifier: MIT
# killtest.sh - E4: every write that completed before the guest was killed is on the cluster.
#
#   killtest.sh IMAGE [WRITES] [KILL_AFTER] [OFFSET_MB]
#
# Starts `scsi.ps1 barrier -Stream` in the guest (WRITES write-through writes of 1 MiB at OFFSET_MB.., then one SYNCHRONIZE CACHE), reads its "DONE <index|S>"
# lines as they arrive, kills the guest (QEMU, no shutdown: `w11.sh stop --force`) after KILL_AFTER of them, and then checks every index that was reported
# done: the SHA-256 of that MiB on the cluster (the core, krbd, rbd export: compare.sh) must be the one of the bytes the guest wrote (every byte = index + 1).
# A write that had not completed when the guest died may or may not be there; the check says nothing about it, and prints how many were in flight.
# The guest is left powered off with its overlay: `w11.sh start --reuse` brings it back.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "$HERE/lib.sh"
p3b_need_box
img=${1:?IMAGE}; writes=${2:-64}; after=${3:-12}; off=${4:-700}
out=$P3B_RAM/killtest.out; rm -f "$out"
"$HERE/w11.sh" ssh "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\p3b\\scsi.ps1 barrier -OffsetMB $off -Writes $writes -SizeKB 1024 -Stream" > "$out" 2>&1 &
pid=$!
for _ in $(seq 1 1200); do
    n=$(grep -c '^DONE ' "$out" 2>/dev/null || true)
    [ "${n:-0}" -ge "$after" ] && break
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.2
done
"$HERE/w11.sh" stop --force | tail -n 1
kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
done_n=$(grep -c '^DONE [0-9]' "$out" || true)
echo "completed (reported) before the kill: $done_n of $writes writes; the SYNCHRONIZE CACHE $(grep -q '^DONE S' "$out" && echo 'had completed' || echo 'had not completed')"
log=$P3B_RAM/killtest.ranges; : > "$log"
n=0
while read -r i; do
    h=$(python3 -I -c 'import hashlib,sys; print(hashlib.sha256(bytes([int(sys.argv[1]) + 1]) * (1 << 20)).hexdigest())' "$i")
    echo "WRB-SMOKE killtest INFO range $n off=$(( (off + i) * 1048576 )) len=1048576 sha256=$h" >> "$log"; n=$((n + 1))
done < <(grep '^DONE [0-9]' "$out" | awk '{print $2}' | sort -n)
[ "$n" -gt 0 ] || { echo "no write was reported done: the guest was killed too early"; exit 1; }
"$HERE/compare.sh" "$log" killtest "$img" 0 noseed | tail -n 3
echo "killtest: $done_n done writes checked; $((writes - done_n)) were in flight or not started at the kill"
cp "$out" "$P3B_RAM/killtest.last.out"
