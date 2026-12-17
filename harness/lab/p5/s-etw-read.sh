#!/bin/bash
# SPDX-License-Identifier: MIT
# s-etw-read.sh - Phase 5 part C (design 31.1): decode the trace file that a stopped guest left on its scratch disk (s2-drive.sh, m2-run.sh --scratch), in the throwaway tool guest (the scratch disk is
# its second disk), into text. Read-only on the scratch disk apart from what Windows writes when it mounts a volume.
#   s-etw-read.sh SCRATCH.raw OUT.txt [ETLNAME]
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../p3b/lib.sh"
p3b_need_box
scr=${1:?SCRATCH.raw}; out=${2:?OUT.txt}; etl=${3:-shut.etl}
case $(readlink -f "$scr") in "$P3B_RAM"/*) ;; *) p3b_die "$scr is not below $P3B_RAM";; esac
W=$HERE/../p3b/w11.sh
trap '"$W" stop >/dev/null 2>&1 || true' EXIT
export W11_EXTRA="-drive if=none,id=scr,file=$scr,format=raw -device ide-hd,drive=scr,bus=ahci.1,serial=P5SCRATCHRD"
"$W" start --reuse --wait | tail -n 1
"$W" ssh 'powershell -NoProfile -Command "New-Item -Force -ItemType Directory C:\lab\p5 | Out-Null"'
"$W" put "$HERE"/guest/s-etw-read.ps1 C:/lab/p5/
"$W" ssh "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\p5\\s-etw-read.ps1 -Name $etl" | cut -c1-240
"$W" get 'C:/lab/p5/shut-events.txt' "$out"
"$W" stop | tail -n 1
