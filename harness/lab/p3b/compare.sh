#!/bin/bash
# SPDX-License-Identifier: MIT
# compare.sh - the three-way (really four-way) comparison of the part B checks, on the lab box.
#
#   compare.sh GUEST_LOG STEP IMAGE SEED [guest|noseed]
#
# GUEST_LOG holds the lines of `rbdsmoke hash|fill|verify --step STEP` ("WRB-SMOKE STEP INFO range N off=O len=L sha256=H [match=seed:S] ..."); STEP is an
# anchored regular expression (load-verify-[0-9]+ takes the lines of every profile of a load run; a line with `match=seed:S` is compared with its own seed S,
# any other line with SEED, the fourth argument). For every range it
# reads, this script asks the Linux side for the SHA-256 of the same bytes through the core (`wr-rbd`), through the kernel client (krbd, mapped
# read-only) and out of `rbd export`, and for the seeded pattern's SHA-256 (the guest's tools define the pattern; check-serial.py reproduces it).
# It prints one row per range and says PASS only when the guest's hash, the core's, krbd's, the export's and (unless `noseed`) the pattern's are one value.
# Needs the lab VM and the image's user (cluster.sh create). Exit code 0 = all rows equal, 1 = a difference, 2 = nothing to compare.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
log=${1:?GUEST_LOG}; step=${2:?STEP}; img=${3:?IMAGE}; seed=${4:-0}; mode=${5:-seed}
case $img in wrtest-p3b-*) ;; *) img=wrtest-p3b-$img ;; esac
mapfile -t rows < <(tr -d '\r' < "$log" | awk -v s="^($step)$" -v d="$seed" '{ sub(/^P3B-LAB [A-Za-z0-9-]+ INFO /, "") } $1 == "WRB-SMOKE" && $2 ~ s && $4 == "range" {
    delete v; for (i = 5; i <= NF; i++) { n = index($i, "="); if (n) v[substr($i, 1, n - 1)] = substr($i, n + 1) }
    sd = d; if (v["match"] ~ /^seed:/) sd = substr(v["match"], 6); print v["off"] ":" v["len"] " " v["sha256"] " " sd }')
[ "${#rows[@]}" -gt 0 ] || { echo "compare: no range lines for step $step in $log" >&2; exit 2; }
rs=(); for r in "${rows[@]}"; do rs+=("${r%% *}"); done
jget() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d.get(sys.argv[1], ""))' "$1"; }
core=$("$HERE/cluster.sh" oracle core "$img" "${rs[@]}")
krbd=$("$HERE/cluster.sh" oracle krbd "$img" "${rs[@]}")
exp=$("$HERE/cluster.sh" oracle export "$img" "${rs[@]}")
declare -A pat=()
if [ "$mode" = seed ]; then
    for sd in $(for r in "${rows[@]}"; do echo "${r##* }"; done | sort -u); do
        gr=(); for r in "${rows[@]}"; do [ "${r##* }" = "$sd" ] && gr+=("${r%% *}"); done
        while read -r k v; do pat["$sd $k"]=$v; done < <("$HERE/cluster.sh" oracle pattern-sha "$sd" "${gr[@]}")
    done
fi
bad=0
printf '%-26s %-9s %-9s %-9s %-9s %-9s %s\n' range guest core krbd export pattern verdict
for r in "${rows[@]}"; do
    rg=${r%% *}; g=${r#* }; sd=${g#* }; g=${g%% *}
    c=$(printf '%s' "$core" | jget "$rg"); k=$(printf '%s' "$krbd" | jget "$rg"); e=$(printf '%s' "$exp" | jget "$rg")
    p=$g; [ "$mode" = seed ] && p=${pat["$sd $rg"]:-none}
    v=EQUAL; if [ "$g" != "$c" ] || [ "$g" != "$k" ] || [ "$g" != "$e" ] || [ "$g" != "$p" ]; then v=DIFFERENT; bad=1; fi
    printf '%-26s %-9s %-9s %-9s %-9s %-9s %s\n' "$rg" "${g:0:8}" "${c:0:8}" "${k:0:8}" "${e:0:8}" "${p:0:8}" "$v"
done
if [ "$bad" -eq 0 ]; then echo "P3B-LAB compare PASS ${#rows[@]} range(s) of $img: Windows, the core, krbd, rbd export$([ "$mode" = seed ] && echo ' and the pattern') give one SHA-256"; else echo "P3B-LAB compare FAIL a hash differs"; exit 1; fi
