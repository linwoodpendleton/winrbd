#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# oracle.sh - runs INSIDE the Phase 2 lab VM, as the lab user, under ~/w/p3b-run (its own directory, deleted by `clean`).
# It is the Linux side of every part B check: what the cluster really holds, read three independent ways (the core through wr-rbd, the
# stock `rbd export`, and the Linux kernel client), and what the cluster says about its own usage. The guest's tools print SHA-256 of
# ranges; the checks compare them with these. Started by cluster.sh, never by hand on a shared machine.
#
#   oracle.sh build | build-state           build wr-rbd from the staged tree (detached; the lab VM is slow on a loaded box)
#   oracle.sh pattern-sha SEED OFF:LEN...   the SHA-256 of the seeded pattern of the guest's tools (no cluster access)
#   oracle.sh core   IMG OFF:LEN...         SHA-256 of the ranges read through the core, with the image user's own key
#   oracle.sh krbd   IMG OFF:LEN...         the same through the kernel client (mapped read-only with the user's own key)
#   oracle.sh export IMG OFF:LEN...         the same out of `rbd export` of the whole image
#   oracle.sh du IMG                        provisioned and used bytes (rbd du, JSON)
#   oracle.sh ntfs IMG PATH [OFFSET]        SHA-256 of a file inside an NTFS partition of the image (ntfscat, no mount). OFFSET (bytes) is the partition's
#                                           offset, for a disk that Windows partitioned with 4096-byte sectors: the kernel client reads that GPT with 512-byte
#                                           sectors and sees no partition, so the partition is read through a read-only loop device at its offset
#   oracle.sh zeros IMG OFF:LEN...          "zero" or "data" for each range, read through the core
#   oracle.sh clean
# The key of an image user is in $W/keys/IMG.keyring (mode 600), put there by cluster.sh; it is never printed.
set -euo pipefail
W=$HOME/w/p3b-run
MON=${P3B_MON:-10.77.0.10:3300}
POOL=${P3B_POOL:-winrbd}
PY=(python3 -I "$W/check-serial.py")
cmd=${1:-}; shift || true
WR="$W/build/wr-rbd --mon $MON --pool $POOL"
kr() { echo "$W/keys/$1.keyring"; }

# OFF:LEN words -> the array RA = (--range OFF:LEN ...) for check-serial.py
RA=()
rargs() { local r; RA=(); for r in "$@"; do RA+=(--range "$r"); done; }

case "$cmd" in
build)
    cd "$W"; rm -f build.rc
    # shellcheck disable=SC2016  # the detached shell expands $HOME
    nohup bash -c 'cd "$HOME/w/p3b-run" && cmake -S harness -B build -DCMAKE_BUILD_TYPE=Release >build-cfg.log 2>&1 && nice -n 19 cmake --build build --target wr-rbd -j3 >build.log 2>&1; echo $? > build.rc' >/dev/null 2>&1 </dev/null &
    echo started ;;
build-state)
    if [ -f "$W/build.rc" ]; then
        if [ "$(cat "$W/build.rc")" = 0 ] && [ -x "$W/build/wr-rbd" ]; then echo built; else echo failed; tail -5 "$W/build.log" >&2 || true; fi
    else echo running; fi ;;
pattern-sha)
    seed=$1; shift; rargs "$@"
    "${PY[@]}" pattern-sha --seed "$seed" "${RA[@]}" ;;
core)
    IMG=$1; shift
    declare -A H=()
    for r in "$@"; do
        o=${r%%:*}; l=${r##*:}
        $WR --user "$IMG" --keyring "$(kr "$IMG")" --image "$IMG" read "$o" "$l" "$W/r.bin" >"$W/read.out" 2>&1 || { tail -3 "$W/read.out" >&2; echo "wr-rbd read $r failed" >&2; exit 1; }
        H["$r"]=$(sha256sum "$W/r.bin" | cut -d' ' -f1)
    done
    rm -f "$W/r.bin"
    hl=(); for k in "${!H[@]}"; do hl+=("$k=${H[$k]}"); done
    python3 -I -c 'import json,sys; print(json.dumps(dict(a.split("=",1) for a in sys.argv[1:]), sort_keys=True))' "${hl[@]}" ;;
zeros)
    IMG=$1; shift
    for r in "$@"; do
        o=${r%%:*}; l=${r##*:}
        $WR --user "$IMG" --keyring "$(kr "$IMG")" --image "$IMG" read "$o" "$l" "$W/r.bin" >"$W/read.out" 2>&1 || { tail -3 "$W/read.out" >&2; echo "wr-rbd read $r failed" >&2; exit 1; }
        if cmp -s "$W/r.bin" <(head -c "$l" /dev/zero); then echo "$r zero"; else echo "$r data"; fi
    done
    rm -f "$W/r.bin" ;;
krbd)
    IMG=$1; shift
    dev=$(sudo rbd map "$POOL/$IMG" --read-only --id "$IMG" --keyring "$(kr "$IMG")")
    trap 'sudo rbd unmap "$dev" >/dev/null 2>&1 || true' EXIT
    rargs "$@"
    sudo "${PY[@]}" file-hashes --file "$dev" "${RA[@]}" ;;
export)
    IMG=$1; shift
    rm -f "$W/export.raw"
    sudo rbd export --no-progress "$POOL/$IMG" "$W/export.raw" >/dev/null 2>&1
    sudo chown "$(id -u)" "$W/export.raw" 2>/dev/null || true
    rargs "$@"
    "${PY[@]}" file-hashes --file "$W/export.raw" "${RA[@]}"
    rm -f "$W/export.raw" ;;
du)
    sudo rbd du --format json "$POOL/${1:?image}" ;;
ntfs)
    IMG=$1 NAME=$2 OFF=${3:-}
    dev=$(sudo rbd map "$POOL/$IMG" --read-only --id "$IMG" --keyring "$(kr "$IMG")")
    loopdev=""
    trap '[ -n "$loopdev" ] && sudo losetup -d "$loopdev" >/dev/null 2>&1; sudo rbd unmap "$dev" >/dev/null 2>&1 || true' EXIT
    sleep 2
    part=""
    if [ -n "$OFF" ]; then
        loopdev=$(sudo losetup -r -f --show -o "$OFF" "$dev")
        sudo ntfsinfo -m "$loopdev" >/dev/null 2>&1 && part=$loopdev
    else
        for p in "${dev}p1" "${dev}p2" "${dev}p3"; do
            if [ -b "$p" ] && sudo ntfsinfo -m "$p" >/dev/null 2>&1; then part=$p; break; fi
        done
    fi
    [ -n "$part" ] || { echo "no NTFS partition on $dev" >&2; exit 1; }
    sudo ntfscat -f "$part" "$NAME" | sha256sum | cut -d' ' -f1 ;;
clean)
    cd "$HOME"; rm -rf "${W:?}"; echo removed ;;
*) sed -n '2,24p' "$0"; exit 2 ;;
esac
