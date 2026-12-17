#!/bin/bash
# SPDX-License-Identifier: MIT
# chain.sh - Phase 5 part C (design 31.2.2, 31.2.4, 31.9): ONE cluster image booted again and again, each boot with the verified workload for S2_SECS seconds and then a
# shutdown or a restart asked for at once (s2-drive.sh), watched until QEMU's power-off or reset event. The first run imports the raw image (a fresh image: nothing booted
# it before), the others boot the same cluster image again (the image the last run left). The runs are the ones a shutdown or restart takes: the time from the request to
# QEMU's event is in each run's shutdown.txt, the driver's lines in driver.log.
#
#   chain.sh --name NAME --out DIR [--modes "shutdown restart ..."] [--mem MB] [--wait S] [--secs S] [--from N]
#   --name NAME   the raw image $P3B_RAM/p4/NAME.raw (made by p5-image.sh, with the pagefile) for the first run, then the cluster image p4-NAME
#   --out DIR     a directory per run: DIR/<n>-<mode>
#   --modes       one word per run, shutdown or restart (default: shutdown restart shutdown restart shutdown restart)
#   --from N      start with run N of the list: the cluster image p4-NAME exists already (an interrupted chain)
# The cluster image is kept at the end (cluster.sh image-delete NAME removes it).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
P4=$HERE/../p4
name="" out="" modes="shutdown restart shutdown restart shutdown restart" mem=3072 wait=300 secs=900 from=1
while [ $# -gt 0 ]; do case $1 in
  --name) name=$2; shift 2;; --out) out=$2; shift 2;; --modes) modes=$2; shift 2;; --mem) mem=$2; shift 2;; --wait) wait=$2; shift 2;; --secs) secs=$2; shift 2;; --from) from=$2; shift 2;;
  *) echo "chain.sh: unknown option $1" >&2; exit 2;; esac; done
[[ $name =~ ^[a-z0-9][a-z0-9-]{0,20}$ ]] && [ -n "$out" ] || { echo "usage: see the header" >&2; exit 2; }
mkdir -p "$out"
i=0
for mode in $modes; do
    i=$((i + 1))
    [ "$i" -ge "$from" ] || continue
    case $mode in shutdown | restart) ;; *) echo "chain.sh: mode $mode" >&2; exit 2;; esac
    first=(--reuse-image)
    [ "$i" = 1 ] && first=(--reuse-raw)
    echo "chain: run $i ($mode) at $(date -u +%FT%TZ)"
    S2_MODE=$mode S2_ETW=0 S2_SECS=${S2_SECS:-30} S2_WAIT=$wait \
        "$P4/p4b-pxe.sh" --name "$name" "${first[@]}" --keep-image --out "$out/$i-$mode" --mem "$mem" --secs "$secs" \
        --drive "$HERE/s2-drive.sh" --drive-secs "$secs" > "$out/$i-$mode.run" 2>&1
    rc=$?
    echo "chain: run $i ($mode): rc $rc; $(cat "$out/$i-$mode/shutdown.txt" 2>/dev/null || echo 'no shutdown.txt'); $(tail -n 1 "$out/$i-$mode.run" | cut -c1-200)"
done
echo "chain: done at $(date -u +%FT%TZ)"
