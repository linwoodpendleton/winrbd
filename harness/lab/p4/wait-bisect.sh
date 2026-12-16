#!/bin/bash
# SPDX-License-Identifier: MIT
# wait-bisect.sh - Phase 4 part C, C2 (design 29.4): the least working AttachWaitMs, measured on ONE image of the lab cluster.
#
#   wait-bisect.sh prepare --name NAME [--attach-wait MS] [--default-readahead]
#        injects an image (the normal driver, the late load group, a boot-start afd.sys, the NIC miniport boot-start, handoff mode), imports it as p4-NAME, KEEPS the raw file
#        and looks up the value cell of AttachWaitMs in it (reg-dword-patch.py find): the offsets are kept in $P3B_RAM/p4/NAME.offsets
#   wait-bisect.sh boot --name NAME --wait MS --out DIR [--secs N] [--default-readahead]
#        writes MS into those offsets of the image IN THE CLUSTER (the image is mapped with the kernel client inside the lab VM, four bytes are written, it is unmapped), then
#        boots it (p4b-pxe.sh --reuse-image): the driver's own log line "attach wait N ms" says which value the system read, and the run is only valid if it equals MS
#   wait-bisect.sh find --name NAME [--attach-wait MS]   (re)finds the value cells in the image in the cluster (kernel client, a few minutes), when the raw file is gone
#   wait-bisect.sh clean --name NAME     deletes the image and the raw file
# The same image is booted again and again (the guest writes to it, as in the five cold boots of part B): what is measured is the wait, not a fresh image.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../p3b/lib.sh"
p3b_need_box
cmd=${1:?prepare|boot|clean}; shift
name="" aw=90000 wait="" out="" secs=300 ra=()
while [ $# -gt 0 ]; do case $1 in
  --name) name=$2; shift 2;; --attach-wait) aw=$2; shift 2;; --wait) wait=$2; shift 2;; --out) out=$2; shift 2;; --secs) secs=$2; shift 2;;
  --default-readahead) ra=(--default-readahead); shift;; *) p3b_die "unknown option $1";; esac; done
[[ $name =~ ^[a-z0-9][a-z0-9-]{0,20}$ ]] || p3b_die "--name"
R=$P3B_RAM/p4
raw=$R/$name.raw
offs=$R/$name.offsets
LABVM=$HERE/../p3b/lab-vm.sh
KR=$P3B_RAM/keys/wrtest-p4-b.keyring
# the kernel RBD client of the lab VM with the throwaway user's keyring (the cluster's admin key is of the new type that the kernel client cannot take); the keyring goes
# into a mode-600 file in the VM for the time of the mapping and is shredded as soon as `rbd map` has returned, success or not: never in an argument
krbd_map() {
    local out rc=0
    "$LABVM" ssh 'umask 077; cat > /tmp/p4b.keyring' < "$KR" || rc=1
    if [ "$rc" = 0 ]; then out=$("$LABVM" ssh "sudo rbd map --id wrtest-p4-b --keyring /tmp/p4b.keyring winrbd-boot/p4-$name") || rc=1; fi
    # the kernel client has the key once the map is done (or has failed): the file goes at once, whatever happened, so a failed map leaves nothing behind
    "$LABVM" ssh 'shred -u /tmp/p4b.keyring' >/dev/null 2>&1 || true
    [ "$rc" = 0 ] || return 1
    printf '%s\n' "$out" | tail -n 1
}
krbd_unmap() { "$LABVM" ssh "sudo rbd unmap $1; shred -u /tmp/p4b.keyring" >/dev/null 2>&1 || true; }
case $cmd in
  prepare)
    # the first boot of the image is the caller's (p4b-pxe.sh --keep-raw does the injection and the import; its boot is the first measurement)
    "$HERE/p4b-pxe.sh" --name "$name" --out "$R/runs/$name-first" --pkg 'C:\lab\p4\pkg\LabRelease' --attach-wait "$aw" --load-group 'winrbd late' --tag 1 --svc Afd=0 \
        --keep-image --keep-raw --secs "$secs" --shutdown 150 "${ra[@]}" || true
    [ -f "$raw" ] || p3b_die "no $raw: the injection failed"
    python3 -I "$HERE/reg-dword-patch.py" find "$raw" AttachWaitMs "$aw" > "$offs"
    echo "value cells of AttachWaitMs=$aw in $raw: $(wc -l < "$offs") ($(tr '\n' ' ' < "$offs"))"
    rm -f "$raw" ;;
  boot)
    [ -s "$offs" ] && [[ $wait =~ ^[0-9]{1,6}$ ]] && [ -n "$out" ] || p3b_die "need --wait, --out and a prepared image"
    dev=$(krbd_map)
    [[ $dev =~ ^/dev/rbd[0-9]+$ ]] || p3b_die "rbd map gave '$dev'"
    trap 'krbd_unmap "$dev"' EXIT
    while read -r o; do "$LABVM" ssh "sudo python3 -I - write $dev $o $wait" < "$HERE/reg-dword-patch.py"; done < "$offs"
    krbd_unmap "$dev"; trap - EXIT
    "$HERE/p4b-pxe.sh" --name "$name" --reuse-image --keep-image --out "$out" --secs "$secs" --shutdown 150 "${ra[@]}" || true
    echo "driver says: $(grep -a -o 'attach wait [0-9]* ms' "$out/driver.log" | head -n 1); wanted: $wait ms" ;;
  find)
    dev=$(krbd_map); [[ $dev =~ ^/dev/rbd[0-9]+$ ]] || p3b_die "rbd map gave '$dev'"
    "$LABVM" ssh "sudo python3 -I - find $dev AttachWaitMs $aw" < "$HERE/reg-dword-patch.py" > "$offs" || true
    krbd_unmap "$dev"; echo "value cells: $(wc -l < "$offs") ($(tr '\n' ' ' < "$offs"))" ;;
  clean)
    "$HERE/cluster.sh" image-delete "$name"; rm -f "$raw" "$offs" ;;
  *) p3b_die "prepare|boot|clean" ;;
esac
