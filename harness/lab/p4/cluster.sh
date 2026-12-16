#!/bin/bash
# SPDX-License-Identifier: MIT
# cluster.sh - the lab cluster side of the Phase 4 part A runs: more OSDs, one pool for boot images, an image import that
# streams a raw disk image into RBD, and throwaway cephx users. Runs on the lab box, next to ../p3b/lab-vm.sh (which starts the VM).
#
#   cluster.sh grow                    add the empty extra disks of the lab VM (P3B_EXTRA_OSDS, lab-vm.sh) as OSDs and wait for the PGs
#   cluster.sh pool-create             pool winrbd-boot (size P4_POOL_SIZE, default 3, min_size 2 (1 when the size is 2), rule winrbd_osd, 32 PGs, application rbd). The OSD disks of
#                                      the lab VM are files in the RAM disk of the box: a 13 GB Windows image costs 13 GB x SIZE of it. Size 2 is a lab-only deviation
#   cluster.sh user-restore NAME       re-create client.wrtest-p4-NAME from the keyring file kept in $P3B_RAM/keys (after the lab cluster was made again: the key is
#                                      in an image that was built before)
#   cluster.sh pool-delete             delete the pool and every image in it (only winrbd-boot; mon_allow_pool_delete is set for the call only)
#   cluster.sh import NAME RAWFILE     stream a raw disk image into winrbd-boot/p4-NAME (format 2, layering only; zero runs are not written)
#   cluster.sh image-create NAME SIZE_MIB   an empty image winrbd-boot/p4-NAME (format 2, layering only) for the data-disk runs
#   cluster.sh user-create NAME        client.wrtest-p4-NAME: mon 'profile rbd', osd 'profile rbd pool=winrbd-boot', legacy aes key; the keyring is
#                                      written to $P3B_RAM/keys/ (mode 600), never printed
#   cluster.sh user-delete NAME | image-delete NAME | delete-all
#   cluster.sh info                    osd df, pool stats, images (names and sizes), users (names only)
#   cluster.sh mon-key-file NAME       print the path of the key FILE the iPXE run scripts want (the base64 key only, mode 600)
#   cluster.sh discard-on              (Phase 4 part C, design 29.2) BlueStore sends discards for the space it frees (bdev_enable_discard, one async discard thread) and
#                                      the OSDs are restarted one by one so that the setting is in force; the OSD disks of the lab VM are qcow2 files in the RAM disk opened with
#                                      discard=unmap, so a discard gives the RAM back
#   cluster.sh trim                    with NO image in the pool (refuses otherwise): each OSD in turn is stopped, `ceph-bluestore-tool trim` discards ALL its free space (what
#                                      freed space discard-on did not reach), and it is started again; the pool must be active+clean at the end. Run between lab runs
#   cluster.sh ram                     the RAM disk's use (df), the OSD disk files (allocated and virtual), the cluster's raw use; the figure to compare before and after a run
#
# Everything this script creates starts with wrtest-p4- / p4-; the pool winrbd (img-*, client.winrbd*, wrtest-p3b-*) is never touched.
# shellcheck disable=SC2016,SC2029  # remote commands expand $HOME in the VM, on purpose
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../p3b/lib.sh
if [ -f "$HERE/../p3b/lib.sh" ]; then . "$HERE/../p3b/lib.sh"; else . "$HERE/lib.sh"; fi
p3b_need_box
LABVM=${P4_LABVM:-$HERE/../p3b/lab-vm.sh}
POOL=winrbd-boot
KEYS=$P3B_RAM/keys
HOSTNAME_CEPH=winrbd-p2-ceph
vm() { "$LABVM" ssh "$@"; }
wait_clean() {   # every placement group active+clean (up to 5 minutes)
    local s=""
    for _ in $(seq 1 60); do
        s=$(vm 'sudo ceph pg stat')
        if [[ $s == *active+clean* && ! $s =~ peering|activating|creating|degraded|remapped|backfill|stale|undersized|recover ]]; then return 0; fi
        sleep 5
    done
    p3b_die "the placement groups are not all active+clean after 300 s: $s"
}
norm() { local n=$1; n=${n#wrtest-p4-}; n=${n#p4-}; [[ $n =~ ^[a-z0-9][a-z0-9-]{0,30}$ ]] || p3b_die "bad name '$1': lower-case letters, digits and '-'"; printf '%s' "$n"; }

case ${1:-} in
  grow)
    n=${P3B_EXTRA_OSDS:-0}
    [ "$n" -gt 0 ] || p3b_die "P3B_EXTRA_OSDS is 0: the lab VM has no extra disks"
    for i in $(seq 3 $((2 + n))); do
        dev=$(vm "lsblk -dn -o NAME,SERIAL | awk '\$2==\"winrbd-osd$i\"{print \"/dev/\"\$1}'")
        [ -n "$dev" ] || p3b_die "no disk with serial winrbd-osd$i in the lab VM"
        if vm "sudo ceph osd metadata -f json 2>/dev/null | grep -q '\"devices\": \"$(basename "$dev")\"'"; then p3b_note "$dev is an OSD already"; continue; fi
        p3b_note "adding $dev (winrbd-osd$i) as an OSD"
        vm "sudo ceph orch daemon add osd $HOSTNAME_CEPH:$dev" | tail -n 1
    done
    ok=0
    for _ in $(seq 1 60); do
        up=$(vm 'sudo ceph osd stat -f json' | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d["num_up_osds"], d["num_in_osds"])')
        if [ "$up" = "$((3 + n)) $((3 + n))" ]; then ok=1; break; fi
        sleep 5
    done
    [ "$ok" = 1 ] || p3b_die "not every OSD is up and in after 300 s (up/in: $up, wanted $((3 + n)))"
    p3b_note "osds up/in: $up"
    ok=0
    for _ in $(seq 1 60); do
        s=$(vm 'sudo ceph pg stat')
        if [[ $s == *active+clean* && ! $s =~ peering|activating|creating|degraded|remapped|backfill ]]; then ok=1; break; fi
        sleep 5
    done
    [ "$ok" = 1 ] || p3b_die "the placement groups are not all active+clean after 300 s: $s"
    vm 'sudo ceph osd df; sudo ceph pg stat' ;;
  pool-create)
    vm "sudo ceph osd pool ls | grep -qx $POOL" && { p3b_note "pool $POOL exists"; exit 0; }
    sz=${P4_POOL_SIZE:-3}; [[ $sz =~ ^[23]$ ]] || p3b_die "P4_POOL_SIZE must be 2 or 3"; mn=2; [ "$sz" = 2 ] && mn=1
    vm "sudo ceph osd pool create $POOL 32 32 replicated winrbd_osd && sudo ceph osd pool set $POOL size $sz && sudo ceph osd pool set $POOL min_size $mn && sudo ceph osd pool application enable $POOL rbd" ;;
  user-restore)
    name=$(norm "${2:?NAME}"); u=wrtest-p4-$name
    [ -f "$KEYS/$u.keyring" ] || p3b_die "no keyring file $KEYS/$u.keyring"
    vm "sudo ceph auth import -i /dev/stdin" < "$KEYS/$u.keyring" && p3b_note "client.$u restored from its keyring file" ;;
  pool-delete)
    vm "sudo ceph osd pool ls | grep -qx $POOL" || { p3b_note "no pool $POOL"; exit 0; }
    vm "sudo ceph config set mon mon_allow_pool_delete true && sudo ceph osd pool delete $POOL $POOL --yes-i-really-really-mean-it; sudo ceph config set mon mon_allow_pool_delete false" ;;
  import)
    name=$(norm "${2:?NAME}"); src=${3:?RAWFILE}
    [ -f "$src" ] || p3b_die "no file $src"
    case $src in "$P3B_RAM"/*) ;; *) p3b_die "the raw image must be below $P3B_RAM" ;; esac
    vm "sudo rbd info $POOL/p4-$name" >/dev/null 2>&1 && p3b_die "image $POOL/p4-$name exists: image-delete it first"
    # the guard of part C (design 29.2): an import writes (pool size) x (data) into the OSD disk files in the RAM disk; refuse when that plus the floor does not fit in the free RAM disk
    data=$(du -B1 "$src" | cut -f1); sz=$(vm "sudo ceph osd pool get $POOL size" | awk '{print $2}'); sz=${sz:-3}
    free=$(df -B1 --output=avail "$P3B_RAM" | tail -n 1); floor=$(( ${P4_RAM_FLOOR_GB:-30} * 1073741824 ))
    [ $(( data * sz + floor )) -le "$free" ] || p3b_die "the import needs about $(( data * sz / 1073741824 )) GiB of the RAM disk ($sz copies of $(( data / 1073741824 )) GiB) and the floor is $(( floor / 1073741824 )) GiB, but only $(( free / 1073741824 )) GiB are free: nothing was imported (P4_RAM_FLOOR_GB)"
    p3b_note "importing $(du -h "$src" | cut -f1) of data ($(stat -c %s "$src") bytes virtual) into $POOL/p4-$name"
    start=$(date +%s)
    # a sparse file reads zeros quickly; rbd import skips zero runs, so only the data is written to the cluster
    nice -n 19 cat "$src" | vm "sudo rbd import --image-format 2 --image-feature layering --no-progress - $POOL/p4-$name"
    p3b_note "import took $(( $(date +%s) - start )) s"
    vm "sudo rbd info $POOL/p4-$name | head -n 8; sudo rbd du $POOL/p4-$name" ;;
  image-create)
    name=$(norm "${2:?NAME}"); mib=${3:?SIZE_MIB}; [[ $mib =~ ^[0-9]{1,5}$ ]] || p3b_die "SIZE_MIB must be a number"
    vm "sudo rbd create $POOL/p4-$name --size ${mib}M --image-feature layering" && p3b_note "image $POOL/p4-$name (${mib} MiB) created" ;;
  user-create)
    name=$(norm "${2:?NAME}"); u=wrtest-p4-$name
    vm "sudo ceph auth get client.$u" >/dev/null 2>&1 && p3b_die "user client.$u exists: user-delete it first"
    vm "sudo ceph auth get-or-create client.$u mon 'profile rbd' osd 'profile rbd pool=$POOL' -- --key_type aes" >/dev/null
    ( umask 077; mkdir -p "$KEYS"; vm "sudo ceph auth get client.$u" > "$KEYS/$u.keyring" 2>/dev/null
      grep -m1 'key = ' "$KEYS/$u.keyring" | awk '{print $3}' | tr -d '\n' > "$KEYS/$u.key" )
    chmod 600 "$KEYS/$u.keyring" "$KEYS/$u.key"
    p3b_note "created client.$u (caps: pool $POOL only), key files in $KEYS (mode 600), not printed" ;;
  mon-key-file) echo "$KEYS/wrtest-p4-$(norm "${2:?NAME}").key" ;;
  user-delete)
    name=$(norm "${2:?NAME}"); u=wrtest-p4-$name
    vm "sudo ceph auth get client.$u" >/dev/null 2>&1 && vm "sudo ceph auth rm client.$u" >/dev/null && p3b_note "user client.$u removed"
    for f in "$KEYS/$u.keyring" "$KEYS/$u.key"; do
        if [ -f "$f" ]; then shred -u "$f" 2>/dev/null || rm -f -- "$f"; fi
    done ;;
  image-delete)
    name=$(norm "${2:?NAME}")
    vm "sudo rbd info $POOL/p4-$name" >/dev/null 2>&1 || exit 0
    vm "sudo rbd snap purge --no-progress $POOL/p4-$name" >/dev/null 2>&1 || true
    vm "sudo rbd rm --no-progress $POOL/p4-$name" && p3b_note "image $POOL/p4-$name removed" ;;
  delete-all)
    for u in $(vm 'sudo ceph auth ls 2>/dev/null' | grep -o '^client\.wrtest-p4-[a-z0-9-]*' || true); do "$0" user-delete "${u#client.wrtest-p4-}"; done
    for i in $(vm "sudo rbd ls $POOL 2>/dev/null" | grep '^p4-' || true); do "$0" image-delete "${i#p4-}"; done
    for f in "$KEYS"/wrtest-p4-*; do
        if [ -f "$f" ]; then shred -u "$f" 2>/dev/null || rm -f -- "$f"; fi
    done ;;
  discard-on)
    vm 'sudo ceph config set osd bdev_enable_discard true && sudo ceph config set osd bdev_async_discard_threads 1'
    for id in $(vm 'sudo ceph osd ls'); do
        wait_clean
        vm "sudo ceph orch daemon restart osd.$id" >/dev/null
        for _ in $(seq 1 60); do
            vm "sudo ceph osd dump -f json" | python3 -I -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if any(o['osd']==$id and o['up']==1 for o in d['osds']) else 1)" && break
            sleep 3
        done
    done
    wait_clean
    for id in $(vm 'sudo ceph osd ls'); do p3b_note "osd.$id bdev_enable_discard = $(vm "sudo ceph config show osd.$id bdev_enable_discard" | tr -d '\r')"; done ;;
  trim)
    n=$(vm "sudo rbd ls $POOL 2>/dev/null | wc -l")
    [ "${n:-0}" -eq 0 ] || p3b_die "the pool $POOL still holds $n image(s): trim runs between runs, with nothing in it"
    vm 'sudo ceph osd set noout' >/dev/null
    trap 'vm "sudo ceph osd unset noout" >/dev/null 2>&1 || true' EXIT
    for id in $(vm 'sudo ceph osd ls'); do
        wait_clean
        # right after the previous OSD came back a placement group can be "unknown" for a moment and the cluster refuses to stop the next one: try again for a minute
        ok=0; for _ in $(seq 1 12); do vm "sudo ceph orch daemon stop osd.$id" >/dev/null 2>&1 && { ok=1; break; }; sleep 5; done
        [ "$ok" = 1 ] || p3b_die "osd.$id cannot be stopped (the cluster says it is not safe)"
        for _ in $(seq 1 60); do vm "sudo ceph orch ps --daemon-type osd --daemon-id $id" | grep -q stopped && break; sleep 2; done
        # fsck first (the tool refuses to trim a store it has not checked), then the confirmed trim of all free space
        p3b_note "osd.$id: $(vm "sudo cephadm shell --name osd.$id -- sh -c 'ceph-bluestore-tool fsck --path /var/lib/ceph/osd/ceph-$id && ceph-bluestore-tool trim --path /var/lib/ceph/osd/ceph-$id --yes-i-really-really-mean-it' 2>&1" | tail -n 2 | tr '\n' ' ')"
        vm "sudo ceph orch daemon start osd.$id" >/dev/null
        for _ in $(seq 1 60); do
            vm "sudo ceph osd dump -f json" | python3 -I -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if any(o['osd']==$id and o['up']==1 for o in d['osds']) else 1)" && break
            sleep 3
        done
    done
    wait_clean ;;
  ram) exec "$HERE/ram.sh" ;;
  info)
    vm 'sudo ceph osd df | tail -n 12'
    vm "sudo ceph osd pool stats $POOL 2>&1 | head -n 4; sudo rbd ls -l $POOL 2>&1 | head; sudo ceph auth ls 2>/dev/null | grep -o '^client\.wrtest-p4-[a-z0-9-]*' || echo 'users: none'" ;;
  *) sed -n '2,28p' "$0"; exit 2 ;;
esac
