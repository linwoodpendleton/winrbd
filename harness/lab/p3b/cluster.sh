#!/bin/bash
# SPDX-License-Identifier: MIT
# cluster.sh - throwaway cephx users and images on the Phase 2 lab cluster, and the Linux oracle, for the part B runs.
#
#   cluster.sh create NAME SIZE [aes|aes256k]   image winrbd/wrtest-p3b-NAME (layering only, SIZE like 512M or 2G, at most 4G) and the user
#                                               client.wrtest-p3b-NAME (mon 'profile rbd', osd 'profile rbd pool=winrbd'); the user's keyring
#                                               goes to $P3B_RAM/keys/ (mode 600) and into the lab VM's oracle directory; never printed.
#                                               Default key type aes (the kernel client cannot use aes256k, and krbd is the oracle)
#   cluster.sh delete NAME | delete-all         remove such an image, its snapshots and its user, and the key files (only wrtest-p3b-*)
#   cluster.sh list                             the wrtest-p3b-* users and images and the key files (names only)
#   cluster.sh keyfile NAME                     the path of the keyring on this machine (not its content)
#   cluster.sh stage                            copy the tree's core + harness, oracle.sh and check-serial.py into the lab VM; start the wr-rbd build
#   cluster.sh stage-wait                       wait for that build (up to 20 min)
#   cluster.sh oracle ARGS...                   run oracle.sh in the lab VM (see its header)
#   cluster.sh clean                            delete every throwaway thing: images, users, key files here and in the VM, the VM's work directory
#
# Everything it creates starts with wrtest-p3b-; nothing else on the cluster is read for content, changed or removed (the pool winrbd, img-*,
# client.winrbd*, the other users). The lab VM is the one lab-vm.sh starts.
# shellcheck disable=SC2016,SC2094,SC2010  # remote commands expand $HOME in the VM, on purpose
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "$HERE/lib.sh"
p3b_need_box
POOL=winrbd
PRE=wrtest-p3b-
KEYS=$P3B_RAM/keys
TREE=${P3B_TREE:-$P3B_RAM/tree-p3b}
CHECK=${P3B_CHECK_SERIAL:-$HERE/../p3/check-serial.py}
[ -f "$CHECK" ] || CHECK=$HERE/check-serial.py      # a copy next to the scripts, when they run outside the repository

vm() { "$HERE/lab-vm.sh" ssh "$@"; }
norm() { local n=$1; case $n in "$PRE"*) ;; *) n=$PRE$n ;; esac
    [[ $n =~ ^wrtest-p3b-[a-z0-9][a-z0-9-]{0,30}$ ]] || p3b_die "bad name '$1': lower-case letters, digits and '-'"; printf '%s' "$n"; }
size_mb() { local s=$1 n; [[ $s =~ ^([0-9]+)([MG])$ ]] || p3b_die "bad size '$s': use e.g. 512M or 2G"
    n=${BASH_REMATCH[1]}; [ "${BASH_REMATCH[2]}" = G ] && n=$((n * 1024))
    { [ "$n" -ge 4 ] && [ "$n" -le 4096 ]; } || p3b_die "size $s out of range: 4M to 4G (the lab VM's disks are small)"; printf '%s' "$n"; }
need_vm() { "$HERE/lab-vm.sh" status | grep -q 'running' || p3b_die "the lab VM is not running (lab-vm.sh start)"; }

rm_image() { # IMG
    vm "sudo rbd info $POOL/$1" >/dev/null 2>&1 || return 0
    if vm 'sudo rbd showmapped' 2>/dev/null | awk -v n="$1" '$3 == n {f = 1} END {exit !f}'; then p3b_die "$1 is mapped in the VM (krbd): unmap it first"; fi
    vm "sudo rbd snap purge --no-progress $POOL/$1" >/dev/null 2>&1 || true
    vm "sudo rbd rm --no-progress $POOL/$1" >/dev/null && p3b_note "image $POOL/$1 removed"
}
rm_user() { # IMG
    if vm "sudo ceph auth get client.$1" >/dev/null 2>&1; then vm "sudo ceph auth rm client.$1" >/dev/null && p3b_note "user client.$1 removed"; fi
}
rm_keys() { # IMG
    [ -f "$KEYS/$1.keyring" ] && { shred -u "$KEYS/$1.keyring" 2>/dev/null || rm -f "$KEYS/$1.keyring"; }
    vm "shred -u \$HOME/w/p3b-run/keys/$1.keyring 2>/dev/null || rm -f \$HOME/w/p3b-run/keys/$1.keyring" >/dev/null 2>&1 || true
}

case ${1:-} in
  create)
    need_vm
    name=$(norm "${2:?NAME}"); mb=$(size_mb "${3:?SIZE}"); kt=${4:-aes}
    case $kt in aes|aes256k) ;; *) p3b_die "key type must be aes or aes256k" ;; esac
    vm "sudo ceph auth get client.$name" >/dev/null 2>&1 && p3b_die "user client.$name exists already: delete it first (a leftover has unknown caps)"
    vm "sudo rbd info $POOL/$name" >/dev/null 2>&1 && p3b_die "image $POOL/$name exists already: delete it first"
    vm "sudo rbd create $POOL/$name --size ${mb}M --image-feature layering"
    cargs="auth get-or-create client.$name mon 'profile rbd' osd 'profile rbd pool=$POOL'"
    [ "$kt" = aes ] && cargs="$cargs -- --key_type aes"
    vm "sudo ceph $cargs" >/dev/null
    ( umask 077; mkdir -p "$KEYS"; vm "sudo ceph auth get client.$name" > "$KEYS/$name.keyring" 2>/dev/null )
    chmod 600 "$KEYS/$name.keyring"
    # the key's type as the cluster really issued it (a decoded secret of 28 bytes is aes, 44 aes256k); the key itself is not printed
    n=$(grep -m1 'key = ' "$KEYS/$name.keyring" | awk '{print $3}' | base64 -d 2>/dev/null | wc -c | tr -d ' ')
    p3b_note "created image $POOL/$name (${mb} MiB) and client.$name (key blob $n bytes: 28 = aes, 44 = aes256k), keyring $KEYS/$name.keyring (mode 600)"
    if vm 'test -d $HOME/w/p3b-run' >/dev/null 2>&1; then
        vm 'mkdir -p $HOME/w/p3b-run/keys && chmod 700 $HOME/w/p3b-run/keys' >/dev/null
        vm "umask 077; cat > \$HOME/w/p3b-run/keys/$name.keyring" < "$KEYS/$name.keyring"
    else p3b_note "the oracle directory does not exist yet: run 'stage' and create the users again, or copy the keyring with 'stage' (it copies every keyring here)"; fi ;;
  delete)
    need_vm; name=$(norm "${2:?NAME}"); rm_image "$name"; rm_user "$name"; rm_keys "$name" ;;
  delete-all)
    need_vm
    for u in $(vm 'sudo ceph auth ls 2>/dev/null' | grep -o "^client\.${PRE}[a-z0-9-]*"); do n=${u#client.}; rm_image "$n"; rm_user "$n"; rm_keys "$n"; done
    for i in $(vm "sudo rbd ls $POOL" | grep "^$PRE" || true); do rm_image "$i"; done
    for f in "$KEYS/$PRE"*.keyring; do [ -e "$f" ] && { shred -u "$f" 2>/dev/null || rm -f "$f"; }; done
    rmdir "$KEYS" 2>/dev/null || true ;;
  list)
    need_vm
    echo "users:";  vm 'sudo ceph auth ls 2>/dev/null' | grep -o "^client\.${PRE}[a-z0-9-]*" || echo "  none"
    echo "images:"; vm "sudo rbd ls $POOL" | grep "^$PRE" || echo "  none"
    echo "key files here:"; ls -1 "$KEYS" 2>/dev/null | grep "^$PRE" || echo "  none" ;;
  keyfile) echo "$KEYS/$(norm "${2:?NAME}").keyring" ;;
  stage)
    need_vm
    [ -d "$TREE/core" ] && [ -d "$TREE/harness" ] || p3b_die "no tree at $TREE (core/ and harness/): put a copy of the repository there (P3B_TREE)"
    vm 'rm -rf $HOME/w/p3b-run && mkdir -p $HOME/w/p3b-run/harness $HOME/w/p3b-run/keys && chmod 700 $HOME/w/p3b-run/keys'
    tar -C "$TREE" -cf - core harness/CMakeLists.txt harness/cmake harness/host harness/src harness/test harness/tests | vm 'tar -xf - -C $HOME/w/p3b-run'
    vm 'cat > $HOME/w/p3b-run/oracle.sh && chmod 700 $HOME/w/p3b-run/oracle.sh' < "$HERE/oracle.sh"
    vm 'cat > $HOME/w/p3b-run/check-serial.py && chmod 600 $HOME/w/p3b-run/check-serial.py' < "$CHECK"
    for f in "$KEYS"/"$PRE"*.keyring; do [ -e "$f" ] || continue; vm "umask 077; cat > \$HOME/w/p3b-run/keys/$(basename "$f")" < "$f"; done
    vm '$HOME/w/p3b-run/oracle.sh build' ;;
  stage-wait)
    for i in $(seq 1 120); do
        st=$(vm '$HOME/w/p3b-run/oracle.sh build-state' 2>&1 | head -n 1)
        case $st in built) echo built; exit 0 ;; failed) vm '$HOME/w/p3b-run/oracle.sh build-state' >&2; exit 1 ;; esac
        sleep 10
    done
    p3b_die "the wr-rbd build did not finish in 20 minutes" ;;
  oracle) shift; cmd=$(printf '%q ' "$@"); vm "\$HOME/w/p3b-run/oracle.sh $cmd" ;;
  clean)
    "$0" delete-all
    vm '$HOME/w/p3b-run/oracle.sh clean' >/dev/null 2>&1 || vm 'rm -rf $HOME/w/p3b-run' || true
    echo "cluster side clean" ;;
  *) sed -n '2,22p' "$0"; exit 2 ;;
esac
