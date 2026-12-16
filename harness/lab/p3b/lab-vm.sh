#!/bin/bash
# SPDX-License-Identifier: MIT
# lab-vm.sh - the Phase 2 Ceph lab VM (winrbd-p2-ceph) for the part B runs, from a RAM copy of its disks.
#
#   lab-vm.sh prepare        copy the lab VM disks from the base directory into P3B_RAM (once per machine restart; the base copies stay untouched)
#   lab-vm.sh start          start it through the VM guard (when there is one), wait for ssh
#   lab-vm.sh health         ceph status, health detail, osd tree, crash list (read only)
#   lab-vm.sh ssh [CMD...]   run a command in the VM as the lab user
#   lab-vm.sh stop           power it off (ACPI), then quit QEMU if it does not go
#   lab-vm.sh status         running or not
#   lab-vm.sh clean          delete the RAM copy (the VM must be stopped)
#
# The VM is the one of harness/lab/p2/cluster (same MACs, same multicast layer 2 230.77.12.1:7712, ssh on 127.0.0.1:22232, 4 vCPU, 8 GiB),
# only its writable disks are on the tmpfs and it runs with the default cache mode (the guard refuses O_DIRECT modes on the tmpfs).
#
# Phase 4 addition: P3B_EXTRA_OSDS=N (default 0) and P3B_EXTRA_OSD_GB=G (default 12) add N empty sparse virtio disks `osd3.qcow2`, ... to the VM (they live in
# the RAM disk like the others and are created by `prepare`); the cluster does not use them until `harness/lab/p4/cluster.sh grow` adds them as OSDs.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "$HERE/lib.sh"
p3b_need_box

SRC=$P3B_BASE/lab-p2                  # the lab directory as the phase 2 scripts left it (disks in vm/, key in ssh/)
D=$P3B_RAM/lab-p2
NAME=winrbd-p2-ceph
PORT=22232
MAC_INET=52:54:00:77:12:01
MAC_PRIV=52:54:00:77:12:10
KEY=$SRC/ssh/id_ed25519
LAB_USER=${P3B_LAB_USER:?set P3B_LAB_USER (the ssh account of the lab VM) in p3b.env}
EXTRA_OSDS=${P3B_EXTRA_OSDS:-0}
EXTRA_GB=${P3B_EXTRA_OSD_GB:-12}
OSD_CAP_GB=${P3B_OSD_CAP_GB:-72}   # Phase 4 part C: the most all OSD disks together may ever hold in the RAM disk (their virtual sizes added up): `prepare` refuses a bigger lab
[[ $EXTRA_OSDS =~ ^[0-9]$ ]] && [[ $EXTRA_GB =~ ^[0-9]{1,3}$ ]] || p3b_die "P3B_EXTRA_OSDS must be 0 to 9 and P3B_EXTRA_OSD_GB a number"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10)

# shellcheck disable=SC2029
vm_ssh() { ssh "${SSH_OPTS[@]}" "$LAB_USER"@127.0.0.1 "$@"; }

case ${1:-} in
  prepare)
    [ -d "$SRC/vm" ] || p3b_die "no lab directory $SRC/vm"
    mkdir -p "$D"
    for f in root osd0 osd1 osd2; do
        if [ -f "$D/$f.qcow2" ]; then p3b_note "$f.qcow2 is already in the RAM disk"; continue; fi
        p3b_note "copying $f.qcow2 ($(du -h "$SRC/vm/$f.qcow2" | cut -f1) on disk)"
        if nice -n 19 cp --sparse=always "$SRC/vm/$f.qcow2" "$D/$f.qcow2.part"; then mv "$D/$f.qcow2.part" "$D/$f.qcow2"; else p3b_die "copy of $f.qcow2 failed"; fi
    done
    for i in $(seq 3 $((2 + EXTRA_OSDS))); do
        [ -f "$D/osd$i.qcow2" ] || qemu-img create -q -f qcow2 "$D/osd$i.qcow2" "${EXTRA_GB}G" || p3b_die "cannot create osd$i.qcow2"
    done
    # the cap of part C (design 29.2): the OSD disks are files in the RAM disk and can never use more than their virtual size, so that sum is the bound
    tot=0
    for f in osd0 osd1 osd2 $(seq -f 'osd%g' 3 $((2 + EXTRA_OSDS))); do
        [ -f "$D/$f.qcow2" ] || continue
        v=$(qemu-img info --output=json "$D/$f.qcow2" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["virtual-size"])')
        tot=$(( tot + v ))
    done
    [ "$tot" -le $(( OSD_CAP_GB * 1073741824 )) ] || p3b_die "the OSD disks add up to $(( tot / 1073741824 )) GiB, above the cap of $OSD_CAP_GB GiB (P3B_OSD_CAP_GB): fewer or smaller extra disks"
    p3b_note "OSD disks: $(( tot / 1073741824 )) GiB virtual in all (cap $OSD_CAP_GB GiB)"
    cp "$SRC/vm/seed.iso" "$D/seed.iso"
    for f in root osd0 osd1 osd2; do qemu-img check "$D/$f.qcow2" | tail -n 3 | head -n 1; done
    p3b_load ;;
  start)
    p3b_pid_alive "$D/qemu.pid" "$NAME" && { echo "$NAME already running (pid $(cat "$D/qemu.pid"))"; exit 0; }
    for f in root osd0 osd1 osd2; do [ -f "$D/$f.qcow2" ] || p3b_die "no $D/$f.qcow2: run prepare first"; done
    extra=()
    for i in $(seq 3 $((2 + EXTRA_OSDS))); do
        [ -f "$D/osd$i.qcow2" ] || p3b_die "no $D/osd$i.qcow2: run prepare first (P3B_EXTRA_OSDS=$EXTRA_OSDS)"
        extra+=(-drive "file=$D/osd$i.qcow2,if=none,id=osd$i,format=qcow2,discard=unmap" -device "virtio-blk-pci,drive=osd$i,serial=winrbd-osd$i")
    done
    p3b_mac_port_free "$MAC_INET" "$MAC_PRIV" -- "$PORT"
    rm -f "$D/qemu.pid" "$D/qmp.sock" "$D/console.sock"
    # shellcheck disable=SC2054  # QEMU option values contain commas by design
    args=(-name "$NAME" -machine "q35,accel=kvm" -cpu host -smp 4 -m 8192 -rtc base=utc -display none
        -chardev "socket,id=ser0,path=$D/console.sock,server=on,wait=off,logfile=$D/console.log" -serial chardev:ser0
        -qmp "unix:$D/qmp.sock,server=on,wait=off"
        -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0
        -drive "file=$D/root.qcow2,if=none,id=root,format=qcow2,discard=unmap" -device virtio-blk-pci,drive=root,bootindex=1,serial=winrbd-root
        -drive "file=$D/seed.iso,if=none,id=seed,format=raw,readonly=on" -device virtio-blk-pci,drive=seed,serial=winrbd-seed
        -drive "file=$D/osd0.qcow2,if=none,id=osd0,format=qcow2,discard=unmap" -device virtio-blk-pci,drive=osd0,serial=winrbd-osd0
        -drive "file=$D/osd1.qcow2,if=none,id=osd1,format=qcow2,discard=unmap" -device virtio-blk-pci,drive=osd1,serial=winrbd-osd1
        -drive "file=$D/osd2.qcow2,if=none,id=osd2,format=qcow2,discard=unmap" -device virtio-blk-pci,drive=osd2,serial=winrbd-osd2
        "${extra[@]}"
        -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$PORT-:22" -device "virtio-net-pci,netdev=net0,mac=$MAC_INET"
        -netdev "socket,id=net1,mcast=230.77.12.1:7712,localaddr=127.0.0.1" -device "virtio-net-pci,netdev=net1,mac=$MAC_PRIV"
        -daemonize -pidfile "$D/qemu.pid")
    p3b_launch "${args[@]}" || exit $?
    p3b_note "started pid $(cat "$D/qemu.pid"); waiting for ssh (up to 15 min: the VM boots and starts its Ceph daemons)"
    for i in $(seq 1 90); do
        if vm_ssh true 2>/dev/null; then p3b_note "ssh up after about $((i * 10)) s"; p3b_load; exit 0; fi
        p3b_pid_alive "$D/qemu.pid" "$NAME" || p3b_die "the VM process is gone (console: $D/console.log)"
        sleep 10
    done
    p3b_die "ssh did not come up in 900 s (console: $D/console.log)" ;;
  health)
    vm_ssh 'sudo ceph -s; echo ---; sudo ceph health detail; echo ---; sudo ceph osd tree; echo ---; sudo ceph crash ls 2>&1 | head -n 30' ;;
  ssh) shift; vm_ssh "$@" ;;
  status)
    if p3b_pid_alive "$D/qemu.pid" "$NAME"; then echo "$NAME: running, pid $(cat "$D/qemu.pid")"; else echo "$NAME: not running"; fi ;;
  stop)
    p3b_pid_alive "$D/qemu.pid" "$NAME" || { echo "$NAME not running"; exit 0; }
    p=$(cat "$D/qemu.pid")
    vm_ssh 'sudo systemctl poweroff' >/dev/null 2>&1 || true
    for _ in $(seq 1 60); do [ -d "/proc/$p" ] || { echo "$NAME stopped"; exit 0; }; sleep 2; done
    p3b_note "no clean power-off in 120 s: asking QEMU to quit (the disks are a throwaway copy)"
    python3 -I - "$D/qmp.sock" <<'PY' || true
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1]); s.recv(4096)
s.sendall(b'{"execute":"qmp_capabilities"}\n'); s.recv(4096); s.sendall(b'{"execute":"quit"}\n')
PY
    for _ in 1 2 3 4 5 6 7 8 9 10; do [ -d "/proc/$p" ] || { echo "$NAME stopped"; exit 0; }; sleep 1; done
    p3b_die "QEMU still there (pid $p)" ;;
  clean)
    p3b_pid_alive "$D/qemu.pid" "$NAME" && p3b_die "$NAME is running: stop it first"
    [ -d "$D" ] || { echo "nothing to clean"; exit 0; }
    for f in root.qcow2 osd0.qcow2 osd1.qcow2 osd2.qcow2 osd3.qcow2 osd4.qcow2 osd5.qcow2 osd6.qcow2 osd7.qcow2 osd8.qcow2 osd9.qcow2 seed.iso qemu.pid qmp.sock console.sock console.log; do rm -f -- "$D/$f"; done
    rmdir "$D" 2>/dev/null; echo "RAM copy of the lab VM removed" ;;
  *) sed -n '2,13p' "$0"; exit 2 ;;
esac
