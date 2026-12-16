#!/bin/bash
# SPDX-License-Identifier: MIT
# w11.sh - the throwaway Windows 11 guest of the part B runs: an overlay of the prepared base image, in the RAM tmpfs.
#
#   w11.sh start [--wait]    make the overlay and a copy of the UEFI variables, start QEMU through the VM guard (when there is one), optionally wait for ssh
#   w11.sh start --reuse     boot the same overlay again (what the last run wrote stays; used for the restart of E3 and for Driver Verifier)
#   w11.sh status | stop [--force] | shot OUT.png | ssh [CMD...] | put LOCAL... REMOTEDIR | get REMOTE LOCALDIR | clean
#
# The base image (`$P3B_BASE/win11/w11/base.qcow2`, mode 444) and its UEFI variables are never opened for writing: the overlay and the
# variables copy are below $P3B_RAM, which is where the lab machine keeps writable VM disks. `clean` removes them.
# The guest: q35, KVM, 4 vCPU, 8 GiB, UEFI (OVMF 4M, Secure Boot off), AHCI disk, two e1000e NICs: one user-mode (ssh forwarded on
# 127.0.0.1:22341 of the box) and one on the lab's layer 2 (230.77.12.1:7712, MAC 52:54:00:77:12:97 = 10.77.0.97).
# A second instance next to the first (Phase 4 part C, the debugger guest: design 29.1): W11_NAME (QEMU -name), W11_DIR (its directory below $P3B_RAM), W11_PORT (ssh forward),
# W11_MAC1 / W11_MAC2 (its NICs) and W11_LAB_MCAST (the layer 2 of the second NIC; another group keeps it off the lab network, so that it does not clash with the guest under
# test that has the same address), W11_KD_SOCKET (COM1 is the SERVER side of this unix socket, which the guest under test connects to as a client: `m2-run.sh --kd-socket`; the debugger guest is started first and keeps the socket across the boots of the guest under test).
# Settings (environment): W11_CPUS (4), W11_MEM_MB (8192), W11_PCAP=1 (headers only, 96 bytes per packet, of everything the lab NIC sends
# and receives, in $P3B_RAM/w11/lab.pcap), W11_DRIVER_LOG=1 (COM2 into $P3B_RAM/w11/driver.log: the lines of a lab-serial driver build), W11_EXTRA (more QEMU arguments, e.g. a second serial port for a kernel debugger).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "$HERE/lib.sh"
p3b_need_box

NAME=${W11_NAME:-winrbd-w11}
B=$P3B_BASE/win11
D=$P3B_RAM/${W11_DIR:-w11}
BASE=$B/w11/base.qcow2
BASEVARS=$B/w11/base-OVMF_VARS.fd
OVL=$D/overlay.qcow2
VARS=$D/OVMF_VARS.fd
QMP=$D/qmp.sock
PIDF=$D/qemu.pid
SERIAL=$D/serial.log
KEY=$B/ssh/id_ed25519
GUEST_USER=${W11_USER:?set W11_USER (the ssh account of the guest) in p3b.env}
PORT=${W11_PORT:-22341}
MAC1=${W11_MAC1:-52:54:00:77:11:97}
MAC2=${W11_MAC2:-52:54:00:77:12:97}
LAB_MCAST=${W11_LAB_MCAST:-230.77.12.1:7712}
DISK_SERIAL=${W11_DISK_SERIAL:-WINRBD-W11}   # the disk serial the base image was installed with (p3b.env), so that Windows sees the same disk
CPUS=${W11_CPUS:-4}
MEM=${W11_MEM_MB:-8192}
SSH_OPTS=(-i "$KEY" -p "$PORT" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10)

# shellcheck disable=SC2029
g_ssh() { ssh "${SSH_OPTS[@]}" "$GUEST_USER"@127.0.0.1 "$@"; }
running() { p3b_pid_alive "$PIDF" "$NAME"; }

case ${1:-} in
  start)
    shift; wait=0; reuse=0
    for a in "$@"; do case $a in --wait) wait=1 ;; --reuse) reuse=1 ;; *) p3b_die "unknown option $a" ;; esac; done
    [ -f "$BASE" ] && [ -f "$BASEVARS" ] || p3b_die "no base image $BASE / $BASEVARS"
    [ -r "$KEY" ] || p3b_die "no ssh key $KEY"
    running && { echo "$NAME already running (pid $(cat "$PIDF"))"; exit 0; }
    if [ -e "$OVL" ] && [ $reuse -eq 0 ]; then p3b_die "an overlay of an earlier run exists ($OVL): 'w11.sh clean' first, or start --reuse"; fi
    [ $reuse -eq 1 ] && { [ -e "$OVL" ] && [ -e "$VARS" ] || p3b_die "--reuse: no overlay / variables in $D"; }
    [ "$MEM" -le 16384 ] || p3b_die "W11_MEM_MB above 16384"
    p3b_mac_port_free "$MAC1" "$MAC2" -- "$PORT"
    mkdir -p "$D" && chmod 700 "$D"
    if [ $reuse -eq 0 ]; then
        qemu-img create -q -f qcow2 -b "$BASE" -F qcow2 "$OVL" || p3b_die "cannot create the overlay"
        cp "$BASEVARS" "$VARS" && chmod 600 "$VARS"
    fi
    : > "$SERIAL"
    rm -f "$QMP" "$PIDF"
    # shellcheck disable=SC2054  # QEMU option values contain commas by design
    args=(-name "$NAME" -machine "q35,accel=kvm" -cpu host -smp "$CPUS" -m "$MEM" -rtc base=utc -display none -vga std
        -qmp "unix:$QMP,server,nowait"
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd"
        -drive "if=pflash,format=raw,unit=1,file=$VARS"
        -device ich9-ahci,id=ahci
        -drive "if=none,id=hd0,file=$OVL,format=qcow2,discard=unmap,detect-zeroes=unmap"
        -device "ide-hd,drive=hd0,bus=ahci.0,bootindex=1,serial=$DISK_SERIAL"
        -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$PORT-:22" -device "e1000e,netdev=n0,mac=$MAC1"
        -netdev "socket,id=lab,mcast=$LAB_MCAST,localaddr=127.0.0.1" -device "e1000e,netdev=lab,mac=$MAC2")
    # COM1: a file (the firmware's text), or the server side of the debug socket that the guest under test connects to (kd in this guest reads COM1)
    if [ -n "${W11_KD_SOCKET:-}" ]; then args+=(-chardev "socket,id=kdc,path=$W11_KD_SOCKET,server=on,wait=off" -serial chardev:kdc); else args+=(-serial "file:$SERIAL"); fi
    [ "${W11_PCAP:-0}" = 1 ] && args+=(-object "filter-dump,id=dump0,netdev=lab,file=$D/lab.pcap,maxlen=96")
    # the second serial port (COM2, I/O port 0x2F8) into a file: the log lines of a driver built with WrbLabSerial=true
    [ "${W11_DRIVER_LOG:-0}" = 1 ] && args+=(-serial "file:$D/driver.log")
    # shellcheck disable=SC2206
    [ -n "${W11_EXTRA:-}" ] && args+=($W11_EXTRA)
    args+=(-daemonize -pidfile "$PIDF")
    p3b_launch "${args[@]}" || exit $?
    echo "$NAME started: pid $(cat "$PIDF"), serial $SERIAL"
    if [ $wait -eq 1 ]; then
        for i in $(seq 1 90); do
            if g_ssh 'echo ssh-ok-p3b' 2>/dev/null | grep -q ssh-ok-p3b; then echo "ssh up after about $((i * 10)) s"; p3b_load; exit 0; fi
            running || p3b_die "the guest exited while waiting"
            sleep 10
        done
        p3b_die "ssh did not come up in 900 s"
    fi ;;
  status)
    if running; then
        echo "$NAME: running, pid $(cat "$PIDF"), started $(ps -o lstart= -p "$(cat "$PIDF")")"
        python3 -I - "$QMP" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1]); s.recv(4096)
s.sendall(b'{"execute":"qmp_capabilities"}\n'); s.recv(4096); s.sendall(b'{"execute":"query-status"}\n')
print("  qmp:", s.recv(4096).decode().strip().splitlines()[0])
PY
        if g_ssh 'echo ok' 2>/dev/null | grep -q ok; then echo "  ssh: ok"; else echo "  ssh: not (yet) answering"; fi
    else echo "$NAME: not running"; fi
    [ -e "$OVL" ] && echo "  overlay: $OVL ($(du -h "$OVL" | cut -f1))" || echo "  no overlay" ;;
  stop)
    running || { echo "$NAME not running"; exit 0; }
    p=$(cat "$PIDF")
    if [ "${2:-}" != --force ]; then
        qmp() { python3 -I - "$QMP" "$1" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1]); s.recv(4096)
s.sendall(b'{"execute":"qmp_capabilities"}\n'); s.recv(4096); s.sendall(('{"execute":"%s"}\n' % sys.argv[2]).encode())
PY
        }
        qmp system_powerdown || true
        for _ in $(seq 1 60); do [ -d "/proc/$p" ] || { echo "$NAME stopped (ACPI power-off)"; exit 0; }; sleep 4; done
        p3b_note "no clean shutdown after 240 s: quitting QEMU (the overlay is throwaway)"
    fi
    kill "$p" 2>/dev/null
    for _ in 1 2 3 4 5 6 7 8 9 10; do [ -d "/proc/$p" ] || { echo "$NAME stopped"; exit 0; }; sleep 1; done
    p3b_die "QEMU still there (pid $p)" ;;
  shot)
    [ -n "${2:-}" ] || p3b_die "usage: shot OUT.png"
    python3 -I - "$QMP" "$2" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(30); s.connect(sys.argv[1]); s.recv(4096)
s.sendall(b'{"execute":"qmp_capabilities"}\n'); s.recv(4096)
s.sendall(('{"execute":"screendump","arguments":{"filename":"%s","format":"png"}}\n' % sys.argv[2]).encode())
print(s.recv(4096).decode().strip().splitlines()[0])
PY
    ;;
  ssh) shift; g_ssh "$@" ;;
  put)   # put LOCAL... REMOTEDIR  (remote path in forward-slash form, e.g. C:/lab/p3b/)
    shift; [ $# -ge 2 ] || p3b_die "usage: put LOCAL... REMOTEDIR"
    dest=${*: -1}; set -- "${@:1:$(($# - 1))}"
    scp -q -i "$KEY" -P "$PORT" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$@" "$GUEST_USER@127.0.0.1:$dest" ;;
  get)   # get REMOTE LOCALDIR
    scp -q -r -i "$KEY" -P "$PORT" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$GUEST_USER@127.0.0.1:$2" "$3" ;;
  clean)
    running && p3b_die "$NAME is running: stop it first"
    for f in "$OVL" "$VARS" "$QMP" "$PIDF" "$SERIAL" "$D/lab.pcap" "$D/driver.log" "$D/shot.png"; do [ -e "$f" ] && rm -f -- "$f"; done
    rmdir "$D" 2>/dev/null; echo "w11: throwaway state removed" ;;
  *) sed -n '2,12p' "$0"; exit 2 ;;
esac
