#!/bin/bash
# SPDX-License-Identifier: MIT
# lib.sh - shared settings and helpers of the Phase 3 part B lab scripts. Sourced, never run.
#
# Where things are is not in the scripts: `p3b.env` next to them (or the file named by $P3B_ENV) sets, for the lab machine,
#   P3B_BASE      read-only base images: <P3B_BASE>/lab-p2 (the Phase 2 cluster VM's disks and ssh key), <P3B_BASE>/win11 (the prepared guest)
#   P3B_RAM       writable state of a run (overlays, disk copies, key files): a RAM tmpfs when the machine's disks are slow or shared
#   P3B_GUARD     the machine's VM launcher, when it has one that enforces a memory / disk budget (empty: QEMU is started directly)
#   P3B_REQUIRE_RAM=1   refuse to run unless the parent of P3B_RAM is a mount point of its own (never put writable VM disks on the wrong disk)
# The rules these scripts enforce whatever the settings:
#   1. QEMU is started `nice -n 19`, through the guard when there is one; a guard refusal (exit 75: budget, count, free-memory floor, RAM
#      disk space) means wait and retry later and is never worked around.
#   2. Base images are opened read-only; every writable disk (an overlay, a copy, a firmware variable store) is below P3B_RAM.
#   3. Nothing here touches a VM that is not named in these scripts.
#   4. Only small evidence is copied back from the machine, and never a key.
# shellcheck shell=bash

_p3b_here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1090
[ -f "${P3B_ENV:-$_p3b_here/p3b.env}" ] && . "${P3B_ENV:-$_p3b_here/p3b.env}"
P3B_BASE=${P3B_BASE:-$HOME/winrbd-lab/base}
P3B_RAM=${P3B_RAM:-$HOME/winrbd-lab/ram}
P3B_GUARD=${P3B_GUARD:-}
P3B_REQUIRE_RAM=${P3B_REQUIRE_RAM:-0}

p3b_die()  { echo "p3b: $*" >&2; exit 1; }
p3b_note() { echo "p3b: $*" >&2; }

# p3b_need_box: this script must run on the lab box, not on a workstation
p3b_need_box() {
    [ -d "$P3B_BASE" ] || p3b_die "no base directory $P3B_BASE: set P3B_BASE (p3b.env) on the lab machine"
    if [ -n "$P3B_GUARD" ] && [ ! -x "$P3B_GUARD" ]; then p3b_die "the VM guard $P3B_GUARD is not executable"; fi
    if [ "$P3B_REQUIRE_RAM" = 1 ]; then
        mountpoint -q "$(dirname "$P3B_RAM")" || p3b_die "$(dirname "$P3B_RAM") is not a mount point: refusing to put writable VM disks elsewhere"
    fi
    mkdir -p "$P3B_RAM"
}

# p3b_launch QEMU-ARGS...: start a VM (through the guard when there is one). -daemonize and -pidfile are the caller's.
p3b_launch() {
    local rc=0
    if [ -n "$P3B_GUARD" ]; then nice -n 19 "$P3B_GUARD" launch "$@" || rc=$?; else nice -n 19 qemu-system-x86_64 "$@" || rc=$?; fi
    if [ "$rc" -eq 75 ]; then p3b_note "the VM guard refused (exit 75): wait and retry later; do not work around it"; fi
    return "$rc"
}

# p3b_pid_alive PIDFILE NAME: the pid file names a live qemu whose -name is NAME
p3b_pid_alive() {
    local p
    [ -f "$1" ] || return 1
    p=$(cat "$1" 2>/dev/null) || return 1
    [ -r "/proc/$p/cmdline" ] || return 1
    tr '\0' ' ' < "/proc/$p/cmdline" | grep -q -- "-name $2 " 
}

# p3b_mac_port_free MAC... -- PORT: refuse when a running QEMU uses one of the MACs or forwards the port
p3b_mac_port_free() {
    local macs=() port p cl m
    while [ "$1" != -- ]; do macs+=("$1"); shift; done
    shift; port=$1
    for p in $(pgrep -x qemu-system-x86 2>/dev/null); do
        [ -r "/proc/$p/cmdline" ] || continue
        cl=$(tr '\0' ' ' < "/proc/$p/cmdline")
        for m in "${macs[@]}"; do
            case $cl in *"mac=$m"*) p3b_die "a running QEMU (pid $p) already uses MAC $m" ;; esac
        done
        case $cl in *"127.0.0.1:$port-"*) p3b_die "a running QEMU (pid $p) already forwards 127.0.0.1:$port" ;; esac
    done
    if ( exec 3<>"/dev/tcp/127.0.0.1/$port" ) 2>/dev/null; then p3b_die "127.0.0.1:$port is already listening"; fi
}

# p3b_load: one line of host load for the run log
p3b_load() { echo "load $(cut -d' ' -f1-3 /proc/loadavg) memavail_gb $(awk '/^MemAvailable:/{print int($2/1048576)}' /proc/meminfo) ram_free_gb $(df -Pk "$P3B_RAM" | awk 'NR==2{print int($4/1048576)}')"; }
