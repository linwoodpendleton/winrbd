#!/bin/bash
# SPDX-License-Identifier: MIT
# netem.sh - Phase 5 part A step 2, H2 (design 30.9): network faults on the lab's layer 2 as the lab VM sees it. Runs INSIDE the lab VM (sudo needed); the lab layer 2 is a QEMU
# multicast socket between the guests, so there is no host interface to put tc on: the faults are made on the lab VM's own side of it, in BOTH directions:
#   what the VM sends to the guest      netem on the egress of its lab NIC (lab0)
#   what the guest sends to the VM      the ingress of lab0 redirected to an ifb device, netem on that device's egress
# Both directions get the same impairment, so a "loss 5%" is 5% each way, a "delay 50ms" is about 100 ms more round trip, "loss 100%" is a complete outage of the lab LAN for the VM.
#   netem.sh up               prepare ifb0 and the redirect (idempotent), no impairment yet
#   netem.sh set NETEM-ARGS   e.g. set loss 5%    set delay 50ms 20ms    set delay 10ms reorder 25% 50%    set loss 100%    (the arguments of `tc qdisc ... netem`)
#   netem.sh clear            no impairment (the qdiscs stay)
#   netem.sh down             remove everything this script added
#   netem.sh show             the qdiscs
# Only the lab NIC (address 10.77.0.10) is touched, nothing else of the VM.
set -eu
IF=$(ip -o -4 addr show | awk '$4 ~ /^10\.77\.0\.10\//{print $2}' | head -n 1)
[ -n "$IF" ] || { echo "netem: no interface with 10.77.0.10" >&2; exit 2; }
IFB=ifb0
case ${1:-} in
  up)
    sudo modprobe ifb numifbs=1; sudo modprobe sch_netem
    sudo ip link set "$IFB" up
    sudo tc qdisc show dev "$IF" | grep -q 'ingress' || sudo tc qdisc add dev "$IF" handle ffff: ingress
    sudo tc filter show dev "$IF" parent ffff: | grep -q mirred || sudo tc filter add dev "$IF" parent ffff: protocol all u32 match u32 0 0 action mirred egress redirect dev "$IFB"
    sudo tc qdisc replace dev "$IF" root netem
    sudo tc qdisc replace dev "$IFB" root netem ;;
  set)
    shift
    sudo tc qdisc replace dev "$IF" root netem "$@"
    sudo tc qdisc replace dev "$IFB" root netem "$@" ;;
  clear)
    sudo tc qdisc replace dev "$IF" root netem
    sudo tc qdisc replace dev "$IFB" root netem ;;
  down)
    sudo tc qdisc del dev "$IF" root 2>/dev/null || true
    sudo tc qdisc del dev "$IF" ingress 2>/dev/null || true
    sudo tc qdisc del dev "$IFB" root 2>/dev/null || true
    sudo ip link set "$IFB" down 2>/dev/null || true ;;
  show)
    sudo tc qdisc show dev "$IF"; sudo tc qdisc show dev "$IFB" ;;
  *) sed -n '2,15p' "$0"; exit 2 ;;
esac
