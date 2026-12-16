#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""etw-digest.py - Phase 5 part A (design 30.4): the network floor of ONE boot, from guest/etw-collect.txt (the AutoLogger trace) and driver.log (milliseconds since boot, the driver's own clock).
Prints the instants that decide when the network is usable:

    etw-digest.py RUNDIR [--anchor-ms MS] [--out FILE]

  the NIC miniport's filter module attached, the first module paused again (the protocol binding starts), TCPIP "Bind started", the static address added (DAD starts), "DAD successful", the first
route lookup for the cluster, and the first successful connect of the driver (its log). Standard library only. The times are the trace's own (seconds from its first event).
"""
import re, sys, os, datetime


def hms(s):
    h, m, r = s.split(":")
    sec, ms = r.split(".")
    return int(h) * 3600 + int(m) * 60 + int(sec) + int(ms) / 1000.0


def main():
    run = sys.argv[1]
    out = None
    if "--out" in sys.argv:
        out = sys.argv[sys.argv.index("--out") + 1]
    etw = open(os.path.join(run, "guest", "etw-collect.txt"), errors="replace").read().splitlines()
    col = open(os.path.join(run, "guest", "collect.txt"), errors="replace").read().splitlines()
    drv = open(os.path.join(run, "driver.log"), errors="replace").read().splitlines()
    os_start = None
    for l in col:
        m = re.search(r"kernel-general 12 \(OS started\) at (\d\d:\d\d:\d\d\.\d+)", l)
        if m:
            os_start = hms(m.group(1))
    ev = []
    for l in etw:
        m = re.match(r"P4-LAB etw ev\s+([\d.]+)\s+(\d\d:\d\d:\d\d\.\d+)\s+(\S+)\s+(\d+)\s+L(\d)\s+\|\s*(.*)", l)
        if m:
            ev.append((float(m.group(1)), hms(m.group(2)), m.group(3), int(m.group(4)), m.group(6)))
    lines = []

    def P(s):
        lines.append(s)
        print(s)

    P("run: " + os.path.basename(run.rstrip("/")))
    P("events read: %d" % len(ev))
    if not ev:
        P("no events")
        return 1
    # the driver's log: the first successful connect and the first connect line
    first_conn = None
    ok_conn = None
    for l in drv:
        m = re.match(r"\[(\d+) ms\] winrbd: WSK: connect 1 finished", l)
        if m and first_conn is None:
            first_conn = int(m.group(1)) / 1000.0
        m = re.match(r"\[(\d+) ms\] winrbd: WSK: connect \d+ finished, status 0x00000000", l)
        if m and ok_conn is None:
            ok_conn = int(m.group(1)) / 1000.0
    P("driver log: first connect finished at %s s, first successful connect at %s s" % (first_conn, ok_conn))

    def find(pred):
        for e in ev:
            if pred(e):
                return e
        return None

    def mark(name, e):
        if e:
            P("  trace %8.3f s  %-58s %s" % (e[0], name, e[4][:64]))
        return e
    P("(trace clock: seconds from the first event of the AutoLogger session, which starts a little over a second after the driver's clock starts: the matching is by events, below)")
    att = mark("NDIS: the first miniport filter module Attaching", find(lambda e: e[2] == "NDIS" and e[3] == 10312 and "Attaching" in e[4]))
    pau = mark("NDIS: the first module Pausing again = the protocol binding starts", find(lambda e: e[2] == "NDIS" and e[3] == 10312 and "Pausing" in e[4]))
    bnd = mark("TCPIP: Bind started (IPv4, a NIC)", find(lambda e: e[2] == "TCPIP" and e[3] == 1521 and "IPV4" in e[4] and "Bind started" in e[4]))
    add = mark("TCPIP: Address addition 10.77.0.97 (tentative: DAD starts)", find(lambda e: e[2] == "TCPIP" and e[3] == 1127 and "10.77.0.97" in e[4]))
    dad = mark("TCPIP: Address DAD successful 10.77.0.97", find(lambda e: e[2] == "TCPIP" and e[3] == 1114 and "10.77.0.97" in e[4]))
    rl = mark("TCPIP: the first route lookup for the cluster 10.77.0.10 from 10.77.0.97", find(lambda e: e[2] == "TCPIP" and e[3] == 1370 and "DstAddr: 10.77.0.10 " in e[4] and "ConstrainSrcAddr: 10.77.0.97" in e[4]))
    if ok_conn is not None:
        P("  driver clock %6.3f s  first successful connect of the driver (its log; the driver's connect loop runs about once per 0.9 s)" % ok_conn)
    P("")
    if att and pau:
        P("  attach -> the binding starts: %.3f s" % (pau[0] - att[0]))
    if add and dad:
        P("  DAD of the static address: %.3f s" % (dad[0] - add[0]))
    if pau and rl:
        P("  the binding starts -> the first route lookup for the cluster: %.3f s" % (rl[0] - pau[0]))
    if rl and ok_conn is not None:
        P("  => the trace clock + %.2f s is about the driver's clock (first route lookup matched to the driver's first successful connect; the connect loop's period makes this good to about 1 s)" % (ok_conn - rl[0]))
    if out:
        open(out, "w").write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
