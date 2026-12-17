# SPDX-License-Identifier: MIT
"""kd-order.py - Phase 5 part C (design 31.10): ONE time line of a debugged shutdown, from the debugger's transcript and the driver's own log.

    python3 -I kd-order.py kd-TAG.log driver.log

Both clocks are the guest's uptime: the debugger's `.time` prints `System Uptime` of the debugged kernel (it does not advance while the target is stopped in the debugger), and every line of the
driver's serial log starts with `[N ms]`, the same interrupt time. The output has one line per event from the first `IoShutdownSystem` on: the uptime in milliseconds, where the line comes
from (kd or drv) and what it is. From the driver: the SRB_FUNCTION_SHUTDOWN lines, the line of the shutdown rule, the reads and the first writes logged after the shutdown function, the
SYNCHRONIZE CACHE, the power function and `ScsiStopAdapter`. From the debugger: every `==== HIT`.
"""
import re
import sys

UP = re.compile(r"System Uptime: (\d+) days (\d+):(\d+):(\d+)\.(\d+)")
DRV = re.compile(r"^\[(\d+) ms\] winrbd: (.*)$")


def kd_events(path):
    ev, cur = [], None
    for line in open(path, encoding="utf-8", errors="replace").read().replace("\r", "").split("\n"):
        if line.startswith("==== HIT"):
            cur = line[5:].strip()
            continue
        m = UP.search(line)
        if m and cur:
            d, h, mi, s, ms = (int(x) for x in m.groups())
            ev.append(((((d * 24 + h) * 60 + mi) * 60 + s) * 1000 + ms, "kd ", cur))
            cur = None
    return ev


def drv_events(path):
    ev, shut, writes = [], 0, 0
    for line in open(path, encoding="utf-8", errors="replace").read().split("\n"):
        m = DRV.match(line.rstrip())
        if not m:
            continue
        t, text = int(m.group(1)), m.group(2)
        if "srb function 0x07" in text:
            shut += 1
            ev.append((t, "drv", "SRB_FUNCTION_SHUTDOWN #%d" % shut))
        elif "shutdown: the adapter's shutdown function was seen" in text:
            ev.append((t, "drv", "the shutdown rule's line (requests queued from now on live at most 5000 ms)"))
        elif shut >= 1 and "cdb 0x28 (rw, after the shutdown function)" in text:
            ev.append((t, "drv", "a READ is queued (after the shutdown function)"))
        elif shut >= 1 and "cdb 0x2a (rw, after the shutdown function)" in text:
            writes += 1
            if writes <= 3:
                ev.append((t, "drv", "a write is queued (after the shutdown function; the first three)"))
        elif "srb function 0x00 cdb 0x35" in text and shut >= 1:
            ev.append((t, "drv", "SYNCHRONIZE CACHE"))
        elif "srb function 0x24" in text and shut >= 1:
            ev.append((t, "drv", "the power function"))
        elif "ScsiStopAdapter" in text:
            ev.append((t, "drv", "ScsiStopAdapter"))
    return ev


def main(kd, drv):
    ev = kd_events(kd) + drv_events(drv)
    first = min((t for t, s, w in ev if "IoShutdownSystem" in w), default=0)
    for t, src, what in sorted((e for e in ev if e[0] >= first), key=lambda e: (e[0], e[1] != "kd ")):
        print("%9d ms  %s  %s" % (t, src, what))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]) if len(sys.argv) == 3 else 2)
