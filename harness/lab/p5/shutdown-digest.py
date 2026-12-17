# SPDX-License-Identifier: MIT
"""shutdown-digest.py - Phase 5 part C (design 31.2.4, 31.9): the facts of one shutdown or restart run, read from the files a run directory has.

    python3 -I shutdown-digest.py RUNDIR [RUNDIR ...]

For every directory: what `shutdown.txt` says (the time from the request to QEMU's power-off or reset event), the `SRB_FUNCTION_SHUTDOWN` lines of `driver.log` (`diag: srb function 0x07`)
with their time (the guest's clock as UTC milliseconds of the day), the line of the shutdown rule, the reads (`cdb 0x28`) logged from the second shutdown line on (the log order of two
processors is not the order in time to a few ms, so this is a count of lines), the time of `ScsiStopAdapter` against the second and the third shutdown line, the driver's `event:` lines
from the first shutdown line on (an I/O stall, an unreachable cluster), and what the boot of the run saw (`guest/collect.txt`: disk 0 boot and system). Nothing is judged: the numbers are printed.
"""
import re
import sys
from pathlib import Path

SHUT = re.compile(r"diag: srb function 0x07 cdb 0x00, utc ms of day (\d+)")
STOP = re.compile(r"diag: HwAdapterControl ScsiStopAdapter, utc ms of day (\d+)")
RESTART = re.compile(r"diag: HwAdapterControl ScsiRestartAdapter, utc ms of day (\d+)")
READ = re.compile(r"diag: srb function 0x00 cdb 0x28")
RULE = "the adapter's shutdown function was seen"
ASK = re.compile(r"asking for shutdown /[sr] at \S+ \(box epoch (\d+)\)")
OFFSET = re.compile(r"clock offset guest minus box: (-?\d+\.\d+) s")


def digest(run: Path) -> list:
    out = ["== " + run.name]
    sd = run / "shutdown.txt"
    out.append("asked -> QEMU's event: " + (sd.read_text().strip() if sd.exists() else "(no shutdown.txt)"))
    log = run / "driver.log"
    if not log.exists():
        return out + ["(no driver.log)"]
    lines = log.read_text(errors="replace").splitlines()
    shut = [(i, int(m.group(1))) for i, l in enumerate(lines) if (m := SHUT.search(l))]
    out.append("SRB_FUNCTION_SHUTDOWN lines: %d%s" % (len(shut), "  (utc ms of day: %s)" % ", ".join(str(t) for _, t in shut) if shut else ""))
    out.append("rule line (once): %d" % sum(RULE in l for l in lines))
    stops = [(i, int(m.group(1))) for i, l in enumerate(lines) if (m := STOP.search(l))]
    restarts = sum(1 for l in lines if RESTART.search(l))
    out.append("ScsiStopAdapter lines: %d, ScsiRestartAdapter lines: %d" % (len(stops), restarts))
    if len(shut) >= 3:
        i2, t2 = shut[1]
        _, t3 = shut[2]
        reads = sum(1 for l in lines[i2:] if READ.search(l))
        out.append("second line at %d, third at %d (%d ms apart); reads (cdb 0x28 lines) from the second line on: %d" % (t2, t3, t3 - t2, reads))
        if stops:
            ts = stops[-1][1]
            out.append("ScsiStopAdapter at %d: %.3f s after the second line, %.3f s after the third" % (ts, (ts - t2) / 1000.0, (ts - t3) / 1000.0))
    elif shut:
        out.append("fewer than three shutdown lines: the rule's pair is not in this log")
    if shut:
        ev = [l for l in lines[shut[0][0]:] if "event:" in l]
        out.append("driver events from the first shutdown line on: %d" % len(ev))
        out.extend("    " + l[:160] for l in ev[:8])
    dl = run / "drive.log"
    if dl.exists() and shut:
        txt = dl.read_text(errors="replace")
        a, o = ASK.search(txt), OFFSET.search(txt)
        if a and o:
            # the request on the guest's clock (the box's whole second plus the measured offset: +-1 s), against the lines of the log
            ask = (int(a.group(1)) % 86400) * 1000 + int(round(float(o.group(1)) * 1000))
            parts = ["first shutdown line %.1f s" % ((shut[0][1] - ask) / 1000.0)]
            if len(shut) >= 3:
                parts.append("second %.1f s" % ((shut[1][1] - ask) / 1000.0))
            if stops:
                parts.append("ScsiStopAdapter %.1f s" % ((stops[-1][1] - ask) / 1000.0))
            out.append("from the request (+-1 s): " + ", ".join(parts))
    col = run / "guest" / "collect.txt"
    if col.exists():
        d = [l for l in col.read_text(errors="replace").splitlines() if "disk 0:" in l]
        out.append("this boot: " + (d[0].split("INFO ", 1)[-1][:150] if d else "(no disk 0 line)"))
    up = run / "ssh-up-at.txt"
    if up.exists():
        out.append("ssh answered at %s s after the guest's start" % up.read_text().strip())
    return out


def main(argv: list) -> int:
    if not argv:
        print(__doc__)
        return 2
    for a in argv:
        print("\n".join(digest(Path(a))))
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
