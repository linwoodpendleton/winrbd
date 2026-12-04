#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""e7-summary.py - the table of E7 from the log of e7.ps1 (every line may carry a "HH:MM:SS load=a,b,c " prefix put on by the host).

    e7-summary.py LOG [--md]

For every case and every target: the number of runs, the median and the range (min to max) of the I/O per second, the throughput and the average latency,
and the load average (1 minute) of the lab machine at the time of the runs. The last column compares the two targets: a difference is claimed only when
the two medians differ by more than the wider of the two spreads (max - min); anything else is printed as "not distinguishable" (the spread is the unit of
measure, a smaller difference is noise).
"""
import re
import statistics
import sys
from collections import defaultdict

ROW = re.compile(r"ROW target=(\S+) rep=(\d+) case=(\S+) (.*)")
LOAD = re.compile(r"load=([\d.]+),")


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    md = "--md" in argv
    runs = defaultdict(list)
    loads = defaultdict(list)
    order = []
    for line in open(argv[1], errors="replace"):
        m = ROW.search(line)
        if not m:
            continue
        tgt, rep, case, rest = m.group(1), int(m.group(2)), m.group(3), m.group(4)
        kv = dict(p.split("=", 1) for p in rest.split() if "=" in p)
        if "error" in kv:
            print("error row:", line.strip(), file=sys.stderr)
            continue
        ld = LOAD.search(line)
        if case not in order:
            order.append(case)
        runs[(case, tgt)].append((float(kv["iops"]), float(kv["mibps"]), float(kv["avg_ms"]), float(kv.get("cpu_pct") or 0)))
        if ld:
            loads[(case, tgt)].append(float(ld.group(1)))

    def stat(vals):
        return statistics.median(vals), min(vals), max(vals)

    hdr = ["case", "target", "runs", "IOPS median (min-max)", "MiB/s median", "avg latency ms median (min-max)", "load1 (min-max)"]
    rows = []
    verdicts = {}
    for case in order:
        for tgt in ("winrbd", "wnbd"):
            r = runs.get((case, tgt), [])
            if not r:
                continue
            i, m_, l = stat([x[0] for x in r]), stat([x[1] for x in r]), stat([x[2] for x in r])
            ld = loads.get((case, tgt), [])
            rows.append([case, tgt, str(len(r)), "%.0f (%.0f-%.0f)" % i, "%.2f" % m_[0], "%.2f (%.2f-%.2f)" % l,
                         "%.0f-%.0f" % (min(ld), max(ld)) if ld else "-"])
        a, b = runs.get((case, "winrbd"), []), runs.get((case, "wnbd"), [])
        if a and b:
            ia, ib = stat([x[0] for x in a]), stat([x[0] for x in b])
            diff = ia[0] - ib[0]
            spread = max(ia[2] - ia[1], ib[2] - ib[1])      # the wider of the two ranges (max - min)
            if abs(diff) > spread:
                v = "%s higher: median %.0f against %.0f IOPS, a difference of %.0f above the wider spread of %.0f" % (
                    "winrbd" if diff > 0 else "wnbd", max(ia[0], ib[0]), min(ia[0], ib[0]), abs(diff), spread)
            else:
                v = "not distinguishable: the median difference of %.0f IOPS is inside the spread of %.0f" % (abs(diff), spread)
            verdicts[case] = v
    sep = " | " if md else "  "
    if md:
        print("| " + " | ".join(hdr) + " |")
        print("|" + "---|" * len(hdr))
        for r in rows:
            print("| " + " | ".join(r) + " |")
    else:
        w = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(hdr)]
        print(sep.join(h.ljust(w[i]) for i, h in enumerate(hdr)))
        for r in rows:
            print(sep.join(c.ljust(w[i]) for i, c in enumerate(r)))
    print()
    for c in order:
        if c in verdicts:
            print("%-10s %s" % (c, verdicts[c]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
