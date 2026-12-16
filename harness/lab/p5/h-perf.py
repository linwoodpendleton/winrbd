#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""h-perf.py - Phase 5 part A step 2 (design 30.10): the digest of the guest's counters (typeperf CSV, one row every 5 s) and of the driver's counter lines.

  h-perf.py RUNDIR

prints, for every counter of guest/perf.csv, the number of samples, the mean, the 95th percentile and the maximum, over the whole file and over the part where the
memory pressure ran (the rows where "Available MBytes" is below 400); and, from driver.log, the first and the last "stats" lines and the highest values seen in
them (bounce slots in use, pool empty, back-pressure, refused, random-byte reserve refusals).
"""
import csv
import re
import sys


def pct(v, p):
    v = sorted(v)
    return v[min(len(v) - 1, int(len(v) * p))] if v else float('nan')


def main():
    d = sys.argv[1].rstrip('/')
    rows = list(csv.reader(open(d + '/guest/perf.csv', errors='replace')))
    head = rows[0]
    data = [r for r in rows[1:] if len(r) == len(head)]
    cols = [re.sub(r'^\\\\[^\\]+\\', '', h) for h in head]

    def val(r, i):
        try:
            return float(r[i])
        except ValueError:
            return None

    avail = [i for i, c in enumerate(cols) if c.startswith('Memory\\Available MBytes')][0]
    press = [r for r in data if (val(r, avail) or 1e9) < 400]
    print('samples: %d in all, %d with less than 400 MiB of free physical memory (%s .. %s)' % (len(data), len(press), press[0][0] if press else '-', press[-1][0] if press else '-'))
    print('%-58s %9s %9s %9s %9s   %9s %9s %9s' % ('counter', 'mean', 'p95', 'max', '', 'p.mean', 'p.p95', 'p.max'))
    for i, c in enumerate(cols):
        if i == 0:
            continue
        a = [x for x in (val(r, i) for r in data) if x is not None]
        p = [x for x in (val(r, i) for r in press) if x is not None]
        if not a:
            continue
        print('%-58s %9.2f %9.2f %9.2f %9s   %9.2f %9.2f %9.2f' % (c[:58], sum(a) / len(a), pct(a, .95), max(a), '', (sum(p) / len(p)) if p else float('nan'), pct(p, .95), max(p) if p else float('nan')))
    print()
    stats = [l.rstrip() for l in open(d + '/driver.log', errors='replace') if 'winrbd: stats ' in l]
    if stats:
        io = [l for l in stats if 'stats io' in l]
        print('driver, first: ' + io[0][:200])
        print('driver, last:  ' + io[-1][:200])
        hi = {}
        for l in stats:
            for k, rx in (('backpressure', r'backpressure (\d+)'), ('poolempty', r'poolempty (\d+)'), ('refused', r'refused (\d+) (?:free|bytes)'), ('orphaned', r'orphaned (\d+)'),
                          ('bounce small high', r'small \d+ of \d+ \(high (\d+)\)'), ('bounce large high', r'large \d+ of \d+ \(high (\d+)\)'),
                          ('random refused', r'refused (\d+), refills'), ('random lowest', r'\(lowest (\d+)\)'), ('conns high', r'\(high (\d+)\), handshakes')):
                m = re.search(rx, l)
                if m:
                    hi[k] = max(hi.get(k, 0), int(m.group(1))) if k != 'random lowest' else min(hi.get(k, 1 << 30), int(m.group(1)))
        print('driver counters, highest (lowest for the reserve) over the run: ' + ', '.join('%s %d' % kv for kv in sorted(hi.items())))
        ioacc = re.findall(r'acquired (\d+)', io[-1])
        print('driver: I/O contexts acquired in all: %s' % (ioacc[0] if ioacc else '?'))


if __name__ == '__main__':
    main()
