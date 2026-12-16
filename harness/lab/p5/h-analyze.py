#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""h-analyze.py - Phase 5 part A step 2, H2 (design 30.9): the digest of one fault run.

Reads what h2-drive.sh left in a run directory:
  phases.txt     "PHASE name begin|end <epoch>" (the clock of the lab box)
  driver-ts.log  every line of the driver's serial log with the box's clock in front (epoch seconds, then "[ms since boot] winrbd: ...")
  guest/wv.log   the workload's line per second, in the guest's clock (UTC)
  drive.log      holds "clock offset guest minus box: X s" (first and last)
and prints, per phase: the workload's errors and mismatches inside the phase window, the slowest operation, the longest run of seconds without a finished
operation (the stall), the time from the start of the phase until throughput came back, and the driver's event lines (engine state changes, I/O stall / resume,
monitor session lost / up, tickets renewed, map epochs, connect lines) with the seconds since the start of the phase.
Usage: h-analyze.py RUNDIR [--tail SECONDS] (the window of a phase ends SECONDS after its end line, default 90)
"""
import re
import sys
from datetime import datetime, timezone


def parse_wv(path, off):
    rows = []
    rx = re.compile(r'^(\S+Z) t=(\d+) ops (\d+) MB/s ([\d.]+) slowest (\d+) ms errors (\d+) mismatches (\d+) .* total errors (\d+) total mismatches (\d+)')
    for line in open(path, errors='replace'):
        m = rx.match(line)
        if not m:
            continue
        t = datetime.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S.%fZ').replace(tzinfo=timezone.utc).timestamp() - off
        rows.append(dict(t=t, ops=int(m.group(3)), mbs=float(m.group(4)), slow=int(m.group(5)), err=int(m.group(6)), mm=int(m.group(7)), terr=int(m.group(8)), tmm=int(m.group(9))))
    return rows


def parse_phases(path):
    ph = {}
    order = []
    for line in open(path):
        p = line.split()
        if len(p) == 4 and p[0] == 'PHASE':
            if p[1] not in ph:
                order.append(p[1])
            ph.setdefault(p[1], {})[p[2]] = float(p[3])
    return [(n, ph[n].get('begin'), ph[n].get('end')) for n in order]


def parse_driver(path):
    out = []
    rx = re.compile(r'^(\d+\.\d+) \[(\d+) ms\] (.*)$')
    for line in open(path, errors='replace'):
        m = rx.match(line.rstrip('\r\n'))
        if m:
            out.append((float(m.group(1)), int(m.group(2)), m.group(3)))
    return out


KEEP = re.compile(r'engine state|event:|WSK: connect|session ready|stall|resume|auth|fallback|FAILED|failed|error', re.I)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    d = sys.argv[1].rstrip('/')
    tail = 90
    if '--tail' in sys.argv:
        tail = int(sys.argv[sys.argv.index('--tail') + 1])
    offs = [float(x) for x in re.findall(r'clock offset guest minus box: (-?[\d.]+) s', open(d + '/drive.log', errors='replace').read())]
    off = sum(offs) / len(offs) if offs else 0.0
    print('clock offset guest minus box: %s s (used: %.3f)' % (', '.join('%.3f' % o for o in offs), off))
    wv = parse_wv(d + '/guest/wv.log', off)
    phases = parse_phases(d + '/phases.txt')
    drv = parse_driver(d + '/driver-ts.log')
    base = [r['ops'] for r in wv if phases and phases[0][1] and phases[0][1] <= r['t'] <= (phases[0][2] or phases[0][1])]
    base.sort()
    bmed = base[len(base) // 2] if base else 0
    print('workload: %d seconds logged, baseline (first phase) median %d ops/s, total errors %d, total mismatches %d' % (len(wv), bmed, wv[-1]['terr'] if wv else 0, wv[-1]['tmm'] if wv else 0))
    print()
    begins = sorted(b for _, b, _ in phases if b)
    for name, b, e in phases:
        if b is None or e is None:
            continue
        # the window of a phase ends `tail` seconds after its end line, or where the next phase begins (the faults of two phases never share a window)
        nxt = [x for x in begins if x > b]
        wend = min(e + tail, nxt[0]) if nxt else e + tail
        rows = [r for r in wv if b - 2 <= r['t'] <= wend]
        if not rows:
            print('PHASE %s: no workload line in the window' % name)
            continue
        zero = 0
        longest = 0
        for r in rows:
            zero = zero + 1 if r['ops'] == 0 else 0
            longest = max(longest, zero)
        errs = sum(r['err'] for r in rows)
        mms = sum(r['mm'] for r in rows)
        slow = max(r['slow'] for r in rows)
        # throughput back: the first second after the phase began from which every second of the next 5 has at least half of the baseline
        back = None
        low_seen = False
        for i, r in enumerate(rows):
            if r['t'] < b:
                continue
            if r['ops'] < bmed / 2:
                low_seen = True
            if low_seen and all(x['ops'] >= bmed / 2 for x in rows[i:i + 5]) and len(rows[i:i + 5]) == 5 and r['ops'] >= bmed / 2:
                back = r['t'] - b
                break
        print('PHASE %-22s window %.0f s + %.0f s: errors %d, mismatches %d, slowest op %d ms, longest run of seconds with no finished op %d s, ops/s min %d median %d%s' % (
            name, e - b, wend - e, errs, mms, slow, longest, min(r['ops'] for r in rows), sorted(r['ops'] for r in rows)[len(rows) // 2],
            ', throughput back to half of baseline %.0f s after the phase began' % back if back is not None else ', throughput never fell below half of baseline' if not low_seen else ', NOT back within the window'))
        maps = []
        for t, ms, line in drv:
            if not (b - 2 <= t <= wend and KEEP.search(line)):
                continue
            m = re.search(r'OSD map epoch (\d+) adopted', line)
            if m:
                maps.append((t - b, int(m.group(1))))
                continue
            print('    %+7.1f s [%d ms] %s' % (t - b, ms, line[:170]))
        if maps:
            print('    OSD map: %d epochs adopted (%d .. %d) between %+.1f s and %+.1f s' % (len(maps), maps[0][1], maps[-1][1], maps[0][0], maps[-1][0]))
    print()
    print('driver lines that look like trouble over the whole run:')
    n = 0
    for t, ms, line in drv:
        if re.search(r'mismatch|refused|quarantin|FAILED|does not|not one of ours', line) and 'stats' not in line:
            print('  [%d ms] %s' % (ms, line[:170]))
            n += 1
    if n == 0:
        print('  none')
    return 0


if __name__ == '__main__':
    sys.exit(main())
