# SPDX-License-Identifier: MIT
"""kd-excerpt.py - Phase 5 part C (design 31.10): the short, scrubbed text of a kernel-debugger transcript that goes into the results.

    python3 -I kd-excerpt.py kd-TAG.log > excerpt.txt

Keeps: the connection lines, the target's version and the first break, the breakpoint list, and everything from the first `==== HIT` line on (the experiment). Drops the debugger's banner, the
extension-gallery and NatVis lines. LAN addresses and the debugger machine's own directory are replaced; no key is ever in the transcript (the key is on the debugger's command line only through
a file, and the debugger does not print it), and the script refuses a file that has the word `key:` in it.
"""
import re
import sys

DROP = re.compile(r"NatVis|Extension|Repository|Gallery|^\s*-+>|>>>>|^\*{5,}|^Response|^Deferred|^OK\s|^Microsoft \(R\)|^Copyright|^\s*(Allow|NonInteractive|UseExperimental)|Configuring repositories|^Opened log file")
SCRUB = [
    (re.compile(r"\b(?:192\.168|10\.168)\.\d{1,3}\.\d{1,3}\b"), "<lan address>"),
    (re.compile(r"C:\\[^\s'\"\\]+\\wd\\[^\s'\"]*"), "<debugger dir>"),
]


def main(path: str) -> int:
    raw = open(path, encoding="utf-8", errors="replace").read().replace("\r", "")
    if re.search(r"key:", raw):
        print("kd-excerpt.py: the transcript has 'key:' in it; not written", file=sys.stderr)
        return 1
    out, seen_hit = [], False
    for line in raw.split("\n"):
        if "==== HIT" in line:
            seen_hit = True
        if not seen_hit and DROP.search(line):
            continue
        if not seen_hit and line.startswith("kd> $$"):
            continue
        for rx, rep in SCRUB:
            line = rx.sub(rep, line)
        line = re.sub(r"[^\x09\x20-\x7e]", "?", line)       # the debugger prints raw bytes of a UNICODE_STRING it was not given a length for
        out.append(line.rstrip())
    print("\n".join(l for i, l in enumerate(out) if l or (i and out[i - 1])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]) if len(sys.argv) == 2 else 2)
