#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""shots.py - take a QMP screendump of a QEMU guest every EVERY seconds and keep the frames that differ from the last one, as PNG.

    shots.py QMP-SOCKET OUTDIR EVERY [MAXSECS]

One QMP connection for the whole run (a monitor takes one client at a time). Names are t<seconds since this script started, 4 digits>.png (a second
frame in the same second gets a letter). Writes OUTDIR/shots.txt: "<seconds> <md5 of the pixels> <file>". A file OUTDIR/inject-nmi (kdctl.sh nmi) makes it send one NMI (a kernel debugger breaks in on it). Ends when QEMU closes the socket or after
MAXSECS. Standard library only (zlib writes the PNG).
"""
import hashlib, json, os, socket, struct, sys, time, zlib


def png(path, w, h, rgb):
    raw = b"".join(b"\x00" + rgb[y * w * 3:(y + 1) * w * 3] for y in range(h))

    def ch(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + ch(b"IDAT", zlib.compress(raw, 3)) + ch(b"IEND", b""))


def main():
    sock, out, every = sys.argv[1], sys.argv[2], float(sys.argv[3])
    maxs = float(sys.argv[4]) if len(sys.argv) > 4 else 1e9
    os.makedirs(out, exist_ok=True)
    t0 = time.time()
    while not os.path.exists(sock):
        if time.time() - t0 > 120:
            return 1
        time.sleep(0.5)
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(15)
    for _ in range(60):
        try:
            s.connect(sock)
            break
        except OSError:
            time.sleep(1)
    f = s.makefile("rwb", buffering=0)
    f.readline()  # greeting

    def call(cmd, args=None):
        f.write((json.dumps({"execute": cmd, **({"arguments": args} if args else {})}) + "\n").encode())
        while True:
            line = f.readline()
            if not line:
                raise EOFError
            m = json.loads(line)
            if "event" in m:  # SHUTDOWN, RESET, STOP, ...: the reason a guest ended is in here
                with open(os.path.join(out, "qmp-events.txt"), "a") as ev:
                    ev.write("%.1f %s\n" % (time.time() - t0, json.dumps(m)))
                continue
            if "return" in m or "error" in m:
                return m

    call("qmp_capabilities")
    last, n = None, 0
    tmp = os.path.join(out, ".frame.ppm")
    lst = open(os.path.join(out, "shots.txt"), "a")
    trig = os.path.join(out, "inject-nmi")
    while time.time() - t0 < maxs:
        t = time.time() - t0
        try:
            if os.path.exists(trig):  # Phase 4 part C (kdctl.sh nmi): a file named inject-nmi makes this connection (the monitor takes one client) send an NMI to the guest, once
                os.remove(trig)
                with open(os.path.join(out, "qmp-events.txt"), "a") as ev:
                    ev.write("%.1f %s\n" % (time.time() - t0, json.dumps({"inject-nmi": call("inject-nmi")})))
            r = call("screendump", {"filename": tmp})
        except (EOFError, OSError, ValueError):
            break
        if "error" not in r and os.path.exists(tmp) and os.path.getsize(tmp) > 20:
            d = open(tmp, "rb").read()
            parts = d.split(b"\n", 3)
            if len(parts) == 4 and parts[0] == b"P6":
                w, h = map(int, parts[1].split())
                px = parts[3][:w * h * 3]
                if len(px) < w * h * 3:  # QEMU had not finished writing the file: the next round takes it again
                    time.sleep(min(every, 0.3))
                    continue
                hh = hashlib.md5(px).hexdigest()[:12]
                if hh != last:
                    last = hh
                    name = "t%04d%s.png" % (int(t), "" if not os.path.exists(os.path.join(out, "t%04d.png" % int(t))) else chr(97 + n % 26))
                    n += 1
                    png(os.path.join(out, name), w, h, px)
                    lst.write("%d %s %s\n" % (int(t), hh, name))
                    lst.flush()
        time.sleep(every)
    if os.path.exists(tmp):
        os.remove(tmp)
    return 0


if __name__ == "__main__":
    sys.exit(main())
