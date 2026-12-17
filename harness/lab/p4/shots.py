#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""shots.py - take a QMP screendump of a QEMU guest every EVERY seconds and keep the frames that differ from the last one, as PNG.

    shots.py QMP-SOCKET OUTDIR EVERY [MAXSECS]

One QMP connection for the whole run (a monitor takes one client at a time). Names are t<seconds since this script started, 4 digits>.png (a second
frame in the same second gets a letter). Writes OUTDIR/shots.txt: "<seconds> <md5 of the pixels> <file>". A file OUTDIR/inject-nmi (kdctl.sh nmi) makes it send one NMI (a kernel debugger breaks in on it). Phase 5 part A (console login, design 30.3): a file OUTDIR/keys.cmd is a script for this connection, taken once and executed line by line while the frames go on:
    shot NAME          keep the current frame as OUTDIR/NAME.png (filtered and compressed harder than the sampler's frames)
    key QCODE          one key press (QMP send-key, a qcode such as ret, spc, esc)
    typefile PATH      type the characters of the file PATH (a password in a mode-600 file on the box: never logged, never copied); an end of line is ignored
    wait SECONDS       do nothing for that long
  The lines done so far are counted in OUTDIR/keys.done ("<n> <line without the argument of typefile>"). Ends when QEMU closes the socket or after
MAXSECS. Standard library only (zlib writes the PNG).
"""
import hashlib, json, os, socket, struct, sys, time, zlib


def png(path, w, h, rgb, small=False):
    if small:  # filter type 1 (Sub) on every row and the best deflate level: a screen of flat colours and a photo as a lock screen shrinks a good deal
        rows = []
        for y in range(h):
            row = rgb[y * w * 3:(y + 1) * w * 3]
            rows.append(b"\x01" + row[:3] + bytes((row[i] - row[i - 3]) & 255 for i in range(3, len(row))))
        raw = b"".join(rows)
    else:
        raw = b"".join(b"\x00" + rgb[y * w * 3:(y + 1) * w * 3] for y in range(h))

    def ch(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + ch(b"IDAT", zlib.compress(raw, 9 if small else 3)) + ch(b"IEND", b""))


# US keyboard: character -> (qcode, shift)
_KEYS = {}
for _c in "abcdefghijklmnopqrstuvwxyz":
    _KEYS[_c] = (_c, False)
    _KEYS[_c.upper()] = (_c, True)
for _c in "0123456789":
    _KEYS[_c] = (_c, False)
for _c, _q in zip(")!@#$%^&*(", "0123456789"):
    _KEYS[_c] = (_q, True)
for _c, _q in (("-", "minus"), ("=", "equal"), ("[", "bracket_left"), ("]", "bracket_right"), (";", "semicolon"), ("'", "apostrophe"), ("`", "grave_accent"),
               ("\\", "backslash"), (",", "comma"), (".", "dot"), ("/", "slash"), (" ", "spc")):
    _KEYS[_c] = (_q, False)
for _c, _q in (("_", "minus"), ("+", "equal"), ("{", "bracket_left"), ("}", "bracket_right"), (":", "semicolon"), ('"', "apostrophe"), ("~", "grave_accent"),
               ("|", "backslash"), ("<", "comma"), (">", "dot"), ("?", "slash")):
    _KEYS[_c] = (_q, True)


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
    cmdf = os.path.join(out, "keys.cmd")
    queue, nextcmd, ndone, curpx = [], 0.0, 0, None
    done = open(os.path.join(out, "keys.done"), "a")

    def keypress(q, shift=False):
        keys = ([{"type": "qcode", "data": "shift"}] if shift else []) + [{"type": "qcode", "data": q}]
        call("send-key", {"keys": keys, "hold-time": 40})
    while time.time() - t0 < maxs:
        t = time.time() - t0
        try:
            if os.path.exists(trig):  # Phase 4 part C (kdctl.sh nmi): a file named inject-nmi makes this connection (the monitor takes one client) send an NMI to the guest, once
                os.remove(trig)
                with open(os.path.join(out, "qmp-events.txt"), "a") as ev:
                    ev.write("%.1f %s\n" % (time.time() - t0, json.dumps({"inject-nmi": call("inject-nmi")})))
            ptrig = os.path.join(out, "inject-powerdown")   # Phase 5 part C (design 31.10): a file named inject-powerdown makes it send ACPI power-down (system_powerdown): the guest's own graceful shutdown, no ssh needed
            if os.path.exists(ptrig):
                os.remove(ptrig)
                with open(os.path.join(out, "qmp-events.txt"), "a") as ev:
                    ev.write("%.1f %s\n" % (time.time() - t0, json.dumps({"system_powerdown": call("system_powerdown")})))
            if not queue and os.path.exists(cmdf):
                with open(cmdf) as cf:
                    queue = [l.strip() for l in cf if l.strip()]
                os.rename(cmdf, cmdf + ".taken")
            while queue and time.time() >= nextcmd:
                line = queue.pop(0)
                op, _, arg = line.partition(" ")
                note = line
                if op == "wait":
                    nextcmd = time.time() + float(arg)
                elif op == "key":
                    keypress(arg)
                elif op == "typefile":
                    note = "typefile (the argument is not recorded)"
                    with open(arg) as pf:
                        text = pf.read().strip("\r\n")
                    for ch_ in text:
                        if ch_ not in _KEYS:
                            note = "typefile FAILED: a character has no key in the table (not recorded which)"
                            break
                        keypress(*_KEYS[ch_])
                        time.sleep(0.08)
                    text = ""
                elif op == "shot":
                    if curpx is not None and arg.replace("-", "").replace("_", "").isalnum():
                        png(os.path.join(out, arg + ".png"), curpx[0], curpx[1], curpx[2], small=True)
                    else:
                        note = "shot FAILED (no frame yet or a bad name)"
                else:
                    note = "unknown command ignored"
                ndone += 1
                done.write("%d %.1f %s\n" % (ndone, time.time() - t0, note))
                done.flush()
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
                curpx = (w, h, px)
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
