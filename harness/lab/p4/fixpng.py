#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""fixpng.py - repair PNG files written by an early version of shots.py, which stored the pixel rows without their filter bytes.

    fixpng.py FILE.png...

A file whose decompressed data is exactly width*height*3 bytes (no filter bytes) is rewritten correctly; a good file is left alone.
"""
import struct, sys, zlib


def ch(t, d):
    c = struct.pack(">I", len(d)) + t + d
    return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)


for path in sys.argv[1:]:
    d = open(path, "rb").read()
    pos, idat, w, h = 8, b"", 0, 0
    while pos < len(d):
        l, = struct.unpack(">I", d[pos:pos + 4])
        t = d[pos + 4:pos + 8]
        if t == b"IHDR":
            w, h = struct.unpack(">II", d[pos + 8:pos + 16])
        if t == b"IDAT":
            idat += d[pos + 8:pos + 8 + l]
        pos += 12 + l
    r = zlib.decompress(idat)
    if len(r) != w * h * 3:
        continue
    raw = b"".join(b"\x00" + r[y * w * 3:(y + 1) * w * 3] for y in range(h))
    open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + ch(b"IDAT", zlib.compress(raw, 6)) + ch(b"IEND", b""))
    print("repaired", path)
