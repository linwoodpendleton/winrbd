#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""reg-dword-patch.py - find (and change) one REG_DWORD value of an offline registry hive INSIDE a raw disk image or an rbd block device, without Windows.

    reg-dword-patch.py find  FILE NAME VALUE            print the offsets of the value cell (byte offset of the 4 data bytes) for every key value named NAME that holds VALUE
    reg-dword-patch.py grep  FILE NAME                  every occurrence of NAME (ASCII and UTF-16LE) with the bytes around it: what the cell really looks like
    reg-dword-patch.py write FILE OFFSET NEWVALUE       write NEWVALUE (little endian DWORD) at OFFSET (FILE may be a block device); one call per offset

Phase 4 part C (design 29.3): the least working AttachWaitMs is bisected on ONE image in the lab cluster: the value lives in `Services\\winrbd\\Parameters` of the SYSTEM
hive; a REG_DWORD of at most four bytes is stored in the value cell itself ("vk" cell: signature, name length, data length with the top bit set = inline, the data, the
type 4, flags 1 = the name is ASCII, a spare word that the system fills with whatever it had there, the name). `find` looks for exactly that cell (the spare word is not looked at), so that a copy of it in a stale cell, a transaction log or a backup shows up as an
extra offset. Which of them the system reads is proved by the boot (the driver logs the value it was given), not assumed. Standard library only.
"""
import mmap, os, struct, sys


def cell_ok(ctx, name, value):
    """ctx = the bytes in front of the name: is it the tail of a value cell ("vk", name length, inline DWORD of `value`, type 4, ASCII name flag; the spare word is whatever the system left there)"""
    nb = name.encode("ascii")
    head = ctx[-20:]
    return len(head) == 20 and head[:2] == b"vk" and struct.unpack("<HII", head[2:12]) == (len(nb), 0x80000004, value) and struct.unpack("<IH", head[12:18]) == (4, 1)


def scan(path, needle, before=48, after=16, chunk=64 << 20):
    """yield (offset, bytes around it) for every occurrence of needle in a file or block device, reading in chunks"""
    keep = max(len(needle), before) + after
    with open(path, "rb", buffering=0) as f:
        base, tail = 0, b""
        while True:
            blk = f.read(chunk)
            if not blk:
                break
            data = tail + blk
            pos = 0
            while True:
                i = data.find(needle, pos)
                if i < 0 or i + len(needle) + after > len(data) and len(blk) == chunk:
                    break
                yield base - len(tail) + i, data[max(0, i - before):i + len(needle) + after]
                pos = i + 1
            tail = data[-keep:]
            base += len(blk)


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "grep":
        for enc in ("ascii", "utf-16-le"):
            for off, ctx in scan(sys.argv[2], sys.argv[3].encode(enc)):
                print("%s %d %s" % (enc, off, ctx.hex()))
        return 0
    if len(sys.argv) >= 5 and sys.argv[1] == "find":
        path, name, value = sys.argv[2], sys.argv[3], int(sys.argv[4])
        for off, ctx in scan(path, name.encode("ascii"), before=20, after=0):
            if cell_ok(ctx[:20], name, value):
                print(off - 12)  # the 4 data bytes: in front of the type (4), the flags (2), the spare (2) and the name
        return 0
    if len(sys.argv) == 5 and sys.argv[1] == "write":
        path, off, new = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
        fd = os.open(path, os.O_RDWR)
        try:
            os.pwrite(fd, struct.pack("<I", new), off)
            os.fsync(fd)
        finally:
            os.close(fd)
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
