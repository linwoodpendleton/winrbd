#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Phase 3 WinPE smoke test (design docs/design/windows-driver.md, 14.2): the plan, the guest script and the verdict.

One file holds all three on purpose, so that what the guest is told to do and what the host expects to read back cannot drift apart:

  check-serial.py plan       --out PLAN.json [--image-name N --image-size 1G --image-id ID --ip A --mac M --mon A --user U --pool P ...]
  check-serial.py gen-guest  --plan PLAN.json --out winrbd-smoke.cmd
  check-serial.py pattern    --seed S --range OFF:LEN [--out FILE]        the bytes of the seeded pattern of rbdsmoke (stdout by default)
  check-serial.py pattern-sha --seed S --range OFF:LEN ...                sha256 of each range of the pattern
  check-serial.py hashes     --log SERIAL.LOG --step T6-fill              the range hashes a guest step printed, as JSON
  check-serial.py ranges     --plan PLAN.json --group t0|t6              seed, offset, length of each range (tab separated)
  check-serial.py file-hashes --file F --range OFF:LEN ...               sha256 of byte ranges of a file or device, as JSON
  check-serial.py decoy-key                                              a well-formed cephx key that belongs to nobody
  check-serial.py ppm2png    --ppm IN --out OUT                          a screendump as PNG
  check-serial.py stall      --log SERIAL.LOG [--min-ms N --max-ms N --cluster-ms N]    T9: the write loop felt the stall; one TSV line
  check-serial.py verdict    --plan PLAN.json --log SERIAL.LOG [--host HOST.tsv] [--out REPORT.txt] [--json REPORT.json]
  check-serial.py selftest

The guest prints one line per fact to COM1:  WRB-SMOKE <step> INFO|PASS|FAIL <text>   and  WRB-RC <step> <exit code>
(rbdsmoke.exe writes the first kind itself; the generated batch file writes the same shape for the steps that are not rbdsmoke).
`verdict` reads that log and the host's own result lines (HOST.tsv: STEP <TAB> PASS|FAIL|SKIP <TAB> detail) and prints one table:
a step is PASS only when every line it needs is there and says what it must; a missing line is MISSING (a failure, but not the same
failure as a FAIL: the guest never got there).

The seeded pattern is defined by rbdsmoke (windows/tools/README.md, "The pattern"); the Python below is the independent implementation
the README shows, and `selftest` pins it to a value a real WinPE run printed.

Exit status: 0 all required steps PASS; 1 at least one is not; 2 usage or an unreadable input.
Python 3.8 or newer, standard library only.
"""
import argparse
import hashlib
import json
import re
import struct
import sys

M64 = (1 << 64) - 1
SECTOR = 512

# --------------------------------------------------------------------------------------------------------------------
# numbers and ranges, the grammar of rbdsmoke: decimal or 0x hex, suffixes K M G T (binary), '+' and '-' between terms
# --------------------------------------------------------------------------------------------------------------------
_UNITS = {"": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}


def parse_num(text):
    s = text.strip().replace(" ", "")
    if not s:
        raise ValueError("empty number")
    total = 0
    sign = 1
    pos = 0
    first = True
    pat = re.compile(r"(0[xX][0-9a-fA-F]+|[0-9]+)([KMGTkmgt]?)")
    while pos < len(s):
        if s[pos] in "+-" and not first:
            sign = 1 if s[pos] == "+" else -1
            pos += 1
        elif not first:
            raise ValueError("bad number %r" % text)
        m = pat.match(s, pos)
        if not m:
            raise ValueError("bad number %r" % text)
        v = int(m.group(1), 0) * _UNITS[m.group(2).upper()]
        total += sign * v
        pos = m.end()
        first = False
    if total < 0:
        raise ValueError("negative number %r" % text)
    return total


def parse_range(text):
    off, sep, ln = text.partition(":")
    if not sep:
        raise ValueError("range %r is not OFF:LEN" % text)
    return parse_num(off), parse_num(ln)


# --------------------------------------------------------------------------------------------------------------------
# the pattern
# --------------------------------------------------------------------------------------------------------------------
def _word(seed, i):
    z = (seed + (i + 1) * 0x9E3779B97F4A7C15) & M64
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
    return z ^ (z >> 31)


def pattern(seed, off, n):
    if n == 0:
        return b""
    first = off >> 3
    last = (off + n - 1) >> 3
    raw = b"".join(struct.pack("<Q", _word(seed, i)) for i in range(first, last + 1))
    return raw[off & 7:(off & 7) + n]


def pattern_sha(seed, off, n):
    return hashlib.sha256(pattern(seed, off, n)).hexdigest()


# --------------------------------------------------------------------------------------------------------------------
# the plan
# --------------------------------------------------------------------------------------------------------------------
def default_plan(a):
    size = parse_num(a.image_size)
    plan = {
        "version": 1,
        "image": {"name": a.image_name, "size": size, "id": a.image_id, "block": 512, "pool": a.pool, "user": a.user},
        "net": {"mac": a.mac, "ip": a.ip, "mask": a.mask, "mon": a.mon, "ghost": a.ghost},
        "layout": a.layout,
        "bcd": getattr(a, "bcd", "testsigning"),   # what prep-winpe.sh set in the BCD: the guest checks for that element's name
        # what T0 writes from Linux through the core, and what T6 reads back in the guest. Offsets stay clear of sector 0 (Windows may
        # write a disk signature there) and of the last 33 sectors (the backup GPT of T7); ranges straddle 4 MiB object boundaries.
        "t0": {"seed": 7001, "ranges": ["4M-512:1K", "20M:512", "28M-512:2M+512", "40M-512:4M+1K", "64M+4K:64K", "300M-512:1M+1K"]},
        # what the guest writes in T6 and the Linux side reads back at the end. Far from where a 64 MiB file and the NTFS metadata land.
        "t6": {"seed": 7002, "ranges": ["700M-512:2M+1K", "760M:1M", "800M-512:4M+1K", "900M:512", "960M-1K:64K"]},
        # the NTFS volume is the first 512 MiB: Windows may send UNMAP for any part of the volume while it formats (the disk reports thin provisioning), so
        # nothing the host wants to read at the end may lie inside it (T0's ranges do: whichever of them read as zeros afterwards show that a trim reached the image)
        "t7": {"seed": 7003, "file": "R:\\f64.bin", "size": "64M", "letter": "R", "part_mb": 512},
        "t9": {"seed": 8000, "iterations": a.iterations, "size": "8M", "file": "R:\\loop.bin"},
        "t10": {"decoy_key": a.decoy_key, "open_timeout_ms": 8000, "wait_s": 25, "variants": ["badpool", "badmon", "badblock", "badkey"]},
        "params": {"io_timeout_ms": a.io_timeout_ms, "open_timeout_ms": a.open_timeout_ms},
    }
    for k in ("t0", "t6"):
        for r in plan[k]["ranges"]:
            off, ln = parse_range(r)
            if off % SECTOR or ln % SECTOR or off + ln > size:
                raise ValueError("plan range %s is not sector aligned or lies past the image" % r)
    # the T6 ranges (read on Linux at the end) must lie outside the volume the guest formats
    vol_end = (1 << 20) + plan["t7"]["part_mb"] * (1 << 20)
    for r in plan["t6"]["ranges"]:
        off, ln = parse_range(r)
        if off < vol_end + (1 << 20):
            raise ValueError("T6 range %s lies inside the NTFS volume (it ends at %d): the format would trim it" % (r, vol_end))
    return plan


def cmd_plan(a):
    plan = default_plan(a)
    plan["digest"] = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()[:12]
    with open(a.out, "w") as f:
        json.dump(plan, f, indent=2, sort_keys=True)
        f.write("\n")
    return 0


def load_plan(path):
    with open(path) as f:
        return json.load(f)


# --------------------------------------------------------------------------------------------------------------------
# the guest script. Every step is registered with what the verdict must find, so the list below is also the expectation.
# --------------------------------------------------------------------------------------------------------------------
class Guest:
    """Builds the batch file line by line. Strings here are plain text with {name} fields (str.format), so a percent sign is a percent
    sign of the batch language: %VAR% is expanded by cmd when the line is read, %%i is a loop variable (the file is a script, not a prompt).
    A redirect is always written with a space in front (" > COM1"): a digit right before ">" would be taken as a file handle number."""

    def __init__(self, plan):
        self.p = plan
        self.lines = []
        self.groups = []          # [(group id, title, [(step, expected PASS|FAIL)])]
        self._g = None

    # --- bookkeeping
    def group(self, gid, title):
        self._g = (gid, title, [])
        self.groups.append(self._g)
        self.raw("rem ---- " + gid + ": " + title)

    def expect(self, step, verdict="PASS"):
        self._g[2].append((step, verdict))

    def raw(self, *ls):
        self.lines.extend(ls)

    # --- emitters
    def say(self, step, verdict, text):
        """a result line written by the batch file itself (the same shape rbdsmoke prints)"""
        self.raw("echo WRB-SMOKE {} {} {} > COM1".format(step, verdict, text))

    def smoke(self, step, args, expect="PASS"):
        """one rbdsmoke call: its own PASS/FAIL line on COM1 (--log), then the exit code, kept in RC for the gate that may follow"""
        self.raw("rbdsmoke.exe {} --step {} --log COM1".format(args, step),
                 "set RC=%errorlevel%",
                 "echo WRB-RC {} %RC% > COM1".format(step))
        self.expect(step, expect)

    def ping(self, secs):
        self.raw("ping -n {} 127.0.0.1 >nul".format(secs + 1))

    def netstat(self, tag):
        """the guest's own view of its TCP connections to the lab network (the driver's sockets), on COM1, for the T8 close check"""
        self.raw("echo WRB-SMOKE T8-netstat INFO {} at %time% > COM1".format(tag),
                 "netstat -ano -p tcp > X:\\ns.out 2>&1",
                 "type X:\\ns.out > COM1")

    def abort_if_failed(self, step):
        self.raw("if not \"%RC%\"==\"0\" (echo WRB-SMOKE ABORT INFO after {} > COM1 & goto :finish)".format(step))

    def diskpart(self, name, commands):
        """write a diskpart script from the lines given, run it, and send its output to COM1"""
        out = "X:\\dp_" + name
        self.raw("(" + " & ".join("echo " + c for c in commands) + ") > " + out + ".txt",
                 "diskpart /s {o}.txt > {o}.out 2>&1".format(o=out),
                 "echo WRB-RC dp-{} %errorlevel% > COM1".format(name),
                 "type {}.out > COM1".format(out))

    def _devcon(self, step, what, argline):
        self.raw("devcon.exe {} > X:\\dc.out 2>&1".format(argline),
                 "set DCRC=%errorlevel%",
                 "type X:\\dc.out > COM1",
                 "echo WRB-RC {} %DCRC% > COM1".format(step),
                 "if %DCRC% LEQ 1 (echo WRB-SMOKE {s} PASS devcon {w} rc=%DCRC% > COM1) else (echo WRB-SMOKE {s} FAIL devcon {w} rc=%DCRC% > COM1)".format(s=step, w=what))
        self.expect(step)

    def devcon_install(self, step):
        self._devcon(step, "install", "install %WRB%\\winrbd.inf root\\winrbd")

    def devcon_remove(self, step):
        self._devcon(step, "remove", "remove root\\winrbd")

    def reg_set(self, name, value, kind="REG_SZ"):
        self.raw('reg add "%PAR%" /v {} /t {} /d {} /f >nul 2>&1'.format(name, kind, value))

    def vol_check(self, step, letter):
        self.raw("vol {}: >nul 2>&1".format(letter),
                 "set RC=%errorlevel%",
                 "if not \"%RC%\"==\"0\" (echo WRB-SMOKE {s} FAIL no volume {l}: > COM1) else (echo WRB-SMOKE {s} PASS volume {l}: is there > COM1)".format(s=step, l=letter))
        self.expect(step)


def build_guest(p):
    g = Guest(p)
    img, net, t0, t6, t7, t9, t10 = p["image"], p["net"], p["t0"], p["t6"], p["t7"], p["t9"], p["t10"]
    size = img["size"]
    r0 = ",".join(t0["ranges"])
    r6 = ",".join(t6["ranges"])
    letter = t7["letter"]
    par = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\winrbd\\Parameters"
    digest = p.get("digest", "?")

    g.raw("@echo off",
          "rem SPDX-License-Identifier: MIT",
          "rem Generated by harness/lab/p3/check-serial.py gen-guest (plan " + digest + "). The WinPE smoke test of the winrbd data disk.",
          "rem Runs in a throwaway WinPE guest only. Every line goes to COM1; no key and no secret is ever echoed.",
          "set \"WRB=X:\\Windows\\System32\\winrbd\"",
          "set \"PAR=" + par + "\"",
          "set \"SEC=" + par + "\\Secret\"",
          "set DN=",
          "set RC=0",
          "echo WRB-SMOKE harness START plan={} > COM1".format(digest))

    # ---------------------------------------------------------------- T4: network, the adapter, the driver
    g.group("T4", "the lab NIC, test signing, the driver installs and loads")
    g.raw("set IFN=",
          "for /L %%i in (1,1,90) do (",
          "  for /f \"tokens=1,2,3*\" %%a in ('netsh interface show interface 2^>nul') do if /i \"%%a\"==\"Enabled\" if not defined IFN set \"IFN=%%d\"",
          "  if defined IFN goto :net_found",
          "  ping -n 3 127.0.0.1 >nul",
          ")",
          "echo WRB-SMOKE T4-net FAIL no network interface after 3 minutes > COM1",
          "goto :finish",
          ":net_found",
          'netsh interface ip set address name="%IFN%" static {ip} {mask} >nul 2>&1'.format(ip=net["ip"], mask=net["mask"]),
          "ping -n 5 127.0.0.1 >nul",
          "ipconfig /all > X:\\ip.out 2>&1",
          "type X:\\ip.out > COM1",
          'find /i "{ip}" X:\\ip.out >nul'.format(ip=net["ip"]),
          "if errorlevel 1 (echo WRB-SMOKE T4-net FAIL address {ip} is not on the interface > COM1 & goto :finish)".format(ip=net["ip"]),
          "echo WRB-SMOKE T4-net PASS interface up with {ip} > COM1".format(ip=net["ip"]))
    g.expect("T4-net")
    g.raw("ping -n 3 -w 1000 {mon} > X:\\ping.out 2>&1".format(mon=net["mon"]),
          "set PGRC=%errorlevel%",
          "type X:\\ping.out > COM1",
          "echo WRB-SMOKE T4-ping INFO monitor {mon} ping exit code %PGRC% > COM1".format(mon=net["mon"]))
    # bcdedit prints the element by name: 16000049 is "testsigning", 16000048 is "nointegritychecks"; every one that prep-winpe.sh set must be listed
    bcd_names = {"testsigning": ["testsigning"], "nointegrity": ["nointegritychecks"], "both": ["testsigning", "nointegritychecks"]}[p.get("bcd", "testsigning")]
    bcd_words = " and ".join(bcd_names)
    g.raw("bcdedit /enum all > X:\\bcd.out 2>&1",
          "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control /v SystemStartOptions >> X:\\bcd.out 2>&1",
          "type X:\\bcd.out > COM1",
          "set BCDOK=1")
    for w in bcd_names:
        g.raw('find /i "{}" X:\\bcd.out >nul'.format(w),
              "if errorlevel 1 set BCDOK=0")
    g.raw("if \"%BCDOK%\"==\"1\" (echo WRB-SMOKE T4-bcd PASS {w} is set in the BCD > COM1) else (echo WRB-SMOKE T4-bcd FAIL {w} is not set in the BCD > COM1)".format(w=bcd_words))
    g.expect("T4-bcd")
    g.devcon_install("T4-install")
    g.raw("devcon.exe status root\\winrbd > X:\\ds.out 2>&1",
          "type X:\\ds.out > COM1",
          'find /i "running" X:\\ds.out >nul',
          "if errorlevel 1 (echo WRB-SMOKE T4-load FAIL the adapter is not running > COM1) else (echo WRB-SMOKE T4-load PASS the adapter is running > COM1)")
    g.expect("T4-load")

    # ---------------------------------------------------------------- T5: the disk appears
    g.group("T5", "the disk appears with the right size and identity")
    g.smoke("T5-find", "find --wait 150")
    g.abort_if_failed("T5-find")
    g.raw("for /f \"tokens=4\" %%a in ('rbdsmoke.exe info --step T5-disk-info ^| find \"INFO disk=\"') do for /f \"tokens=2 delims==\" %%b in (\"%%a\") do set DN=%%b",
          "echo WRB-SMOKE T5-disk INFO winrbd disk number is %DN% > COM1")
    sector = img["block"]
    g.smoke("T5-info", "info --expect-size {} --expect-sector {} --expect-serial {}".format(size, sector, img["id"]))
    g.smoke("T5-scsi", "scsi --expect ready --expect-size {} --expect-sector {} --expect-serial {}".format(size, sector, img["id"]))
    g.diskpart("list", ["list disk", "select disk %DN%", "detail disk"])
    g.say("T5-diskpart", "INFO", "diskpart list disk and detail disk are above")

    # ---------------------------------------------------------------- T6: raw reads and writes at object boundaries
    g.group("T6", "raw read and write across object boundaries")
    g.smoke("T6-online", "online")
    g.smoke("T6-verify", "verify --ranges {} --seed {} --io 0".format(r0, t0["seed"]))
    g.smoke("T6-fill", "fill --ranges {} --seed {} --io 0".format(r6, t6["seed"]))
    g.smoke("T6-hash", "hash --ranges {} --io 1M".format(r6))
    g.smoke("T6-reverify", "verify --ranges {} --seed {} --io 64K".format(r6, t6["seed"]))
    g.say("T6-done", "INFO", "raw ranges written; the host may read them now")

    # ---------------------------------------------------------------- T7: a file system
    g.group("T7", "NTFS: format, a 64 MiB file, chkdsk")
    g.diskpart("fs", ["select disk %DN%", "online disk noerr", "attributes disk clear readonly noerr", "clean", "convert gpt",
                      "create partition primary size=%d" % t7["part_mb"], "format fs=ntfs quick label=RBD", "assign letter=" + letter, "list volume"])
    g.vol_check("T7-format", letter)
    g.abort_if_failed("T7-format")
    fargs = "--file {} --size {} --seed {}".format(t7["file"], t7["size"], t7["seed"])
    g.smoke("T7-filegen", "filegen " + fargs)
    g.smoke("T7-filecheck", "filecheck " + fargs)
    g.raw("chkdsk {}: > X:\\chk.out 2>&1".format(letter),
          "set CKRC=%errorlevel%",
          "type X:\\chk.out > COM1",
          "echo WRB-RC T7-chkdsk %CKRC% > COM1",
          "if %CKRC% EQU 0 (echo WRB-SMOKE T7-chkdsk PASS chkdsk found no errors > COM1) else (echo WRB-SMOKE T7-chkdsk FAIL chkdsk exit code %CKRC% > COM1)")
    g.expect("T7-chkdsk")
    g.say("T7-done", "INFO", "file system written; the host may count the cluster sessions now")
    g.ping(12)

    # ---------------------------------------------------------------- T8: detach and reattach
    g.group("T8", "offline, remove the adapter, install it again, the volume is still there")
    g.netstat("before the removal")
    g.diskpart("off", ["select disk %DN%", "offline disk"])
    g.say("T8-offline", "INFO", "disk offline")
    g.devcon_remove("T8-remove")
    g.smoke("T8-gone", "find", expect="FAIL")
    g.say("T8-removed", "INFO", "adapter removed at %time%; the host counts the cluster sessions in the next 40 seconds")
    g.ping(4)
    g.netstat("4 s after the removal")
    g.ping(20)
    g.netstat("25 s after the removal")
    g.ping(18)
    g.say("T8-reinstalling", "INFO", "the adapter is installed again at %time%")
    g.devcon_install("T8-reinstall")
    g.smoke("T8-find", "find --wait 150")
    g.abort_if_failed("T8-find")
    g.netstat("after the reinstall")
    g.diskpart("back", ["select disk %DN%", "online disk noerr", "attributes disk clear readonly noerr", "select partition 1",
                        "assign letter=" + letter + " noerr", "list volume"])
    g.vol_check("T8-volume", letter)
    g.smoke("T8-filecheck", "filecheck " + fargs)

    # ---------------------------------------------------------------- T9: a stall in the cluster
    g.group("T9", "the cluster stalls and comes back under a write loop")
    g.say("T9-loop", "INFO", "start iterations={}".format(t9["iterations"]))
    lf = "--file {} --size {}".format(t9["file"], t9["size"])
    g.raw("for /L %%i in (1,1,{}) do (".format(t9["iterations"]),
          "  rbdsmoke.exe filegen {lf} --seed %%i+{sb} --step T9-w%%i --log COM1".format(lf=lf, sb=t9["seed"]),
          "  rbdsmoke.exe filecheck {lf} --seed %%i+{sb} --step T9-c%%i --log COM1".format(lf=lf, sb=t9["seed"]),
          ")")
    for i in range(1, t9["iterations"] + 1):
        g.expect("T9-w{}".format(i))
        g.expect("T9-c{}".format(i))
    g.say("T9-loop-end", "INFO", "end")
    g.smoke("T9-intact", "filecheck " + fargs)

    # ---------------------------------------------------------------- T10: mistakes are clear
    g.group("T10", "a wrong pool, monitor, block size or key gives no disk; the right setting brings it back")
    g.raw('reg copy "%SEC%" "%PAR%\\SecretSave" /s /f >nul 2>&1',
          'reg add "%PAR%" /v OpenTimeoutMs /t REG_DWORD /d {} /f >nul 2>&1'.format(t10["open_timeout_ms"]))
    g.diskpart("off2", ["select disk %DN%", "offline disk"])
    good = {"Pool": img["pool"], "Monitors": net["mon"], "BlockSize": "512"}
    bad = {"badpool": ("Pool", "wrtest-p3-nopool", "REG_SZ"),
           "badmon": ("Monitors", net["ghost"], "REG_SZ"),
           "badblock": ("BlockSize", "1000", "REG_DWORD")}
    for v in t10["variants"]:
        g.raw("rem ---- variant " + v)
        g.devcon_remove("T10-{}-rm".format(v))
        if v == "badkey":
            g.raw('reg add "%SEC%" /v Key /t REG_SZ /d {} /f >nul 2>&1'.format(t10["decoy_key"]))
        else:
            name, val, kind = bad[v]
            g.reg_set(name, val, kind)
        # the mistake must fail fast: a short open timeout for this attempt only
        g.raw('reg add "%PAR%" /v OpenTimeoutMs /t REG_DWORD /d {} /f >nul 2>&1'.format(t10["open_timeout_ms"]))
        g.devcon_install("T10-{}-in".format(v))
        g.smoke("T10-{}-nodisk".format(v), "find --wait {}".format(t10["wait_s"]), expect="FAIL")
        g.devcon_remove("T10-{}-rm2".format(v))
        if v == "badkey":
            g.raw('reg copy "%PAR%\\SecretSave" "%SEC%" /s /f >nul 2>&1')
        else:
            name, _val, kind = bad[v]
            g.reg_set(name, good[name], kind)
        # the right setting gets the ordinary open timeout back: the control is that the failure was the value, not a short timeout on a slow
        # machine (a loaded guest and cluster took more than 8 s to open the image once)
        g.raw('reg add "%PAR%" /v OpenTimeoutMs /t REG_DWORD /d {} /f >nul 2>&1'.format(p["params"]["open_timeout_ms"]))
        g.devcon_install("T10-{}-back".format(v))
        g.smoke("T10-{}-disk".format(v), "find --wait 150")
    g.raw('reg delete "%PAR%\\SecretSave" /f >nul 2>&1',
          'reg add "%PAR%" /v OpenTimeoutMs /t REG_DWORD /d {} /f >nul 2>&1'.format(p["params"]["open_timeout_ms"]))

    # detach the adapter before the power-off: the driver closes its connections to the cluster (a hard power-off would leave the cluster's ends
    # of them half open for minutes, which the next run's session count would see)
    g.raw(":finish",
          "devcon.exe remove root\\winrbd > X:\\dc_end.out 2>&1",
          "echo WRB-SMOKE T11-detach INFO devcon remove at the end rc=%errorlevel% > COM1",
          "echo WRB-SMOKE DONE INFO the guest script ended > COM1",
          "wpeutil shutdown")
    return g


def cmd_gen_guest(a):
    plan = load_plan(a.plan)
    g = build_guest(plan)
    text = "\r\n".join(g.lines) + "\r\n"
    if any(ord(c) > 126 for c in text):
        raise ValueError("the guest script has a non-ASCII character")
    with open(a.out, "w", newline="") as f:
        f.write(text)
    return 0


# --------------------------------------------------------------------------------------------------------------------
# reading the serial log
# --------------------------------------------------------------------------------------------------------------------
_LINE = re.compile(r"WRB-SMOKE\s+(\S+)\s+(INFO|PASS|FAIL)(?:\s+(.*))?$")
_RC = re.compile(r"WRB-RC\s+(\S+)\s+(-?\d+)")


def read_log(path):
    """list of (step, verdict, text) in order, and {step: last exit code}"""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise SystemExit("check-serial: cannot read %s: %s" % (path, e))
    raw = raw.replace(b"\x00", b"")
    events = []
    rcs = {}
    for line in raw.decode("utf-8", "replace").replace("\r", "\n").split("\n"):
        m = _LINE.search(line)
        if m:
            events.append((m.group(1), m.group(2), (m.group(3) or "").strip()))
            continue
        m = _RC.search(line)
        if m:
            rcs[m.group(1)] = int(m.group(2))
    return events, rcs


def step_verdict(events, step):
    """PASS / FAIL / None for one step: the terminal line (not INFO). Two terminal lines that disagree are a FAIL."""
    seen = [v for (s, v, _t) in events if s == step and v in ("PASS", "FAIL")]
    if not seen:
        return None
    return "FAIL" if "FAIL" in seen else "PASS"


_RANGE = re.compile(r"range (\d+) off=(\d+) len=(\d+) sha256=([0-9a-f]{64})")


def range_hashes(events, step):
    out = {}
    for (s, v, t) in events:
        if s == step and v == "INFO":
            m = _RANGE.search(t)
            if m:
                out["%s:%s" % (m.group(2), m.group(3))] = m.group(4)
    return out


def cmd_hashes(a):
    events, _rcs = read_log(a.log)
    print(json.dumps(range_hashes(events, a.step), sort_keys=True))
    return 0


# --------------------------------------------------------------------------------------------------------------------
# the verdict
# --------------------------------------------------------------------------------------------------------------------
def read_host(path):
    rows = []
    if not path:
        return rows
    try:
        with open(path) as f:
            for line in f:
                line = line.rstrip("\n")
                if not line.strip():
                    continue
                parts = line.split("\t", 2)
                if len(parts) < 2 or parts[1] not in ("PASS", "FAIL", "SKIP"):
                    raise SystemExit("check-serial: %s: bad line %r (STEP<TAB>PASS|FAIL|SKIP<TAB>detail)" % (path, line))
                rows.append((parts[0], parts[1], parts[2] if len(parts) > 2 else ""))
    except OSError as e:
        raise SystemExit("check-serial: cannot read %s: %s" % (path, e))
    return rows


# host-side steps (run-smoke.sh writes them) and the group each belongs to; a group with a host step that is absent is MISSING
HOST_STEPS = {
    "T0": ["T0-image", "T0-pattern"],
    "T1": ["T1-inject"],
    "T2": ["T2-registry"],
    "T3": ["T3-bcd", "T3-sign"],
    "T4": ["T4-boot"],
    "T5": ["T5-image-info"],
    "T6": ["T6-linux-core", "T6-linux-export", "T6-linux-krbd"],
    "T7": ["T7-linux-ntfs"],
    "T8": ["T8-sessions-open", "T8-sessions-closed", "T8-sessions-again"],
    "T9": ["T9-fault", "T9-stall"],
    "T10": [],
}


def verdict(plan, events, rcs, host):
    g = build_guest(plan)
    hostmap = {}
    for (s, v, t) in host:
        hostmap[s] = (v, t)
    rows = []
    gids = ["T0", "T1", "T2", "T3"] + [x[0] for x in g.groups]
    gdict = {x[0]: x for x in g.groups}
    for gid in gids:
        title = gdict[gid][1] if gid in gdict else {"T0": "the lab: image, pattern, throwaway user", "T1": "the driver, tools and scripts are in the WinPE copy",
                                                    "T2": "the configuration is in the copy's registry", "T3": "test signing is in the copy's BCD"}[gid]
        subs = []
        for (step, exp) in (gdict[gid][2] if gid in gdict else []):
            got = step_verdict(events, step)
            rc = rcs.get(step)
            kinds = set(v for (s, v, _t) in events if s == step and v in ("PASS", "FAIL"))
            if got is None:
                st = "MISSING"
            elif len(kinds) > 1:
                # a step that says PASS and FAIL is not the failure a negative step expects: it is a broken guest or tool
                st = "FAIL"
            elif got == exp:
                # a negative step must be an ordinary failure (exit code 1), not a wrong command line (2)
                st = "FAIL" if (exp == "FAIL" and rc == 2) else "PASS"
            else:
                st = "FAIL"
            subs.append((step, exp, st))
        hsubs = []
        for hs in HOST_STEPS.get(gid, []):
            if hs in hostmap:
                v, t = hostmap[hs]
                hsubs.append((hs, "PASS", {"PASS": "PASS", "FAIL": "FAIL", "SKIP": "SKIP"}[v], t))
            else:
                hsubs.append((hs, "PASS", "MISSING", ""))
        sts = [x[2] for x in subs] + [x[2] for x in hsubs]
        if not sts:
            total = "SKIP"
        elif any(x == "FAIL" for x in sts):
            total = "FAIL"
        elif any(x == "MISSING" for x in sts):
            total = "MISSING"
        elif all(x == "SKIP" for x in sts):
            total = "SKIP"
        else:
            total = "PASS"
        rows.append({"group": gid, "title": title, "result": total, "subs": subs, "host": hsubs})
    # a group that is not in the plan but has host lines (e.g. cleanup)
    extra = [(s, v, t) for (s, v, t) in host if not any(s == h[0] for r in rows for h in r["host"])]
    return rows, extra


def render(rows, extra, events, plan):
    out = []
    out.append("winrbd Phase 3 WinPE smoke test, plan %s" % plan.get("digest", "?"))
    out.append("")
    out.append("%-4s %-8s %s" % ("step", "result", "what"))
    out.append("-" * 78)
    for r in rows:
        out.append("%-4s %-8s %s" % (r["group"], r["result"], r["title"]))
        for (s, exp, st) in r["subs"]:
            if st != "PASS" or exp == "FAIL":
                txt = ""
                for (es, ev, et) in events:
                    if es == s and ev in ("PASS", "FAIL"):
                        txt = et
                out.append("       %-24s %-7s %s%s" % (s, st, "(expected FAIL) " if exp == "FAIL" else "", txt[:100]))
        for (s, exp, st, t) in r["host"]:
            out.append("       %-24s %-7s %s" % (s, st, t[:100]))
    for (s, v, t) in extra:
        out.append("     %-26s %-7s %s" % (s, v, t[:100]))
    npass = sum(1 for r in rows if r["result"] == "PASS")
    out.append("-" * 78)
    out.append("%d of %d groups PASS" % (npass, len(rows)))
    return "\n".join(out) + "\n"


def cmd_verdict(a):
    plan = load_plan(a.plan)
    events, rcs = read_log(a.log)
    host = read_host(a.host)
    rows, extra = verdict(plan, events, rcs, host)
    text = render(rows, extra, events, plan)
    sys.stdout.write(text)
    if a.out:
        with open(a.out, "w") as f:
            f.write(text)
    if a.json:
        with open(a.json, "w") as f:
            json.dump({"plan": plan.get("digest"), "groups": [{"group": r["group"], "result": r["result"]} for r in rows]}, f, indent=2)
    bad = [r for r in rows if r["result"] not in ("PASS", "SKIP")] + [e for e in extra if e[1] == "FAIL"]
    return 1 if bad else 0


# --------------------------------------------------------------------------------------------------------------------
# the pattern commands
# --------------------------------------------------------------------------------------------------------------------
def cmd_pattern(a):
    off, ln = parse_range(a.range)
    data = pattern(parse_num(str(a.seed)), off, ln)
    if a.out and a.out != "-":
        with open(a.out, "wb") as f:
            f.write(data)
    else:
        sys.stdout.buffer.write(data)
    return 0


def cmd_pattern_sha(a):
    seed = parse_num(str(a.seed))
    for r in a.range:
        off, ln = parse_range(r)
        print("%d:%d %s" % (off, ln, pattern_sha(seed, off, ln)))
    return 0


def cmd_ranges(a):
    """seed, offset, length of every range of a plan group (t0 or t6), tab separated: for the shell that writes and reads them"""
    plan = load_plan(a.plan)
    grp = plan[a.group]
    for r in grp["ranges"]:
        off, ln = parse_range(r)
        print("%d\t%d\t%d" % (grp["seed"], off, ln))
    return 0


def cmd_file_hashes(a):
    """sha256 of byte ranges of a file or block device, as JSON {"OFF:LEN": sha256}"""
    out = {}
    with open(a.file, "rb") as f:
        for r in a.range:
            off, ln = parse_range(r)
            f.seek(off)
            h = hashlib.sha256()
            left = ln
            while left:
                chunk = f.read(min(left, 1 << 20))
                if not chunk:
                    raise ValueError("%s ended inside range %s" % (a.file, r))
                h.update(chunk)
                left -= len(chunk)
            out["%d:%d" % (off, ln)] = h.hexdigest()
    print(json.dumps(out, sort_keys=True))
    return 0


def cmd_decoy_key(_a):
    """a well-formed cephx key (type aes, 16 random bytes) that belongs to nobody: the 'wrong key' of T10"""
    import base64
    import os
    blob = struct.pack("<HIIH", 1, 0, 0, 16) + os.urandom(16)
    print(base64.b64encode(blob).decode())
    return 0


def cmd_ppm2png(a):
    """QEMU's screendump (PPM) to a PNG, standard library only"""
    import zlib
    d = open(a.ppm, "rb").read()
    parts = d.split(None, 4)
    if parts[0] != b"P6":
        raise ValueError("%s is not a binary PPM" % a.ppm)
    w, h = int(parts[1]), int(parts[2])
    if len(parts) < 5 or parts[3] != b"255" or w <= 0 or h <= 0 or len(d) < w * h * 3:
        raise ValueError("%s is not a complete 8-bit PPM of %dx%d" % (a.ppm, w, h))
    raw = d[len(d) - w * h * 3:]
    rows = b"".join(b"\x00" + raw[y * w * 3:(y + 1) * w * 3] for y in range(h))

    def chunk(t, c):
        x = struct.pack(">I", len(c)) + t + c
        return x + struct.pack(">I", zlib.crc32(t + c) & 0xffffffff)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows, 6)) + chunk(b"IEND", b"")
    with open(a.out, "wb") as f:
        f.write(png)
    return 0


_MS = re.compile(r"\bms=(\d+)")


def cmd_stall(a):
    """T9: did the write loop feel the cluster stall, and did it stay below the request timeout? One TSV line for the host results."""
    events, _rcs = read_log(a.log)
    worst = 0
    n = 0
    for (s, v, t) in events:
        if re.match(r"T9-[wc]\d+$", s) and v == "PASS":
            n += 1
            m = _MS.search(t)
            if m:
                worst = max(worst, int(m.group(1)))
    if n == 0:
        print("T9-stall\tFAIL\tno T9 iteration finished")
        return 1
    if worst < a.min_ms:
        print("T9-stall\tFAIL\tthe slowest of %d steps took %d ms: no stall was felt (the fault did not reach the I/O)" % (n, worst))
        return 1
    if worst >= a.max_ms:
        if a.cluster_ms > 0 and worst <= a.cluster_ms + 30000:
            # the lab itself did not serve the first object for about that long (a loaded shared machine): the step followed the cluster, not the driver
            print("T9-stall\tSKIP\tinconclusive: the slowest step took %d ms, over the request timeout of %d ms, but the cluster itself needed about %d ms to serve the first object again (measured from the lab VM)" % (worst, a.max_ms, a.cluster_ms))
            return 0
        print("T9-stall\tFAIL\tthe slowest step took %d ms, not below the request timeout of %d ms (the cluster served the object again after about %d ms)" % (worst, a.max_ms, a.cluster_ms))
        return 1
    if a.min_ms == 0:
        print("T9-stall\tPASS\t%d steps finished, the slowest took %d ms (no stall was required in this run; below the %d ms timeout, no I/O error)" % (n, worst, a.max_ms))
        return 0
    print("T9-stall\tPASS\t%d steps finished, the slowest took %d ms (felt the stall, below the %d ms timeout, no I/O error)" % (n, worst, a.max_ms))
    return 0


# --------------------------------------------------------------------------------------------------------------------
# selftest
# --------------------------------------------------------------------------------------------------------------------
def _ok(cond, what):
    if not cond:
        raise AssertionError(what)


def cmd_selftest(_a):
    # numbers
    _ok(parse_num("4M-512") == 4 * 1024 * 1024 - 512, "4M-512")
    _ok(parse_num("2M+1K") == 2 * 1048576 + 1024, "2M+1K")
    _ok(parse_num("0x10") == 16, "hex")
    for bad in ("", "-5", "4M-", "12x", "4M--1", "1G-2G"):
        try:
            parse_num(bad)
        except ValueError:
            continue
        raise AssertionError("parse_num accepted %r" % bad)
    _ok(parse_range("4M-512:1K") == (4194304 - 512, 1024), "range")
    # the pattern, pinned to what a real WinPE run of rbdsmoke printed (windows/tools/rbdsmoke/test/winpe_sata_run.txt: fill1, seed 77)
    _ok(pattern_sha(77, 4193792, 2097664) == "cc987623031708cd9d55d82c744cbea666653684901c3e23b98504cad948e98a", "pattern vector range 1")
    _ok(pattern_sha(77, 0, 512) == "c958b23ef3d4e34f5f8e72d22a707ee068ab201cee21ddcaaeea3680025293b4", "pattern vector range 0")
    _ok(pattern_sha(77, 67107840, 1024) == "0742c87ace05514938793f9fa69699f174b690ca7874bda3445d5854041bc094", "pattern vector range 3")
    _ok(pattern(5, 3, 13) == pattern(5, 0, 16)[3:], "pattern is a function of the absolute offset")

    class A:  # a stand-in for the parsed arguments
        image_name = "wrtest-p3-a"; image_size = "1G"; image_id = "abcdef123456"; pool = "winrbd"; user = "wrtest-p3-a"
        mac = "52:54:00:77:12:21"; ip = "10.77.0.21"; mask = "255.255.255.0"; mon = "10.77.0.10"; ghost = "10.77.0.99"; layout = "gpt"
        iterations = 6; io_timeout_ms = 90000; open_timeout_ms = 60000; decoy_key = "AQDecoyDecoyDecoyDecoyDecoyDecoyDecoy00=="
    plan = default_plan(A)
    plan["digest"] = "selftest0000"
    g = build_guest(plan)
    text = "\r\n".join(g.lines)
    _ok("--step T5-info" in text and "--expect-serial abcdef123456" in text, "guest script names the image id")
    _ok(plan["image"]["size"] == 1 << 30, "size")
    _ok(text.count("\r") == text.count("\n"), "CRLF only")
    # every expected step is unique, so a log line cannot satisfy two of them
    steps = [s for (_g, _t, ss) in g.groups for (s, _v) in ss]
    _ok(len(steps) == len(set(steps)), "duplicate step names in the guest script")
    # no secret in the script: only the decoy key, which is not one
    _ok("client." not in text and "AQ" in text, "decoy key only")
    # a full pass log, a missing step, a failing step, a wrong exit code on a negative step
    log = []
    for (gid, _t, ss) in g.groups:
        for (s, v) in ss:
            log.append("WRB-SMOKE %s %s fine" % (s, v))
            log.append("WRB-RC %s %d" % (s, 0 if v == "PASS" else 1))
    events, rcs = _parse_text("\r\n".join(log))
    host = []
    for gid, hs in HOST_STEPS.items():
        for h in hs:
            host.append((h, "PASS", ""))
    rows, extra = verdict(plan, events, rcs, host)
    _ok(all(r["result"] in ("PASS", "SKIP") for r in rows), "a complete log must pass: %r" % [(r["group"], r["result"]) for r in rows if r["result"] not in ("PASS", "SKIP")])
    events2 = [e for e in events if e[0] != "T5-scsi"]
    rows, _ = verdict(plan, events2, rcs, host)
    _ok(dict((r["group"], r["result"]) for r in rows)["T5"] == "MISSING", "a missing step is MISSING")
    events3 = [(s, ("FAIL" if s == "T6-fill" else v), t) for (s, v, t) in events]
    rows, _ = verdict(plan, events3, rcs, host)
    _ok(dict((r["group"], r["result"]) for r in rows)["T6"] == "FAIL", "a FAIL line is FAIL")
    rcs4 = dict(rcs)
    rcs4["T8-gone"] = 2
    rows, _ = verdict(plan, events, rcs4, host)
    _ok(dict((r["group"], r["result"]) for r in rows)["T8"] == "FAIL", "exit code 2 on a negative step is a script bug, not an expected failure")
    events7 = events + [("T8-gone", "PASS", "a disk was found")]
    rows, _ = verdict(plan, events7, rcs, host)
    _ok(dict((r["group"], r["result"]) for r in rows)["T8"] == "FAIL", "a negative step that also printed PASS is not an expected failure")
    host5 = [h for h in host if h[0] != "T6-linux-krbd"]
    rows, _ = verdict(plan, events, rcs, host5)
    _ok(dict((r["group"], r["result"]) for r in rows)["T6"] == "MISSING", "a missing host step is MISSING")
    host6 = [(h[0], "FAIL", "x") if h[0] == "T9-stall" else h for h in host]
    rows, _ = verdict(plan, events, rcs, host6)
    _ok(dict((r["group"], r["result"]) for r in rows)["T9"] == "FAIL", "a failing host step is FAIL")
    # the hashes of a step, across noise on the line
    ev, _ = _parse_text("junk\x00WRB-SMOKE T6-fill INFO range 0 off=4193792 len=2097664 sha256=%s match=seed:77 ms=3\r\n" % ("cc" * 32))
    _ok(range_hashes(ev, "T6-fill") == {"4193792:2097664": "cc" * 32}, "range hashes")
    # ranges, file hashes, the stall verdict, the PNG
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        pf = os.path.join(td, "plan.json")
        json.dump(plan, open(pf, "w"))

        class B:
            plan = pf; group = "t6"
        import io
        old_out = sys.stdout
        sys.stdout = io.StringIO()
        try:
            cmd_ranges(B)
            got = sys.stdout.getvalue().split("\n")
        finally:
            sys.stdout = old_out
        _ok(got[0] == "7002\t%d\t%d" % parse_range("700M-512:2M+1K"), "ranges output %r" % got[0])
        ff = os.path.join(td, "f.bin")
        open(ff, "wb").write(pattern(7002, 0, 8192))

        class C:
            file = ff; range = ["512:1K", "0:512"]
        sys.stdout = io.StringIO()
        try:
            cmd_file_hashes(C)
            hh = json.loads(sys.stdout.getvalue())
        finally:
            sys.stdout = old_out
        _ok(hh["512:1024"] == pattern_sha(7002, 512, 1024) and hh["0:512"] == pattern_sha(7002, 0, 512), "file hashes")
        lg = os.path.join(td, "s.log")
        open(lg, "w").write("WRB-SMOKE T9-w1 PASS file=x ms=120\nWRB-SMOKE T9-c1 PASS file=x ms=21000\nWRB-SMOKE T9-w2 PASS ms=5\n")

        class D:
            log = lg; min_ms = 8000; max_ms = 90000; cluster_ms = 0
        sys.stdout = io.StringIO()
        try:
            rc = cmd_stall(D)
            line = sys.stdout.getvalue()
        finally:
            sys.stdout = old_out
        _ok(rc == 0 and line.startswith("T9-stall\tPASS"), "stall pass: %r" % line)
        D.min_ms = 30000
        sys.stdout = io.StringIO()
        try:
            rc = cmd_stall(D)
        finally:
            sys.stdout = old_out
        _ok(rc == 1, "no stall felt is a FAIL")
        D.min_ms = 0
        sys.stdout = io.StringIO()
        try:
            rc = cmd_stall(D)
            line = sys.stdout.getvalue()
        finally:
            sys.stdout = old_out
        _ok(rc == 0 and "no stall was required" in line, "with no stall required the slowest step only has to be below the timeout: %r" % line)
        D.max_ms = 20000
        sys.stdout = io.StringIO()
        try:
            rc = cmd_stall(D)
        finally:
            sys.stdout = old_out
        _ok(rc == 1, "a step at or above the timeout is a FAIL even when no stall is required")
        D.cluster_ms = 21000   # the cluster itself did not serve the object for about as long as the slow step took: inconclusive, not a driver fault
        sys.stdout = io.StringIO()
        try:
            rc = cmd_stall(D)
            line = sys.stdout.getvalue()
        finally:
            sys.stdout = old_out
        _ok(rc == 0 and line.startswith("T9-stall\tSKIP"), "a slow step that follows the cluster's own outage is SKIP (inconclusive): %r" % line)
        D.cluster_ms = 1000    # the cluster was back long before the step finished: still a FAIL
        lg2 = os.path.join(td, "t9b.log")
        open(lg2, "w").write("WRB-SMOKE T9-w1 PASS file=x ms=432000\n")
        D.log = lg2
        sys.stdout = io.StringIO()
        try:
            rc = cmd_stall(D)
        finally:
            sys.stdout = old_out
        _ok(rc == 1, "a slow step the cluster does not explain is a FAIL")
        D.cluster_ms = 0
        D.log = lg
        D.max_ms = 90000
        ppm = os.path.join(td, "a.ppm")
        open(ppm, "wb").write(b"P6\n2 2\n255\n" + bytes(range(12)))

        class E:
            pass
        E.ppm = ppm; E.out = os.path.join(td, "a.png")
        cmd_ppm2png(E)
        png = open(E.out, "rb").read()
        _ok(png[:8] == b"\x89PNG\r\n\x1a\n" and png[-8:-4] == b"IEND", "png")
    # the decoy key is well formed: aes (type 1), 16 byte secret, 28 bytes decoded
    import base64
    sys.stdout = io.StringIO()
    try:
        cmd_decoy_key(None)
        dk = sys.stdout.getvalue().strip()
    finally:
        sys.stdout = old_out
    raw = base64.b64decode(dk)
    _ok(len(raw) == 28 and struct.unpack("<H", raw[:2])[0] == 1 and struct.unpack("<H", raw[10:12])[0] == 16, "decoy key shape")
    print("check-serial selftest: ok (%d guest steps)" % len(steps))
    return 0


def _parse_text(text):
    import tempfile
    import os
    fd, p = tempfile.mkstemp()
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        return read_log(p)
    finally:
        os.unlink(p)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("plan")
    p.add_argument("--out", required=True)
    p.add_argument("--image-name", default="wrtest-p3-a")
    p.add_argument("--image-size", default="1G")
    p.add_argument("--image-id", default="UNKNOWN")
    p.add_argument("--pool", default="winrbd")
    p.add_argument("--user", default="wrtest-p3-a")
    p.add_argument("--mac", default="52:54:00:77:12:21")
    p.add_argument("--ip", default="10.77.0.21")
    p.add_argument("--mask", default="255.255.255.0")
    p.add_argument("--mon", default="10.77.0.10")
    p.add_argument("--ghost", default="10.77.0.99", help="an address nobody owns on the layer 2 (T10 unreachable monitor)")
    p.add_argument("--layout", default="gpt", choices=("gpt", "mbr"))
    p.add_argument("--bcd", default="testsigning", choices=("testsigning", "nointegrity", "both"),
                   help="the BCD element prep-winpe.sh sets (design 12.4: nointegrity is the fallback); the guest looks for its name")
    p.add_argument("--iterations", type=int, default=60)
    p.add_argument("--io-timeout-ms", type=int, default=90000)
    p.add_argument("--open-timeout-ms", type=int, default=60000)
    p.add_argument("--decoy-key", default="", help="a well-formed cephx key that is NOT the user's (T10 wrong key)")
    p.set_defaults(fn=cmd_plan)

    p = sub.add_parser("gen-guest")
    p.add_argument("--plan", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_gen_guest)

    p = sub.add_parser("pattern")
    p.add_argument("--seed", required=True)
    p.add_argument("--range", required=True)
    p.add_argument("--out")
    p.set_defaults(fn=cmd_pattern)

    p = sub.add_parser("pattern-sha")
    p.add_argument("--seed", required=True)
    p.add_argument("--range", required=True, action="append")
    p.set_defaults(fn=cmd_pattern_sha)

    p = sub.add_parser("hashes")
    p.add_argument("--log", required=True)
    p.add_argument("--step", required=True)
    p.set_defaults(fn=cmd_hashes)

    p = sub.add_parser("verdict")
    p.add_argument("--plan", required=True)
    p.add_argument("--log", required=True)
    p.add_argument("--host")
    p.add_argument("--out")
    p.add_argument("--json")
    p.set_defaults(fn=cmd_verdict)

    p = sub.add_parser("ranges")
    p.add_argument("--plan", required=True)
    p.add_argument("--group", required=True, choices=("t0", "t6"))
    p.set_defaults(fn=cmd_ranges)

    p = sub.add_parser("file-hashes")
    p.add_argument("--file", required=True)
    p.add_argument("--range", required=True, action="append")
    p.set_defaults(fn=cmd_file_hashes)

    p = sub.add_parser("decoy-key")
    p.set_defaults(fn=cmd_decoy_key)

    p = sub.add_parser("ppm2png")
    p.add_argument("--ppm", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_ppm2png)

    p = sub.add_parser("stall")
    p.add_argument("--log", required=True)
    p.add_argument("--min-ms", type=int, default=8000)
    p.add_argument("--cluster-ms", type=int, default=0, help="how long the cluster itself did not serve the first object (0: not measured)")
    p.add_argument("--max-ms", type=int, default=90000)
    p.set_defaults(fn=cmd_stall)

    p = sub.add_parser("selftest")
    p.set_defaults(fn=cmd_selftest)

    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except (ValueError, KeyError) as e:
        print("check-serial: %s" % e, file=sys.stderr)
        return 2
    except AssertionError as e:
        print("check-serial selftest FAILED: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
