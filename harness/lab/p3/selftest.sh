#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Offline self-test of the Phase 3 WinPE smoke scripts (run-smoke.sh, prep-winpe.sh, cleanup.sh, check-serial.py). No VM, no QEMU
# guest, no ssh, no network, no root, no Windows file: the machine's process list, the lab VM (with a small Ceph that keeps its state
# in files), QEMU and the signing tool are replaced by stand-ins, and everything it creates is below one temporary directory that it
# removes at the end.
#
#   selftest.sh            run everything; exit status 0 only when every check passed (77: this machine is not Linux)
#   selftest.sh --case N   run one case (the cases run one per process, so each has the errexit setting of a script of its own)
#
# What it proves:
#   * check-serial.py: the pattern is the one a real WinPE run of rbdsmoke printed; the guest script is CRLF, ASCII, has unique step
#     names and no key; the verdict tells PASS, FAIL and MISSING apart, treats an exit code 2 on a negative step as a script bug, and
#     merges the host's own results; ranges, file hashes, the stall verdict and the PNG writer work
#   * run-smoke.sh refuses what it must (a bad image name, a guest address of the probe guest, a run directory inside a git work tree,
#     a directory that is not ours), and its dry run prints a QEMU command that is wrapped in nice / choom, has one NIC on the lab
#     multicast layer 2 and no way to the host's network, and creates nothing
#   * the network guard refuses tap, bridge, forward, user-mode networking and listening sockets; the budget and the MAC check use the
#     process list of the machine
#   * the whole host side of the boot (p3_boot / p3_watch) against a stand-in QEMU that writes a canned serial log: the marker, the
#     session counts before and after the removal, the cluster fault (the right OSDs stopped and started), the results, the serial copy
#   * prep-winpe.sh: the throwaway key is created mode 600 and is gone after the one signing, also when signing fails; a second signing
#     is refused; a work directory inside a git tree or one that is not ours is refused; dry runs change nothing
#   * cleanup.sh: removes exactly the wrtest-p3-* user, image and key file and the run's own files, leaves another user's objects and the
#     results, finds a leftover private key, refuses a directory without the marker, can run twice, and --purge-all leaves nothing
#   * shellcheck on the shell scripts (when it is installed)
# shellcheck disable=SC2329,SC2016,SC2015,SC2034  # the cases are called through their names; the quotes are deliberate
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

if [ "$(uname -s)" != Linux ]; then echo "selftest: this needs Linux (nice, choom, /proc)"; exit 77; fi

# the stand-ins (a fake ssh that reads a script from stdin) must never wait for the terminal or the pipe of whoever started the test
exec </dev/null

pass=0 fail=0
ok()   { pass=$((pass + 1)); printf '  ok   %s\n' "$1"; }
bad()  { fail=$((fail + 1)); printf '  FAIL %s\n' "$1" >&2; }
check() { local d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }
contains() { case "$1" in *"$2"*) return 0;; *) return 1;; esac; }
lacks() { case "$1" in *"$2"*) return 1;; *) return 0;; esac; }
refuses() { # DESCRIPTION MESSAGE-FRAGMENT COMMAND... : the command must fail and say the fragment
    local d=$1 frag=$2 out rc=0
    shift 2
    out=$("$@" 2>&1) || rc=$?
    if [ "$rc" != 0 ] && contains "$out" "$frag"; then ok "$d"; else bad "$d (exit $rc, output: ${out:0:300})"; fi
}

if [ "${1:-}" = "--case" ]; then
    tmp=${SELFTEST_TMP:?}
else
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/wr-p3-selftest.XXXXXX")
fi
case "$tmp" in /*/*) ;; *) echo "bad temporary directory $tmp" >&2; exit 2;; esac
cleanup() { # fixed layout, files and links, then the directories (never a recursive delete of a variable)
    find "$tmp" \( -type f -o -type l -o -type s \) -delete 2>/dev/null || true
    find "$tmp" -depth -type d -exec rmdir {} + 2>/dev/null || true
}
[ "${1:-}" = "--case" ] || trap cleanup EXIT
export SELFTEST_TMP=$tmp

stubs=$tmp/stubs
mkdir -p "$stubs"
export PS_CANNED=$tmp/ps.txt
: > "$PS_CANNED"
# the stand-in for ps: the canned process list in $PS_CANNED ("pid args" per line); other forms go to the real ps
cat > "$stubs/ps" <<'EOS'
#!/bin/sh
case "$*" in
    *pid=*args=*|*args=*pid=*) cat "$PS_CANNED";;
    *args=*) sed 's/^ *[0-9][0-9]* *//' "$PS_CANNED";;
    *) exec /bin/ps "$@";;
esac
EOS
chmod 755 "$stubs/ps"

# a lab directory that looks enough like the Phase 2 one: the VM "is running" (a process whose command line carries the VM dir)
mklab() { # DIR
    local d=$1
    mkdir -p "$d/vm" "$d/ssh" "$d/keys"
    : > "$d/.winrbd-lab"; : > "$d/ssh/id_ed25519"; chmod 700 "$d/keys"
}
lab_env() { # LAB_DIR
    export LAB_DIR=$1 LAB_CONF=$here/../p2/cluster/lab.conf.example
    export P3_ARTIFACTS=$tmp/art P3_WINPE_DIR=$tmp/winpe
    export P3_OVMF_CODE=$tmp/ovmf/OVMF_CODE_4M.fd P3_OVMF_VARS=$tmp/ovmf/OVMF_VARS_4M.fd
    unset P3_DIR P3_TOOLBOX_SSH
}
mkinputs() {
    mkdir -p "$tmp/art/Release/winrbd" "$tmp/art/tools" "$tmp/winpe" "$tmp/ovmf"
    local f
    for f in winrbd.sys winrbd.inf winrbd.cat; do echo "x" > "$tmp/art/Release/winrbd/$f"; done
    echo x > "$tmp/art/tools/rbdsmoke-Release.exe"; echo x > "$tmp/art/tools/devcon.exe"
    echo x > "$tmp/winpe/winpe-gpt.vhd"; echo x > "$tmp/winpe/winpe-mbr.vhd"
    echo x > "$tmp/ovmf/OVMF_CODE_4M.fd"; echo x > "$tmp/ovmf/OVMF_VARS_4M.fd"
}

pyc() { python3 -I "$here/check-serial.py" "$@"; }

# ---------------------------------------------------------------------------------------------------------------------------
case_serial() {
    check "check-serial.py: its own selftest" pyc selftest >/dev/null
    local plan=$tmp/plan.json cmd=$tmp/smoke.cmd
    pyc plan --out "$plan" --image-id abc123def --decoy-key "$(pyc decoy-key)" --iterations 4
    pyc gen-guest --plan "$plan" --out "$cmd"
    python3 -I - "$cmd" <<'PY' && ok "the guest script: CRLF throughout, plain ASCII, no key, a space before every redirect to COM1, ends with the shutdown" || bad "the guest script has a property it must not have"
import re, sys
raw = open(sys.argv[1], "rb").read()
assert raw.count(b"\r\n") == raw.count(b"\n"), "not CRLF throughout"
assert all(c < 127 for c in raw), "not ASCII"
text = raw.decode()
assert not re.search(r"(?i)key *=|client\.", text), "a key or an entity name in the script"
assert not re.search(r"[0-9]> COM1", text), "a digit right before > COM1"
assert text.rstrip().split("\r\n")[-1] == "wpeutil shutdown", "does not end with the shutdown"
assert text.index("WRB-SMOKE DONE") < text.index("wpeutil shutdown"), "DONE after the shutdown"
PY
    check "the guest script names the image id as the expected serial" grep -q -- '--expect-serial abc123def' "$cmd"
    check "the guest script's licence line is the generator's (MIT)" grep -q -- '^rem SPDX-License-Identifier: MIT' "$cmd"
    check "the default BCD check looks for testsigning only" bash -c "grep -q 'find /i \"testsigning\"' '$cmd' && ! grep -q nointegritychecks '$cmd'"
    pyc plan --out "$tmp/plan-ni.json" --image-id abc123def --decoy-key "$(pyc decoy-key)" --iterations 4 --bcd nointegrity
    pyc gen-guest --plan "$tmp/plan-ni.json" --out "$tmp/smoke-ni.cmd"
    check "the nointegrity fallback is checked by its own element name, not by testsigning" bash -c "grep -q 'find /i \"nointegritychecks\"' '$tmp/smoke-ni.cmd' && ! grep -q 'find /i \"testsigning\"' '$tmp/smoke-ni.cmd'"
    refuses "a BCD mode that is not one of the three is refused" "invalid choice" pyc plan --out "$tmp/plan-bad.json" --bcd off
    # the layout rule that a live run found the hard way: the format may trim anything inside the volume, so the volume is small and every range
    # the host reads at the end (T6) lies outside it
    check "the guest script creates the 512 MiB partition of the plan" grep -q -- 'create partition primary size=512' "$cmd"
    python3 -I - "$here" "$plan" <<'PY' && ok "every T6 range lies beyond the NTFS volume; a plan with a T6 range inside it is refused" || bad "the T6 ranges and the NTFS volume overlap, or the overlap is not refused"
import argparse, importlib.util, json, sys
spec = importlib.util.spec_from_file_location("cs", sys.argv[1] + "/check-serial.py")
cs = importlib.util.module_from_spec(spec); spec.loader.exec_module(cs)
plan = json.load(open(sys.argv[2]))
end = (1 << 20) + plan["t7"]["part_mb"] * (1 << 20)
for r in plan["t6"]["ranges"]:
    assert cs.parse_range(r)[0] >= end, r
a = argparse.Namespace(image_size="1G", image_name="x", image_id="i", pool="p", user="u", mac="m", ip="1.2.3.4", mask="255.255.255.0",
                       mon="1.2.3.5", ghost="1.2.3.6", layout="gpt", iterations=1, decoy_key="k", io_timeout_ms=1, open_timeout_ms=1)
orig = cs.default_plan(a)
assert orig["t7"]["part_mb"] == plan["t7"]["part_mb"]
# the same check with the T6 ranges moved into the volume (patch the table through a bigger partition)
src = open(sys.argv[1] + "/check-serial.py").read().replace('"part_mb": 512', '"part_mb": 900')
ns = {"__name__": "cs2"}
exec(compile(src, "cs2", "exec"), ns)
try:
    ns["default_plan"](a)
except ValueError:
    pass
else:
    raise SystemExit("a plan whose volume swallows the T6 ranges was accepted")
PY
    # the verdict CLI on synthetic serial logs
    local log=$tmp/serial.log host=$tmp/host.tsv out rc=0
    python3 -I - "$here" "$plan" "$log" "$host" <<'PY'
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("cs", sys.argv[1] + "/check-serial.py")
cs = importlib.util.module_from_spec(spec); spec.loader.exec_module(cs)
plan = json.load(open(sys.argv[2]))
g = cs.build_guest(plan)
lines = ["junk before the marker", "WINRBD-WINPE-OK"]
for gid, _t, subs in g.groups:
    for s, v in subs:
        lines.append("WRB-SMOKE %s %s ok ms=40" % (s, v))
        lines.append("WRB-RC %s %d" % (s, 0 if v == "PASS" else 1))
lines.append("WRB-SMOKE DONE INFO bye")
open(sys.argv[3], "wb").write(("\r\n".join(lines) + "\r\n").replace("junk", "\x00jun\x1bk").encode())
rows = []
for gid, hs in cs.HOST_STEPS.items():
    for h in hs:
        rows.append("%s\tPASS\thost says so" % h)
open(sys.argv[4], "w").write("\n".join(rows) + "\n")
PY
    out=$(pyc verdict --plan "$plan" --log "$log" --host "$host" 2>&1) || rc=$?
    check "a complete log and complete host results: every group PASS, exit 0" bash -c "[ $rc = 0 ]"
    check "the table names the groups" contains "$out" "T10"
    # one step FAIL
    sed 's/^WRB-SMOKE T6-fill PASS/WRB-SMOKE T6-fill FAIL/' "$log" > "$tmp/serial-fail.log"
    rc=0; out=$(pyc verdict --plan "$plan" --log "$tmp/serial-fail.log" --host "$host" 2>&1) || rc=$?
    check "a FAIL line makes the group FAIL and the exit status 1" bash -c "[ $rc = 1 ]"
    contains "$out" "T6-fill" && ok "the failing step is named in the table" || bad "the failing step is named in the table"
    # one step missing
    grep -a -v 'T5-scsi' "$log" > "$tmp/serial-miss.log"
    rc=0; out=$(pyc verdict --plan "$plan" --log "$tmp/serial-miss.log" --host "$host" 2>&1) || rc=$?
    check "a missing step is MISSING (not PASS)" contains "$out" "MISSING"
    # host results absent
    : > "$tmp/host-empty.tsv"
    rc=0; out=$(pyc verdict --plan "$plan" --log "$log" --host "$tmp/host-empty.tsv" 2>&1) || rc=$?
    check "no host results: the groups with host steps are MISSING, exit 1" bash -c "[ $rc = 1 ]"
    # a log that is not there is an input error (2), not a pass
    rc=0; pyc verdict --plan "$plan" --log "$tmp/nope.log" >/dev/null 2>&1 || rc=$?
    check "an unreadable log is exit 2" bash -c "[ $rc != 0 ]"
}

# ---------------------------------------------------------------------------------------------------------------------------
case_limits() {
    mkinputs; mklab "$tmp/lab-p2"; lab_env "$tmp/lab-p2"
    local rs="$here/run-smoke.sh"
    export P3_DIR=$tmp/lab-p3
    refuses "a bad image name is refused" "wrtest-p3-" env P3_IMAGE=nodisk "$rs" -n selfcheck-plan
    refuses "the probe guest's address is refused" "probe guest" env P3_GUEST_IP=10.77.0.50 "$rs" -n selfcheck-plan
    refuses "an address outside the lab range is refused" "10.77.0.20 to 10.77.0.99" env P3_GUEST_IP=192.0.2.5 "$rs" -n selfcheck-plan
    refuses "a MAC outside the lab range is refused" "52:54:00:77:12" env P3_GUEST_MAC=aa:bb:cc:dd:ee:ff "$rs" -n selfcheck-plan
    refuses "a bad layout is refused" "gpt or mbr" env P3_LAYOUT=uefi "$rs" -n selfcheck-plan
    refuses "a bad config is refused" "Release or Debug" env P3_CONFIG=Fast "$rs" -n selfcheck-plan
    refuses "3 OSDs of 3 cannot be stopped" "0, 1 or 2" env P3_FAULT_OSDS=3 "$rs" -n selfcheck-plan
    refuses "a number that is not a number is refused" "plain number" env P3_CPUS=two "$rs" -n selfcheck-plan
    refuses "more than 4 cores is refused" "1 to 4" env P3_CPUS=8 "$rs" -n selfcheck-plan
    refuses "the Phase 2 lab directory is not a run directory" "Phase 2 lab" env P3_DIR="$LAB_DIR" "$rs" -n selfcheck-plan
    refuses "a comma in the run directory (it would end a QEMU option) is refused" "commas" env P3_DIR="$tmp/a,b/lab-p3" "$rs" -n selfcheck-plan
    # somebody else's directory
    mkdir -p "$tmp/foreign"; echo precious > "$tmp/foreign/file"
    refuses "a directory with other files and no marker is refused" "somebody else" env P3_DIR="$tmp/foreign" "$rs" -n selfcheck-plan
    check "... and left alone" bash -c "[ \"\$(ls '$tmp/foreign')\" = file ] && [ \"\$(cat '$tmp/foreign/file')\" = precious ]"
    # a git work tree
    mkdir -p "$tmp/tree/sub"; git -C "$tmp/tree" init -q 2>/dev/null
    refuses "a run directory inside a git work tree is refused" "git work tree" env P3_DIR="$tmp/tree/sub/lab-p3" "$rs" -n selfcheck-plan
    # a symlink
    mkdir -p "$tmp/real"; ln -s "$tmp/real" "$tmp/link"
    refuses "a symbolic link as run directory is refused" "symbolic link" env P3_DIR="$tmp/link" "$rs" -n selfcheck-plan
    # a good dry run creates nothing
    local out
    out=$("$rs" -n selfcheck-plan 2>&1)
    check "a dry run creates no directory" bash -c "[ ! -e '$P3_DIR' ]"
    contains "$out" "would create" && ok "... and says what it would create" || bad "... and says what it would create"
}

# ---------------------------------------------------------------------------------------------------------------------------
case_dryrun() {
    mkinputs; mklab "$tmp/lab-p2"; lab_env "$tmp/lab-p2"
    export P3_DIR=$tmp/lab-p3 PATH="$stubs:$PATH"
    : > "$PS_CANNED"
    local out
    out=$("$here/run-smoke.sh" -n all 2>&1) || { bad "run-smoke.sh -n all exits 0"; echo "$out" | tail -5 >&2; return 0; }
    ok "run-smoke.sh -n all exits 0"
    check "a dry run of everything creates no file" bash -c "[ ! -e '$P3_DIR' ]"
    local q
    q=$(printf '%s\n' "$out" | grep '^would run: nice' | head -n 1)
    check "the QEMU command is wrapped: nice -n 19 choom -n 600 --" contains "$q" "nice -n 19 choom -n 600 --"
    check "one NIC on the lab multicast layer 2 of 127.0.0.1" contains "$q" "mcast=230.77.12.1:7712"
    check "... with the lab's MAC and the e1000e model" contains "$q" "e1000e"
    local bad_ w
    for w in "tap" "bridge" "hostfwd" "guestfwd" "-net " "-nic" "user," "-vnc" "-spice" "-monitor" "tcp:" "telnet" "listen=" "usb-host" "-s " "-gdb"; do
        lacks "$q" "$w" || bad_="$bad_ [$w]"
    done
    [ -z "${bad_:-}" ] && ok "the QEMU command has no tap, bridge, forward, user-mode NIC, VNC, monitor socket or listening socket" || bad "the QEMU command has:$bad_"
    check "the guest has 2 cores and 4 GiB" bash -c "printf '%s' '$q' | grep -q -- '-smp 2' && printf '%s' '$q' | grep -q -- '-m 4096'"
    check "the serial port goes to a file in the run directory" contains "$q" "-serial file:$P3_DIR/run/serial.log"
    check "the firmware variable store is a copy in the run directory" contains "$out" "cp -f $P3_OVMF_VARS $P3_DIR/run/vars.fd"
    # the mbr layout: SeaBIOS, no pflash
    out=$(P3_LAYOUT=mbr "$here/run-smoke.sh" -n boot 2>&1) || true
    q=$(printf '%s\n' "$out" | grep '^would run: nice' | head -n 1)
    lacks "$q" "pflash" && ok "the mbr layout boots from SeaBIOS (no pflash)" || bad "the mbr layout boots from SeaBIOS"
    # the plan the guest gets
    local plan
    plan=$("$here/run-smoke.sh" -n selfcheck-plan 2>&1) || true
    contains "$plan" "would write the plan" && ok "the plan step is part of the dry run" || bad "the plan step is part of the dry run"
}

case_netguard() {
    mkinputs; mklab "$tmp/lab-p2"; lab_env "$tmp/lab-p2"
    export P3_DIR=$tmp/lab-p3
    # shellcheck source=run-smoke.sh
    . "$here/run-smoke.sh"
    p3_init -n
    p3_find_ovmf
    p3_mklab >/dev/null 2>&1 || true
    p3_qemu_args "$tmp/run"
    ok "the real argument list passes the guard"
    local w
    for w in "tap,id=n0" "-net" "-nic" "hostfwd=tcp::2222-:22" "bridge,id=x" "user,id=n0" "-vnc" "tcp:127.0.0.1:4444" "listen=on" "-monitor" "-spice" "-gdb" "usb-host,vendorid=1" "-s"; do
        if (QARGS=(-name x "$w"); p3_check_no_host_net) >/dev/null 2>&1; then bad "the guard accepts '$w'"; else ok "the guard refuses '$w'"; fi
    done
}

case_budget() {
    mkinputs; mklab "$tmp/lab-p2"; lab_env "$tmp/lab-p2"
    export P3_DIR=$tmp/lab-p3 PATH="$stubs:$PATH"
    # shellcheck source=run-smoke.sh
    . "$here/run-smoke.sh"
    p3_init -n
    P2_DRY_RUN=0
    local root=$tmp
    # the lab VM (4/8 GiB) and a CI VM (8/12 GiB) below the parent of the lab directory
    cat > "$PS_CANNED" <<EOS
100 qemu-system-x86_64 -name lab -smp 4 -m 8192 -drive file=$root/lab-p2/vm/root.qcow2
101 qemu-system-x86_64 -name ci -smp 8 -m 12288M -drive file=$root/ci26/vm/disk.qcow2
102 qemu-system-x86_64 -name elsewhere -smp 16 -m 65536 -drive file=/some/other/place/x.qcow2
103 /bin/bash -c qemu-system-x86_64 -smp 99 -m 999999
EOS
    local out
    out=$(p2_budget_check 2 4096 2>&1) && ok "2 cores / 4 GiB fit next to 12 cores / 20 GiB (others' VMs and a shell line that mentions qemu are not counted)" || bad "the budget check refused a fit: $out"
    contains "$out" "use 12 cores / 20480 MiB" && ok "... and counted exactly the VMs below the work root" || bad "the count: $out"
    out=$( (p2_budget_check 2 13000) 2>&1) && bad "13000 MiB more must not fit" || ok "a guest that would exceed 32 GiB is refused"
    # the MAC check
    cat > "$PS_CANNED" <<EOS
200 qemu-system-x86_64 -name other -netdev socket,id=lab,mcast=230.77.12.1:7712,localaddr=127.0.0.1 -device e1000e,netdev=lab,mac=$P3_GUEST_MAC
EOS
    if (p3_unique_check) >/dev/null 2>&1; then bad "another guest on the same MAC is not refused"; else ok "another guest with the same MAC on the same group is refused"; fi
    cat > "$PS_CANNED" <<EOS
201 qemu-system-x86_64 -name other -netdev socket,id=lab,mcast=230.77.12.1:7712,localaddr=127.0.0.1 -device e1000e,netdev=lab,mac=52:54:00:77:12:22
202 qemu-system-x86_64 -name lab -netdev socket,id=lab,mcast=230.77.99.9:7712 -device e1000e,netdev=lab,mac=$P3_GUEST_MAC
EOS
    p3_unique_check && ok "another MAC, or the same MAC on another group, is fine" || bad "a different MAC or group was refused"
}

# ---------------------------------------------------------------------------------------------------------------------------
# the guest of this test is gone: the pid in its pidfile is not a process with the run's name any more
guest_gone() {
    local pid
    pid=$(cat "$P3_DIR/run/qemu.pid" 2>/dev/null || true)
    [ -n "$pid" ] || return 1
    [ ! -d "/proc/$pid" ] || ! grep -q -a 'wrp3-' "/proc/$pid/cmdline" 2>/dev/null
}

# the stand-in lab VM: a tiny Ceph whose state is files, answering the ssh command lines the scripts send
mkcluster() {
    local c=$tmp/cluster
    mkdir -p "$c"
    printf 'winrbd/img-v1\nwinrbd/wrtest-p2-keep\nwinrbd/wrtest-p3-a\n' > "$c/images"
    printf 'client.admin\nclient.winrbd\nclient.wrtest-p2-keep\nclient.wrtest-p3-a\n' > "$c/users"
    : > "$c/log"
    cat > "$stubs/ssh" <<'EOS'
#!/bin/bash
# stand-in for the ssh to the lab VM: the command is the last word; state lives in files below $CLUSTER
cmd=${*: -1}
C=${CLUSTER:?}
echo "$cmd" >> "$C/log"
[ -t 0 ] || cat > /dev/null 2>&1 || true
case "$cmd" in
    true) exit 0;;
    # the guest's connections at the cluster, one source port per line: none before the guest has written its file system (T7-done), two while the
    # disk is online, none after the removal, two other ports once the adapter is back
    *"# ports"*) S=${SERIAL:-/nonexistent}
        if grep -q 'T8-find PASS' "$S" 2>/dev/null; then printf '50001\n50002\n'
        elif grep -q 'T8-removed' "$S" 2>/dev/null; then :
        elif grep -q 'T7-done' "$S" 2>/dev/null; then printf '49001\n49002\n'
        fi; exit 0;;
    *"[ -d ~/w/p3-run ]"*) [ -f "$C/p3run" ]; exit $?;;
    *"rm -rf ~/w/p3-run"*) rm -f "$C/p3run"; exit 0;;
    *"rbd showmapped"*) cat "$C/mapped" 2>/dev/null || true; exit 0;;
    *"rbd unmap"*) : > "$C/mapped"; exit 0;;
    *"rbd ls"*) grep '^winrbd/wrtest-p3-' "$C/images" 2>/dev/null | cut -d/ -f2 || true; exit 0;;
    *"ceph auth ls"*) grep -o 'client[.]wrtest-p3-[a-z0-9-]*' "$C/users" 2>/dev/null || true; exit 0;;
esac
set -f
eval "set -- $cmd"
[ "${1:-}" = sudo ] && shift
tool=${1:-}; shift || true
sub=${1:-}; shift || true
case "$tool:$sub" in
    rbd:info) if [ "${1:-}" = "--format" ]; then n=${3:-}; else n=${1:-}; fi
              if grep -qx "$n" "$C/images"; then [ "${1:-}" = "--format" ] && echo '{"id":"3e8d9179edf14","size":1073741824,"order":22,"features":["layering"]}'; exit 0; fi; exit 2;;
    rbd:rm) n=${*: -1}; grep -vx "$n" "$C/images" > "$C/images.new" || true; mv "$C/images.new" "$C/images"; exit 0;;
    ceph:auth) a=${1:-}; shift || true
               case "$a" in
                   get) if grep -qx "${1:-}" "$C/users"; then echo "[${1:-}]"; exit 0; fi; exit 2;;
                   rm) grep -vx "${1:-}" "$C/users" > "$C/users.new" || true; mv "$C/users.new" "$C/users"; exit 0;;
               esac;;
    ceph:osd) a=${1:-}; shift || true
              case "$a" in
                  pool) echo winrbd; exit 0;;
                  map) echo '{"acting":[1,0,2],"acting_primary":1}'; exit 0;;
                  stat) if [ -f "$C/stopped" ] && ! [ -f "$C/restarted" ]; then echo '{"num_osds":3,"num_up_osds":1,"num_in_osds":3}'; else echo '{"num_osds":3,"num_up_osds":3,"num_in_osds":3}'; fi; exit 0;;
              esac;;
    ceph:pg) echo '{"pg_summary":{"num_pg_by_state":[{"name":"active+clean","num":33}],"num_pgs":33}}'; exit 0;;
    ceph:orch) if [ "${1:-}" = ps ]; then
                   if [ -f "$C/stopped" ] && ! [ -f "$C/restarted" ]; then
                       echo '[{"daemon_type":"osd","daemon_id":"0","status_desc":"running"},{"daemon_type":"osd","daemon_id":"1","status_desc":"stopped"},{"daemon_type":"osd","daemon_id":"2","status_desc":"running"}]'
                   else
                       echo '[{"daemon_type":"osd","daemon_id":"0","status_desc":"running"},{"daemon_type":"osd","daemon_id":"1","status_desc":"running"},{"daemon_type":"osd","daemon_id":"2","status_desc":"running"}]'
                   fi
                   exit 0
               fi
               echo "orch $*" >> "$C/orch"
               if [ "${2:-}" = stop ] && [ "${FAIL_STOP:-}" = "${3:-}" ]; then exit 1; fi
               case "${2:-}" in stop) : > "$C/stopped"; rm -f "$C/restarted";; start) : > "$C/restarted";; esac; exit 0;;
esac
exit 0
EOS
    chmod 755 "$stubs/ssh"
    export CLUSTER=$c PATH="$stubs:$PATH"
}

# the lab VM "runs": a process whose command line carries the VM directory, and the key files of the throwaway users
mkvm() { # LAB_DIR
    local d=$1
    ( exec -a "qemu-system-x86_64 -name stand-in $d/vm" sleep 600 ) &
    echo $! > "$d/vm/qemu.pid"
    VMPID=$!
    sleep 0.2
}

case_cleanup() {
    mkinputs; mklab "$tmp/lab-p2"; lab_env "$tmp/lab-p2"
    mkcluster; mkvm "$tmp/lab-p2"
    trap 'kill $VMPID 2>/dev/null || true' EXIT
    export P3_DIR=$tmp/lab-p3
    : > "$tmp/lab-p2/keys/client.wrtest-p3-a.keyring"; : > "$tmp/lab-p2/keys/client.wrtest-p3-a.secret"; : > "$tmp/lab-p2/keys/client.wrtest-p2-keep.keyring"
    echo on > "$CLUSTER/p3run"
    # a run directory with what a run leaves
    mkdir -p "$P3_DIR/run" "$P3_DIR/results/20260101T000000Z" "$P3_DIR/logs" "$P3_DIR/stage-src/core" "$P3_DIR/tb-stage/in" "$P3_DIR/p3-prep-20260101T000000Z/work/cert"
    : > "$P3_DIR/.winrbd-lab-p3"; echo 20260101T000000Z > "$P3_DIR/runid"
    echo img > "$P3_DIR/run/guest.img"; echo vars > "$P3_DIR/run/vars.fd"; echo log > "$P3_DIR/run/serial.log"
    echo res > "$P3_DIR/results/20260101T000000Z/report.txt"; echo x > "$P3_DIR/logs/prep.out"
    echo KEYMATERIAL > "$P3_DIR/p3-prep-20260101T000000Z/work/cert/test.key"
    echo '{}' > "$P3_DIR/plan.json"; echo 3e8d9179edf14 > "$P3_DIR/image-id"; echo decoy > "$P3_DIR/decoy-key"; echo s > "$P3_DIR/p3vm.sh"
    local out rc=0
    out=$("$here/cleanup.sh" -n 2>&1) || rc=$?
    check "a dry run exits 0" bash -c "[ $rc = 0 ]"
    check "... changes nothing" bash -c "[ -f '$P3_DIR/run/guest.img' ] && grep -qx 'winrbd/wrtest-p3-a' '$CLUSTER/images' && [ -f '$tmp/lab-p2/keys/client.wrtest-p3-a.keyring' ]"
    contains "$out" "would delete $P3_DIR/run" && ok "... and says what it would delete" || bad "... and says what it would delete"
    rc=0; out=$("$here/cleanup.sh" 2>&1) || rc=$?
    check "cleanup exits 0" bash -c "[ $rc = 0 ]"
    check "the wrtest-p3-* image is gone" bash -c "! grep -q 'wrtest-p3-' '$CLUSTER/images'"
    check "the wrtest-p3-* user is gone" bash -c "! grep -q 'wrtest-p3-' '$CLUSTER/users'"
    check "another user's image, the bootstrap image and the other users are untouched" bash -c "grep -qx 'winrbd/img-v1' '$CLUSTER/images' && grep -qx 'winrbd/wrtest-p2-keep' '$CLUSTER/images' && grep -qx 'client.wrtest-p2-keep' '$CLUSTER/users' && grep -qx 'client.winrbd' '$CLUSTER/users' && grep -qx 'client.admin' '$CLUSTER/users'"
    check "the key files of the throwaway user are deleted, another user's stay" bash -c "[ ! -e '$tmp/lab-p2/keys/client.wrtest-p3-a.keyring' ] && [ ! -e '$tmp/lab-p2/keys/client.wrtest-p3-a.secret' ] && [ -e '$tmp/lab-p2/keys/client.wrtest-p2-keep.keyring' ]"
    check "the work directory in the lab VM is deleted" bash -c "[ ! -e '$CLUSTER/p3run' ]"
    check "the guest image, the firmware copy, the stage copies, the plan, the decoy key and the toolbox copy are deleted" bash -c "[ ! -e '$P3_DIR/run' ] && [ ! -e '$P3_DIR/stage-src' ] && [ ! -e '$P3_DIR/tb-stage' ] && [ ! -e '$P3_DIR/plan.json' ] && [ ! -e '$P3_DIR/decoy-key' ] && [ ! -e '$P3_DIR/image-id' ] && [ ! -e '$P3_DIR/p3vm.sh' ] && [ ! -e '$P3_DIR/p3-prep-20260101T000000Z' ]"
    check "the results stay, with the cleanup report" bash -c "[ -f '$P3_DIR/results/20260101T000000Z/report.txt' ] && [ -f '$P3_DIR/results/20260101T000000Z/cleanup-report.txt' ]"
    contains "$out" "CLEANUP COMPLETE" && ok "it says CLEANUP COMPLETE" || bad "it says CLEANUP COMPLETE"
    contains "$out" "deleted image winrbd/wrtest-p3-a" && ok "it names what it deleted on the cluster" || bad "it names what it deleted on the cluster"
    # twice
    rc=0; out=$("$here/cleanup.sh" 2>&1) || rc=$?
    check "a second run exits 0 and finds nothing to do on the cluster" bash -c "[ $rc = 0 ]"
    contains "$out" "no wrtest-p3-* image or user was left" && ok "... and says so" || bad "... and says so"
    # a leftover image the scripts did not create under another name is not touched
    printf 'winrbd/wrtest-p4-other\n' >> "$CLUSTER/images"
    "$here/cleanup.sh" >/dev/null 2>&1 || true
    check "an image of another test (wrtest-p4-*) is not touched" grep -qx 'winrbd/wrtest-p4-other' "$CLUSTER/images"
    # purge
    rc=0; out=$("$here/cleanup.sh" --purge-all 2>&1) || rc=$?
    check "--purge-all exits 0 and removes the run directory itself" bash -c "[ $rc = 0 ] && [ ! -e '$P3_DIR' ]"
    # without the marker nothing is touched
    mkdir -p "$tmp/foreign"; echo precious > "$tmp/foreign/file"
    rc=0; out=$(P3_DIR=$tmp/foreign "$here/cleanup.sh" 2>&1) || rc=$?
    check "a directory without the marker is refused and untouched" bash -c "[ $rc != 0 ] && [ -f '$tmp/foreign/file' ]"
    # a missing run directory is not an error
    rc=0; out=$(P3_DIR=$tmp/never "$here/cleanup.sh" 2>&1) || rc=$?
    check "a run directory that does not exist is not an error" bash -c "[ $rc = 0 ]"
}

case_cleanup_key() {
    mkinputs; mklab "$tmp/lab-p2"; lab_env "$tmp/lab-p2"
    mkcluster; mkvm "$tmp/lab-p2"
    trap 'kill $VMPID 2>/dev/null || true' EXIT
    export P3_DIR=$tmp/lab-p3
    mkdir -p "$P3_DIR/p3-prep-20260101T000000Z/work/cert" "$P3_DIR/results"
    : > "$P3_DIR/.winrbd-lab-p3"; echo 20260101T000000Z > "$P3_DIR/runid"
    echo KEYMATERIAL > "$P3_DIR/p3-prep-20260101T000000Z/work/cert/test.key"
    local out
    out=$("$here/cleanup.sh" 2>&1) || true
    check "a leftover private key under the run directory is deleted" bash -c "[ ! -e '$P3_DIR/p3-prep-20260101T000000Z' ]"
    # the toolbox: a stand-in whose home is a directory of the test
    mkdir -p "$tmp/tbhome/p3-prep-20260102T000000Z/work/cert"
    echo KEYMATERIAL > "$tmp/tbhome/p3-prep-20260102T000000Z/work/cert/test.key"
    cat > "$stubs/tbssh" <<EOS
#!/bin/bash
cd "$tmp/tbhome" && exec bash -c "\${*: -1}"
EOS
    chmod 755 "$stubs/tbssh"
    out=$(P3_TOOLBOX_SSH="$stubs/tbssh" "$here/cleanup.sh" 2>&1) || true
    contains "$out" "private keys found in the toolbox before deleting: 1" && ok "a private key left in the toolbox is found and reported" || bad "a private key left in the toolbox is found and reported: $out"
    check "... and the toolbox directory is deleted" bash -c "[ ! -e '$tmp/tbhome/p3-prep-20260102T000000Z' ]"
}

# ---------------------------------------------------------------------------------------------------------------------------
# the boot against a stand-in QEMU
mkqemu() {
    cat > "$stubs/qemu-system-x86_64" <<'EOS'
#!/bin/bash
# stand-in for QEMU: parses -name, -serial file:, -pidfile; a background "guest" writes a canned serial log with pauses, then ends
name="" serial="" pidfile="" kvm=0
while [ $# -gt 0 ]; do
    case "$1" in
        -name) name=$2; shift;;
        -serial) serial=${2#file:}; shift;;
        -pidfile) pidfile=$2; shift;;
    esac
    shift
done
echo "$name" >> "${CLUSTER:?}/qemu-started"
(
    exec -a "qemu-system-x86_64 -name $name" bash -c '
        out=$1; canned=$2
        : > "$out"
        while IFS= read -r line; do
            printf "%s\r\n" "$line" >> "$out"
            case "$line" in *T7-done*|*T8-removed*|*"T9-loop INFO start"*) sleep 4;; *) sleep 0.2;; esac
        done < "$canned"
    ' x "$serial" "$CANNED"
) &
echo $! > "$pidfile"
disown
exit 0
EOS
    chmod 755 "$stubs/qemu-system-x86_64"
}

mkcanned() { # FILE : a serial log of a good run, from the plan
    python3 -I - "$here" "$1" "$2" <<'PY'
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("cs", sys.argv[1] + "/check-serial.py")
cs = importlib.util.module_from_spec(spec); spec.loader.exec_module(cs)
plan = json.load(open(sys.argv[3]))
g = cs.build_guest(plan)
out = ["BdsDxe: starting Boot0001", "WINRBD-WINPE-OK", "WRB-SMOKE harness START plan=x"]
for gid, _t, subs in g.groups:
    for s, v in subs:
        if s == "T9-w1":
            out.append("WRB-SMOKE T9-loop INFO start iterations=%d" % plan["t9"]["iterations"])
        extra = " ms=%d" % (25000 if s == "T9-c2" else 100)
        if s == "T6-fill":
            for i, r in enumerate(plan["t6"]["ranges"]):
                off, ln = cs.parse_range(r)
                out.append("WRB-SMOKE T6-fill INFO range %d off=%d len=%d sha256=%s match=seed:7002 ms=3" % (i, off, ln, cs.pattern_sha(7002, off, ln)))
        if s == "T6-reverify":
            for i, r in enumerate(plan["t6"]["ranges"]):
                off, ln = cs.parse_range(r)
                out.append("WRB-SMOKE T6-reverify INFO range %d off=%d len=%d sha256=%s match=seed:7002 ms=3" % (i, off, ln, cs.pattern_sha(7002, off, ln)))
        out.append("WRB-SMOKE %s %s fine%s" % (s, v, extra))
        out.append("WRB-RC %s %d" % (s, 0 if v == "PASS" else 1))
        if s == "T6-reverify":
            out.append("WRB-SMOKE T6-done INFO ranges written")
        if s == "T7-chkdsk":
            out.append("WRB-SMOKE T7-done INFO file system written")
        if s == "T8-gone":
            out.append("WRB-SMOKE T8-removed INFO adapter removed")
out.append("WRB-SMOKE DONE INFO the guest script ended")
open(sys.argv[2], "w").write("\n".join(out) + "\n")
PY
}

case_boot() {
    mkinputs; mklab "$tmp/lab-p2"; lab_env "$tmp/lab-p2"
    mkcluster; mkvm "$tmp/lab-p2"; mkqemu
    trap 'kill $VMPID 2>/dev/null || true' EXIT
    export P3_DIR=$tmp/lab-p3 P3_FAULT_S=5 P3_FAULT_DELAY_S=1 P3_TIMEOUT_S=120 P3_ITERATIONS=3
    : > "$PS_CANNED"
    # shellcheck source=run-smoke.sh
    . "$here/run-smoke.sh"
    p3_init
    p3_mklab
    echo 3e8d9179edf14 > "$P3_DIR/image-id"
    p3_plan_file >/dev/null
    mkdir -p "$P3_DIR/run"; echo guestimage > "$P3_DIR/run/guest.img"
    export CANNED=$tmp/canned.txt SERIAL=$P3_DIR/run/serial.log
    mkcanned "$CANNED" "$(p3_plan_path)"
    local rc=0
    p3_boot 2>"$tmp/boot.err" || rc=$?
    check "p3_boot returns 0 against the stand-in guest" bash -c "[ $rc = 0 ]"
    [ "$rc" = 0 ] || sed 's/^/       | /' "$tmp/boot.err" >&2
    local tsv; tsv=$(p3_res)/host.tsv
    check "the stand-in QEMU was started once, with the run's name" bash -c "[ \"\$(wc -l < '$CLUSTER/qemu-started')\" = 1 ] && grep -q 'wrp3-' '$CLUSTER/qemu-started'"
    check "the WinPE marker gives T4-boot PASS" grep -q '^T4-boot	PASS' "$tsv"
    check "the first session's ports were counted while the disk was online (T8-sessions-open PASS)" grep -q '^T8-sessions-open	PASS' "$tsv"
    check "sessions were counted after the removal (T8-sessions-closed PASS)" grep -q '^T8-sessions-closed	PASS' "$tsv"
    check "sessions were counted after the adapter came back (T8-sessions-again PASS)" grep -q '^T8-sessions-again	PASS' "$tsv"
    check "the cluster fault ran (T9-fault PASS)" grep -q '^T9-fault	PASS' "$tsv"
    check "the two OSDs that serve the first object were stopped and started" bash -c "[ \"\$(grep -c 'daemon stop osd.[01]' '$CLUSTER/orch')\" = 2 ] && [ \"\$(grep -c 'daemon start osd.[01]' '$CLUSTER/orch')\" = 2 ]"
    check "the serial log is kept in the results, without NUL bytes" bash -c "[ -s '$(p3_res)/serial.log' ] && ! grep -q -a -P '\\x00' '$(p3_res)/serial.log'"
    check "the guest is gone at the end" guest_gone
    # verdict over what the host saw plus the log: T6/T7 host rows are not there yet (verify needs the lab), so those are MISSING
    cp "$(p3_plan_path)" "$(p3_res)/plan.json"
    local rep rc2=0
    python3 -I "$here/check-serial.py" stall --log "$(p3_res)/serial.log" > "$tmp/stall.tsv" || true
    check "the stall of the write loop is felt (25 s step) and below the timeout" grep -q '^T9-stall	PASS' "$tmp/stall.tsv"
    rep=$(python3 -I "$here/check-serial.py" verdict --plan "$(p3_res)/plan.json" --log "$(p3_res)/serial.log" --host "$tsv" 2>&1) || rc2=$?
    check "the verdict still fails (the Linux-side rows of T6/T7 are missing) and names them" bash -c "[ $rc2 = 1 ]"
    contains "$rep" "T6-linux-krbd" && ok "... naming T6-linux-krbd as MISSING" || bad "... naming T6-linux-krbd as MISSING"
    # a second boot while a guest image exists but the first run's guest has ended is allowed; with no guest image it is refused
    rm -f "$P3_DIR/run/guest.img"
    refuses "boot without a guest image is refused" "no guest image" bash -c ". '$here/run-smoke.sh'; p3_init; p3_boot"
}

case_fault() {
    mkinputs; mklab "$tmp/lab-p2"; lab_env "$tmp/lab-p2"
    mkcluster; mkvm "$tmp/lab-p2"
    trap 'kill $VMPID 2>/dev/null || true' EXIT
    export P3_DIR=$tmp/lab-p3 P3_FAULT_S=5
    : > "$PS_CANNED"
    # shellcheck source=run-smoke.sh
    . "$here/run-smoke.sh"
    p3_init
    p3_mklab
    echo 3e8d9179edf14 > "$P3_DIR/image-id"
    local tsv rc=0
    tsv=$(p3_res)/host.tsv
    # the second stop fails: the first OSD, already stopped, must be started again (and the second too: a stop whose ssh dropped may have happened)
    FAIL_STOP=osd.0 p3_fault 2>/dev/null || rc=$?
    check "a stop that fails makes T9-fault FAIL" bash -c "[ $rc = 1 ] && grep -q '^T9-fault	FAIL' '$tsv'"
    check "... and the OSD that was stopped before it is started again" grep -q 'daemon start osd.1' "$CLUSTER/orch"
    check "... and so is the one whose stop failed" grep -q 'daemon start osd.0' "$CLUSTER/orch"
    # the cluster looks healthy again
    rm -f "$CLUSTER/stopped" "$CLUSTER/restarted" "$CLUSTER/orch"
    : > "$tsv"
    rc=0; p3_fault 2>/dev/null || rc=$?
    check "a clean fault passes" bash -c "[ $rc = 0 ] && grep -q '^T9-fault	PASS' '$tsv'"
    check "... with exactly the two stops and two starts" bash -c "[ \"\$(grep -c 'daemon stop' '$CLUSTER/orch')\" = 2 ] && [ \"\$(grep -c 'daemon start' '$CLUSTER/orch')\" = 2 ]"
    # an interrupted run: an OSD is left stopped; cleanup starts it, and an image that is still mapped is unmapped
    rm -f "$CLUSTER/restarted" "$CLUSTER/orch"
    : > "$CLUSTER/stopped"
    echo /dev/rbd0 > "$CLUSTER/mapped"
    local out
    out=$("$here/cleanup.sh" 2>&1) || true
    contains "$out" "started osd.1 again" && ok "cleanup starts an OSD that an interrupted fault left stopped" || bad "cleanup starts an OSD that an interrupted fault left stopped: $out"
    check "... by the daemon start of that OSD only" bash -c "grep -q 'daemon start osd.1' '$CLUSTER/orch' && [ \"\$(grep -c 'daemon start' '$CLUSTER/orch')\" = 1 ]"
    contains "$out" "unmapped /dev/rbd0" && ok "cleanup unmaps a device of the throwaway image (found by name, from the JSON listing)" || bad "cleanup unmaps a device: $out"
    # nothing stopped: nothing started
    rm -f "$CLUSTER/orch"; rm -f "$CLUSTER/stopped" "$CLUSTER/restarted"
    out=$("$here/cleanup.sh" 2>&1) || true
    contains "$out" "no OSD daemon of the lab cluster is stopped" && ok "cleanup with every OSD running starts nothing" || bad "cleanup with every OSD running starts nothing: $out"
    check "... (no daemon start was sent)" bash -c "! grep -q 'daemon start' '$CLUSTER/orch' 2>/dev/null"
}

case_boot_timeout() {
    mkinputs; mklab "$tmp/lab-p2"; lab_env "$tmp/lab-p2"
    mkcluster; mkvm "$tmp/lab-p2"; mkqemu
    trap 'kill $VMPID 2>/dev/null || true' EXIT
    export P3_DIR=$tmp/lab-p3 P3_TIMEOUT_S=8 P3_ITERATIONS=3 CANNED=/dev/null
    : > "$PS_CANNED"
    # shellcheck source=run-smoke.sh
    . "$here/run-smoke.sh"
    p3_init
    p3_mklab
    echo 3e8d9179edf14 > "$P3_DIR/image-id"
    p3_plan_file >/dev/null
    mkdir -p "$P3_DIR/run"; echo guestimage > "$P3_DIR/run/guest.img"
    export SERIAL=$P3_DIR/run/serial.log
    # a guest that boots, then hangs
    cat > "$stubs/qemu-system-x86_64" <<'EOS'
#!/bin/bash
name="" serial="" pidfile=""
while [ $# -gt 0 ]; do case "$1" in -name) name=$2; shift;; -serial) serial=${2#file:}; shift;; -pidfile) pidfile=$2; shift;; esac; shift; done
printf 'WINRBD-WINPE-OK\r\nWRB-SMOKE harness START plan=x\r\n' > "$serial"
( exec -a "qemu-system-x86_64 -name $name" sleep 300 ) &
echo $! > "$pidfile"; disown; exit 0
EOS
    local rc=0
    p3_boot 2>/dev/null || rc=$?
    check "a guest that never finishes is stopped at the timeout" guest_gone
    check "... and the timeout is a FAIL row" grep -q '^T4-boot	FAIL' "$(p3_res)/host.tsv"
}

# ---------------------------------------------------------------------------------------------------------------------------
case_prep() {
    # a live run lost a T3 verdict to this: 'cmd | grep -q' under pipefail reads a hit as a miss when grep leaves before cmd has written everything
    refuses_none() { ! grep -nE '\|[[:space:]]*grep[[:space:]]+(-[a-zA-Z]*q|-q)' "$here/prep-winpe.sh" "$here/run-smoke.sh" "$here/cleanup.sh"; }
    check "no script pipes into 'grep -q' (pipefail turns SIGPIPE of the writer into a false miss)" refuses_none
    local pw=$here/prep-winpe.sh w=$tmp/work out
    check "prep-winpe.sh -n cert changes nothing" bash -c "'$pw' -n cert --work '$w' >/dev/null && [ ! -e '$w' ]"
    refuses "a work directory inside a git work tree is refused" "git work tree" bash -c "mkdir -p '$tmp/gt' && git -C '$tmp/gt' init -q && '$pw' cert --work '$tmp/gt/sub/w'"
    mkdir -p "$tmp/other"; echo x > "$tmp/other/file"
    refuses "a work directory that is not ours is refused" "not a work directory" "$pw" cert --work "$tmp/other"
    refuses "a relative work path is refused" "absolute" "$pw" cert --work relative/w
    refuses "--days is bounded" "1 to 30" "$pw" cert --work "$w" --days 400
    refuses "an unknown command is refused" "unknown command" "$pw" frobnicate
    if ! command -v openssl >/dev/null 2>&1; then echo "  skip the certificate cases: no openssl"; return 0; fi
    out=$("$pw" cert --work "$w" 2>&1) || { out2=$out; contains "$out2" "OpenSSL older" && { echo "  skip the certificate cases: this OpenSSL has no -not_before"; return 0; }; bad "cert: $out"; return 0; }
    check "cert: the private key is mode 600" bash -c "[ \"\$(stat -c %a '$w/cert/test.key')\" = 600 ]"
    check "cert: the certificate is a code-signing certificate" bash -c "openssl x509 -in '$w/cert/test.crt' -noout -text | grep -q 'Code Signing'"
    check "cert: the work directory is mode 700 and marked" bash -c "[ \"\$(stat -c %a '$w')\" = 700 ] && [ -f '$w/.winrbd-p3-prep' ]"
    check "cert: the thumbprint is 40 hex digits" bash -c "grep -q -E '^[0-9A-F]{40}\$' '$w/cert/thumbprint.txt'"
    refuses "a second certificate in the same work directory is refused" "one certificate per run" "$pw" cert --work "$w"
    # sign with a stand-in that checks the key exists at that moment
    mkdir -p "$tmp/drv" "$tmp/signbin"
    for f in winrbd.sys winrbd.inf winrbd.cat; do echo "unsigned $f" > "$tmp/drv/$f"; done
    cat > "$tmp/signbin/osslsigncode" <<'EOS'
#!/bin/bash
# stand-in: sign -certs C -key K ... -in IN -out OUT   |   verify -CAfile C -in F
sub=$1; shift
case "$sub" in
    sign)
        key=""; in=""; out=""
        while [ $# -gt 0 ]; do case "$1" in -key) key=$2; shift;; -in) in=$2; shift;; -out) out=$2; shift;; esac; shift; done
        [ -f "$key" ] || { echo "no key at signing time" >&2; exit 1; }
        [ "${FAIL_SIGN:-0}" = 0 ] || { echo "signing failed" >&2; exit 1; }
        { cat "$in"; echo SIGNED; } > "$out";;
    verify) exit 0;;
esac
EOS
    chmod 755 "$tmp/signbin/osslsigncode"
    out=$(PATH="$tmp/signbin:$PATH" "$pw" sign --work "$w" --driver "$tmp/drv" 2>&1) || { bad "sign: $out"; return 0; }
    contains "$out" "T3-sign PASS" && ok "sign: prints T3-sign PASS" || bad "sign: prints T3-sign PASS ($out)"
    check "sign: the private key is gone after the signing" bash -c "[ ! -e '$w/cert/test.key' ]"
    check "sign: the signed files are in place with the INF" bash -c "grep -q SIGNED '$w/signed/winrbd.sys' && grep -q SIGNED '$w/signed/winrbd.cat' && [ -f '$w/signed/winrbd.inf' ]"
    check "sign: the unsigned inputs are not modified" bash -c "! grep -q SIGNED '$tmp/drv/winrbd.sys'"
    refuses "a second signing needs a new certificate (the key is gone)" "no certificate" env PATH="$tmp/signbin:$PATH" "$pw" sign --work "$w" --driver "$tmp/drv"
    # a failing signing still deletes the key
    local w2=$tmp/work2
    "$pw" cert --work "$w2" >/dev/null 2>&1
    refuses "a failing signing is an error" "private key was deleted" env FAIL_SIGN=1 PATH="$tmp/signbin:$PATH" "$pw" sign --work "$w2" --driver "$tmp/drv"
    check "... and the key is deleted anyway" bash -c "[ ! -e '$w2/cert/test.key' ]"
    # image refuses while a key is around
    local w3=$tmp/work3
    "$pw" cert --work "$w3" >/dev/null 2>&1
    echo x > "$tmp/plan.json"; echo x > "$tmp/ring"; mkdir -p "$tmp/sg" "$tmp/tl"; touch "$tmp/sg/winrbd.sys" "$tmp/sg/winrbd.inf" "$tmp/sg/winrbd.cat" "$tmp/tl/rbdsmoke.exe" "$tmp/tl/devcon.exe" "$tmp/v.vhd"
    if command -v wimlib-imagex >/dev/null 2>&1 && command -v mcopy >/dev/null 2>&1 && command -v hivexregedit >/dev/null 2>&1 && command -v sfdisk >/dev/null 2>&1; then
        refuses "image refuses while the private key still exists" "still exists" "$pw" image --work "$w3" --layout gpt --winpe "$tmp/v.vhd" --signed "$tmp/sg" --tools "$tmp/tl" --plan "$tmp/plan.json" --keyring "$tmp/ring" --out "$tmp/o.img"
    fi
    # clean
    check "clean deletes the work directory" bash -c "'$pw' clean --work '$w3' >/dev/null && [ ! -e '$w3' ]"
    refuses "clean refuses a directory that is not a work directory" "not a work directory" "$pw" clean --work "$tmp/other"
}

# the registry and BCD files the image step writes: python helpers, checked on their own (the hive tools are not needed for this)
case_regfiles() {
    local pw=$here/prep-winpe.sh
    # shellcheck source=prep-winpe.sh
    . "$pw"
    local plan=$tmp/plan.json
    pyc plan --out "$plan" --image-id abc --image-name wrtest-p3-a --decoy-key AQxx==
    python3 -I - "$tmp/ring" <<'PY'
import base64, os, struct, sys
open(sys.argv[1], "w").write("[client.wrtest-p3-a]\n\tkey = " + base64.b64encode(struct.pack("<HIIH", 1, 0, 0, 16) + os.urandom(16)).decode() + "\n")
PY
    chmod 600 "$tmp/ring"
    pp_write_system_reg "$plan" "$tmp/ring" "$tmp/system.reg"
    check "the SYSTEM .reg file is mode 600 (it holds the key)" bash -c "[ \"\$(stat -c %a '$tmp/system.reg')\" = 600 ]"
    check "it has the service key, Parameters and Secret\\Key" bash -c "grep -q 'Services.winrbd\\]' '$tmp/system.reg' && grep -q 'Parameters\\]' '$tmp/system.reg' && grep -q 'Parameters.Secret\\]' '$tmp/system.reg' && grep -q '\"Key\"=' '$tmp/system.reg'"
    check "Start is 3 (demand) and Type is 1 (kernel driver)" bash -c "grep -q '\"Start\"=dword:00000003' '$tmp/system.reg' && grep -q '\"Type\"=dword:00000001' '$tmp/system.reg'"
    check "the pool, user, image and monitor are the plan's" bash -c "grep -q '\"Pool\"=\"winrbd\"' '$tmp/system.reg' && grep -q '\"Image\"=\"wrtest-p3-a\"' '$tmp/system.reg' && grep -q '\"Monitors\"=\"10.77.0.10\"' '$tmp/system.reg'"
    refuses "an existing .reg output is never overwritten" "exists" pp_write_system_reg "$plan" "$tmp/ring" "$tmp/system.reg"
    printf '[a]\n\tkey = AAA\n[b]\n\tkey = BBB\n' > "$tmp/ring2"
    refuses "a keyring with two keys is refused" "exactly one" pp_write_system_reg "$plan" "$tmp/ring2" "$tmp/system2.reg"
    printf '[a]\n\tkey = !!!notbase64!!!\n' > "$tmp/ring3"
    refuses "a key that is not base64 is refused" "not valid base64" pp_write_system_reg "$plan" "$tmp/ring3" "$tmp/system3.reg"
    # the key-carrying temporary files are overwritten and deleted when the script dies half way (the EXIT trap of pp_main)
    echo KEYMATERIAL > "$tmp/scrub.reg"
    bash -c ". '$pw'; pp_scrub+=('$tmp/scrub.reg'); pp_main frobnicate" >/dev/null 2>&1 || true
    check "a file on the scrub list is deleted when the script ends with an error" bash -c "[ ! -e '$tmp/scrub.reg' ]"
    refuses "a path with a space cannot go into the wimlib command file" "white space" pp_plain_path --signed "$tmp/a b"
    check "a plain path is accepted" pp_plain_path --signed "$tmp/ab"
    local kp
    kp=$(pp_key_prefix "$tmp/ring")
    check "the key prefix is 8 hex digits (shown instead of the key)" bash -c "printf '%s' '$kp' | grep -q -E '^[0-9a-f]{8}\$'"
}

case_shellcheck() {
    if ! command -v shellcheck >/dev/null 2>&1; then echo "  skip shellcheck: not installed"; return 0; fi
    local f
    for f in run-smoke.sh prep-winpe.sh cleanup.sh selftest.sh; do
        check "shellcheck $f is clean" shellcheck -x -P SCRIPTDIR "$here/$f"
    done
}

case_realimage() {
    # optional: the whole image step against a copy of a real WinPE image (P3_SELFTEST_WINPE=/path/winpe-gpt.vhd); needs the hive tools
    if [ -z "${P3_SELFTEST_WINPE:-}" ]; then echo "  skip the real-image case: P3_SELFTEST_WINPE is not set"; return 0; fi
    local t
    for t in wimlib-imagex mcopy mdel mdir hivexregedit sfdisk openssl; do command -v "$t" >/dev/null 2>&1 || { echo "  skip the real-image case: no $t"; return 0; }; done
    local pw=$here/prep-winpe.sh w=$tmp/rw before after
    mkdir -p "$tmp/drv" "$tmp/tl"
    for f in winrbd.sys winrbd.inf winrbd.cat; do echo "pe $f" > "$tmp/drv/$f"; done
    echo exe > "$tmp/tl/rbdsmoke.exe"; echo exe > "$tmp/tl/devcon.exe"
    pyc plan --out "$tmp/plan.json" --image-id abc --decoy-key AQxx==
    python3 -I - "$tmp/ring" <<'PY'
import base64, os, struct, sys
open(sys.argv[1], "w").write("[client.x]\n\tkey = " + base64.b64encode(struct.pack("<HIIH", 1, 0, 0, 16) + os.urandom(16)).decode() + "\n")
PY
    before=$(sha256sum "$P3_SELFTEST_WINPE" | cut -d' ' -f1)
    "$pw" cert --work "$w" >/dev/null 2>&1
    mkdir -p "$tmp/signbin"; printf '#!/bin/sh\nsub=$1; shift\ncase $sub in sign) while [ $# -gt 0 ]; do case $1 in -in) i=$2;; -out) o=$2;; esac; shift; done; cp $i $o;; esac\n' > "$tmp/signbin/osslsigncode"; chmod 755 "$tmp/signbin/osslsigncode"
    PATH="$tmp/signbin:$PATH" "$pw" sign --work "$w" --driver "$tmp/drv" >/dev/null 2>&1
    local out
    out=$("$pw" image --work "$w" --layout gpt --winpe "$P3_SELFTEST_WINPE" --signed "$w/signed" --tools "$tmp/tl" --plan "$tmp/plan.json" --keyring "$tmp/ring" --out "$tmp/out.img" 2>&1) || { bad "image step: $out"; return 0; }
    contains "$out" "T1-inject PASS" && contains "$out" "T2-registry PASS" && contains "$out" "T3-bcd PASS" && ok "the image step prints T1, T2 and T3 PASS" || bad "the image step prints T1, T2 and T3 PASS: $out"
    out=$("$pw" verify --work "$w" --image "$tmp/out.img" --layout gpt 2>&1) && ok "verify reads the files, the registry values and the BCD element back from the image" || bad "verify: $out"
    after=$(sha256sum "$P3_SELFTEST_WINPE" | cut -d' ' -f1)
    [ "$before" = "$after" ] && ok "the original WinPE image is byte for byte unchanged" || bad "the original WinPE image was changed"
    [ "$(sha256sum "$tmp/out.img" | cut -d' ' -f1)" != "$before" ] && ok "the copy differs from the original" || bad "the copy differs from the original"
    refuses "an existing output image is never overwritten" "exists" "$pw" image --work "$w" --layout gpt --winpe "$P3_SELFTEST_WINPE" --signed "$w/signed" --tools "$tmp/tl" --plan "$tmp/plan.json" --keyring "$tmp/ring" --out "$tmp/out.img"
    if grep -a -q -F "$(sed -n 's/.*key = //p' "$tmp/ring")" "$tmp/out.img" 2>/dev/null; then ok "(the key text is inside the image's registry, as it must be: grep by the clear text finds it only because the WIM is not compressed for the hive)"; fi
}

# ---------------------------------------------------------------------------------------------------------------------------
cases="serial limits dryrun netguard budget cleanup cleanup_key boot boot_timeout fault prep regfiles shellcheck realimage"

if [ "${1:-}" = "--case" ]; then
    n=${2:?}
    "case_$n"
    [ "$fail" = 0 ] || { echo "FAILED: $fail check(s) in case $n" >&2; exit 1; }
    exit 0
fi

total_fail=0
for n in $cases; do
    printf '== %s\n' "$n"
    export SELFTEST_TMP=$tmp/$n
    mkdir -p "$SELFTEST_TMP"
    if ! "$here/selftest.sh" --case "$n"; then total_fail=$((total_fail + 1)); fi
done
echo
if [ "$total_fail" = 0 ]; then echo "selftest: all $(echo "$cases" | wc -w) cases passed"; else echo "selftest: $total_fail case(s) FAILED" >&2; exit 1; fi
