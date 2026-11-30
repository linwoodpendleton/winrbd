#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Phase 3 WinPE smoke test, steps T1 to T3 (design docs/design/windows-driver.md 14.2): put the driver, the configuration, the test tools
# and a test script into a COPY of the owner's WinPE image, and switch test signing on in the copy's BCD. Everything runs on Linux, as
# the user, with no root, inside a throwaway work directory (WORK). The WinPE image is never changed in place, nothing is mounted, and the
# Windows host that builds the driver is not involved (it never sees a certificate or a key).
#
#   prep-winpe.sh [-n] check
#       is every tool here? (wimlib-imagex, mtools, hivex, osslsigncode, openssl, sfdisk, python3)
#   prep-winpe.sh [-n] cert --work WORK [--days N]
#       a throwaway self-signed code-signing certificate for THIS run: WORK/cert/test.key (mode 600) and test.crt
#   prep-winpe.sh [-n] sign --work WORK --driver DIR
#       sign DIR/winrbd.sys and DIR/winrbd.cat (osslsigncode, SHA-256, no timestamp) into WORK/signed/ together with winrbd.inf, check the
#       signatures, then DELETE THE PRIVATE KEY (shred, then rm). One signing per certificate: another build needs another run.
#   prep-winpe.sh [-n] image --work WORK --layout gpt|mbr --winpe VHD --signed DIR --tools DIR --plan PLAN.json --keyring FILE
#                            [--bcd testsigning|nointegrity|both] --out IMAGE
#       T1: copy VHD to IMAGE, add the signed driver package (X:\Windows\System32\winrbd\), rbdsmoke.exe, devcon.exe, the generated
#           winrbd-smoke.cmd, and a startnet.cmd that keeps the original lines and then calls it, to the copy's boot.wim;
#       T2: merge the service key, Parameters and Parameters\Secret\Key into the SYSTEM hive inside the WIM; the test certificate goes
#           into the SOFTWARE hive's Root and TrustedPublisher stores (a driver package with a catalog is checked against them);
#       T3: set the test-signing element (0x16000049; with --bcd nointegrity 0x16000048, DisableIntegrityChecks) in the loader objects of
#           the copy's BCD stores (EFI\Microsoft\Boot\BCD and boot\BCD).
#       Prints one line per check, "T1-inject PASS ...", "T2-registry PASS ...", "T3-bcd PASS ..."; the key is never printed (its SHA-256 prefix is).
#   prep-winpe.sh [-n] verify --work WORK --image IMAGE --layout gpt|mbr
#       read the three results back from IMAGE (the file list of the WIM, the registry values, the BCD element).
#   prep-winpe.sh [-n] clean --work WORK
#       delete WORK (only when it carries the marker file this script writes).
#
#   -n, --dry-run   print what would be run, change nothing
#
# Where it runs: it needs the tools above, which a plain build machine does not have; on the shared Linux build machine they live in the
# throwaway Ubuntu VM (harness/lab/p3/README.md), and run-smoke.sh copies this script and its inputs there and the result back.
# The cephx keyring (a file) is read by Python and goes only into the .reg file (mode 600) that is merged and then deleted; no step prints it.
# Never commit what this writes: WinPE and the key are not ours to publish (the scripts refuse a WORK inside a git work tree).
set -euo pipefail

pp_here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
pp_dry=0
pp_marker=.winrbd-p3-prep

pp_die()  { echo "error: $*" >&2; exit 1; }
pp_info() { echo "[p3-prep] $*" >&2; }

act() { # run a command, or only print it in dry-run mode
    if [ "$pp_dry" = 1 ]; then
        printf 'would run:'
        printf ' %q' "$@"
        printf '\n'
        return 0
    fi
    "$@"
}

pp_need() { # TOOL... (a missing tool is only a warning in a dry run)
    local t
    for t in "$@"; do
        if ! command -v "$t" >/dev/null 2>&1; then
            if [ "$pp_dry" = 1 ]; then pp_info "warning: missing tool $t (a real run would stop here)"; else pp_die "missing tool: $t"; fi
        fi
    done
}

pp_sha256() { sha256sum "$1" | awk '{print $1}'; }

# the files that hold the cephx key while the image is built (the .reg file, the registry hives it was merged into): overwritten and deleted
# when the script ends in ANY way, also when a step died half way (the normal path deletes them itself; this is for the failures)
pp_scrub=()
pp_scrub_run() {
    local f
    for f in "${pp_scrub[@]+"${pp_scrub[@]}"}"; do pp_shred "$f" || true; done
}

# a path that goes into a wimlib command file: no white space, quotes or backslashes (the file is split on them)
pp_plain_path() { # NAME VALUE
    case "$2" in
        *[[:space:]]*|*'"'*|*"'"*|*\\*) pp_die "$1 '$2' must not contain white space, quotes or backslashes";;
        *) ;;
    esac
}

# WORK is a directory of its own: absolute, never inside a git work tree, never a bare top-level directory.
pp_check_work() { # WORK
    local w=$1 top anc
    case "$w" in /*) ;; *) pp_die "--work must be an absolute path (got '$w')";; esac
    [ "$(printf '%s' "$w" | tr -cd '/' | wc -c)" -ge 2 ] || pp_die "--work '$w' is too shallow"
    case "$w" in *' '*|*'*'*|*'?'*|*"'"*) pp_die "--work must not contain spaces, quotes or glob characters";; esac
    anc=$(dirname "$w")
    while [ ! -d "$anc" ] && [ "$anc" != / ]; do anc=$(dirname "$anc"); done   # the nearest directory that exists
    if top=$(git -C "$anc" rev-parse --show-toplevel 2>/dev/null); then
        pp_die "$w is inside the git work tree $top: WinPE files, the key and the certificate must never be committed; use a directory outside the repository"
    fi
    if [ -e "$w" ] && [ ! -f "$w/$pp_marker" ]; then
        if [ -n "$(find "$w" -mindepth 1 -maxdepth 1 2>/dev/null | head -n 1)" ]; then
            pp_die "$w exists, is not empty and is not a work directory of this script (no $pp_marker): refusing to use it"
        fi
    fi
}

pp_init_work() { # WORK
    pp_check_work "$1"
    if [ "$pp_dry" = 1 ]; then echo "would create $1 (mode 700) with the marker $pp_marker"; return 0; fi
    # shellcheck disable=SC2174  # -m applies to the deepest directory on purpose
    mkdir -p -m 700 "$1"
    : > "$1/$pp_marker"
    chmod 700 "$1"
}

pp_to_bytes() { # N[KMG] -> bytes
    local s=$1 n m=1
    [[ "$s" =~ ^([0-9]{1,12})([KMG]?)$ ]] || pp_die "bad size '$s'"
    n=$((10#${BASH_REMATCH[1]}))
    case "${BASH_REMATCH[2]}" in K) m=1024;; M) m=1048576;; G) m=1073741824;; *) ;; esac
    printf '%s' "$((n * m))"
}

# ---------------------------------------------------------------------------------------------------------------------------
# cert and sign
# ---------------------------------------------------------------------------------------------------------------------------
pp_cert() {
    local work="" days=7
    while [ $# -gt 0 ]; do
        case "$1" in
            --work) work=${2:?--work needs a value}; shift 2;;
            --days) days=${2:?--days needs a value}; shift 2;;
            *) pp_die "cert: unknown option $1";;
        esac
    done
    [ -n "$work" ] || pp_die "cert: --work is required"
    [[ "$days" =~ ^[0-9]+$ ]] && [ "$days" -ge 1 ] && [ "$days" -le 30 ] || pp_die "--days must be 1 to 30 (a throwaway certificate)"
    pp_need openssl
    pp_init_work "$work"
    if [ "$pp_dry" = 1 ]; then echo "would create $work/cert/test.key (mode 600) and test.crt: openssl req -x509 -newkey rsa:3072 -sha256 -days $days, code signing only"; return 0; fi
    [ ! -e "$work/cert/test.crt" ] || pp_die "$work/cert/test.crt exists: one certificate per run (run: clean)"
    ( umask 077; mkdir -p "$work/cert" )
    local nb na cn
    # the guest's clock is not ours (WinPE reads the RTC as local time, west of Greenwich that is hours behind): start the validity a day
    # early so that "not yet valid" cannot be the reason a lab driver does not load
    nb=$(date -u -d '1 day ago' +%Y%m%d%H%M%SZ 2>/dev/null || date -u -v-1d +%Y%m%d%H%M%SZ)
    na=$(date -u -d "$days days" +%Y%m%d%H%M%SZ 2>/dev/null || date -u -v+"${days}"d +%Y%m%d%H%M%SZ)
    cn="winrbd lab throwaway $(date -u +%Y%m%dT%H%M%SZ)"
    ( umask 077
      openssl req -x509 -newkey rsa:3072 -sha256 -nodes -subj "/CN=$cn" \
          -not_before "$nb" -not_after "$na" \
          -addext 'basicConstraints=critical,CA:FALSE' -addext 'keyUsage=critical,digitalSignature' \
          -addext 'extendedKeyUsage=codeSigning' \
          -keyout "$work/cert/test.key" -out "$work/cert/test.crt" 2>/dev/null ) \
        || pp_die "openssl could not create the certificate (an OpenSSL older than 3.4 has no -not_before: set the dates another way)"
    chmod 600 "$work/cert/test.key"
    chmod 644 "$work/cert/test.crt"
    openssl x509 -in "$work/cert/test.crt" -noout -fingerprint -sha1 | sed 's/^.*=//; s/://g' > "$work/cert/thumbprint.txt"
    pp_info "certificate created: thumbprint $(cat "$work/cert/thumbprint.txt"), valid $nb to $na; the private key is $work/cert/test.key (mode 600)"
}

pp_shred() { # FILE: overwrite, then remove (best effort on a journaling file system; the key was throwaway anyway)
    local f=$1
    [ -e "$f" ] || return 0
    if command -v shred >/dev/null 2>&1; then shred -u -n 1 "$f" 2>/dev/null || rm -f "$f"; else rm -f "$f"; fi
    [ ! -e "$f" ]
}

pp_sign() {
    local work="" drv=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --work) work=${2:?--work needs a value}; shift 2;;
            --driver) drv=${2:?--driver needs a value}; shift 2;;
            *) pp_die "sign: unknown option $1";;
        esac
    done
    [ -n "$work" ] && [ -n "$drv" ] || pp_die "sign: --work and --driver are required"
    pp_need osslsigncode
    pp_check_work "$work"
    local f
    for f in winrbd.sys winrbd.inf winrbd.cat; do
        [ "$pp_dry" = 1 ] || [ -f "$drv/$f" ] || pp_die "sign: $drv/$f is missing"
    done
    if [ "$pp_dry" = 1 ]; then
        echo "would sign $drv/winrbd.sys and winrbd.cat into $work/signed/, verify them, and delete $work/cert/test.key"
        return 0
    fi
    [ -f "$work/cert/test.key" ] && [ -f "$work/cert/test.crt" ] || pp_die "sign: no certificate in $work/cert (run: cert); the key is deleted after one signing"
    ( umask 077; mkdir -p "$work/signed" )
    cp -f "$drv/winrbd.inf" "$work/signed/winrbd.inf"
    for f in winrbd.sys winrbd.cat; do
        osslsigncode sign -h sha256 -n "winrbd lab test" -certs "$work/cert/test.crt" -key "$work/cert/test.key" \
            -in "$drv/$f" -out "$work/signed/$f" >"$work/signed/$f.sign.log" 2>&1 \
            || { tail -5 "$work/signed/$f.sign.log" >&2; pp_shred "$work/cert/test.key" || true; pp_die "osslsigncode could not sign $f (the private key was deleted)"; }
    done
    # the key is of no use any more: delete it before anything else can go wrong
    pp_shred "$work/cert/test.key" || pp_die "could not delete $work/cert/test.key"
    for f in winrbd.sys winrbd.cat; do
        osslsigncode verify -CAfile "$work/cert/test.crt" -in "$work/signed/$f" >"$work/signed/$f.verify.log" 2>&1 \
            || { tail -8 "$work/signed/$f.verify.log" >&2; pp_die "the signature of $f does not verify against the throwaway certificate"; }
    done
    echo "T3-sign PASS winrbd.sys and winrbd.cat signed with thumbprint $(cat "$work/cert/thumbprint.txt"), signatures verified, private key deleted"
}

# ---------------------------------------------------------------------------------------------------------------------------
# the image
# ---------------------------------------------------------------------------------------------------------------------------
# "START" (sectors, 512 bytes) of the boot partition: GPT: the EFI system partition; MBR: the active partition
pp_boot_part_start() { # IMAGE LAYOUT
    local img=$1 layout=$2 line
    case "$layout" in
        gpt) line=$(sfdisk -d "$img" 2>/dev/null | grep -i -m 1 'type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B' || true);;
        mbr) line=$(sfdisk -d "$img" 2>/dev/null | grep -m 1 'bootable' || true);;
        *) pp_die "bad layout $layout";;
    esac
    [ -n "$line" ] || pp_die "no boot partition found in $img for layout $layout"
    printf '%s' "$line" | sed -n 's/.*start= *\([0-9][0-9]*\),.*/\1/p'
}

# mtools wrappers: ::PATH inside the partition at START
mt() { MTOOLS_SKIP_CHECK=1 "$@"; }

pp_py_reg() { # python3 helper that writes a .reg file; the script text is on stdin of this function
    python3 -I - "$@"
}

# the SYSTEM-hive .reg for the data disk: the service key, Parameters from the plan, and the Secret key. Reads the keyring itself and never prints it.
pp_write_system_reg() { # PLAN KEYRING OUT
    pp_py_reg "$1" "$2" "$3" <<'PY'
import base64, binascii, json, os, re, sys
plan = json.load(open(sys.argv[1]))
text = open(sys.argv[2]).read()
m = re.findall(r'^\s*key\s*=\s*(\S+)\s*$', text, re.M)
if len(m) != 1:
    sys.exit("the keyring must hold exactly one 'key = ...' line (found %d)" % len(m))
key = m[0]
try:
    raw = base64.b64decode(key, validate=True)
except (binascii.Error, ValueError):
    sys.exit("the key in the keyring is not valid base64")
if len(raw) < 28:
    sys.exit("the key in the keyring is too short for a cephx key")
def sz(s):
    if '"' in s or "\\" in s or "\n" in s:
        sys.exit("a value with a quote, backslash or newline cannot go into a .reg file: %r" % s[:20])
    return '"%s"' % s
def exp(s):
    b = (s + "\0").encode("utf-16-le")
    return "hex(2):" + ",".join("%02x" % x for x in b)
def dw(n):
    return "dword:%08x" % n
img, net, par = plan["image"], plan["net"], plan["params"]
out = ["Windows Registry Editor Version 5.00", ""]
base = r"[\ControlSet001\Services\winrbd"
out += [base + "]",
        '"Type"=' + dw(1), '"Start"=' + dw(3), '"ErrorControl"=' + dw(1),
        '"ImagePath"=' + exp(r"system32\drivers\winrbd.sys"), '"Group"=' + sz("SCSI Miniport"), '"DisplayName"=' + sz("winrbd RBD Virtual Adapter"), ""]
out += [base + r"\Parameters]",
        '"Monitors"=' + sz(net["mon"]), '"User"=' + sz(img["user"]), '"Pool"=' + sz(img["pool"]), '"Image"=' + sz(img["name"]),
        '"IoTimeoutMs"=' + dw(par["io_timeout_ms"]), '"OpenTimeoutMs"=' + dw(par["open_timeout_ms"]), ""]
out += [base + r"\Parameters\Secret]", '"Key"=' + sz(key), ""]
fd = os.open(sys.argv[3], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as f:
    f.write("\n".join(out) + "\n")
PY
}

# the SOFTWARE-hive .reg for the test certificate: Root and TrustedPublisher stores (a Blob is a list of properties; property 0x20 is the DER)
pp_write_cert_reg() { # CRT OUT
    pp_py_reg "$1" "$2" <<'PY'
import hashlib, struct, subprocess, sys
der = subprocess.run(["openssl", "x509", "-in", sys.argv[1], "-outform", "DER"], check=True, capture_output=True).stdout
thumb = hashlib.sha1(der).hexdigest().upper()
blob = struct.pack("<III", 0x20, 1, len(der)) + der
hx = ",".join("%02x" % b for b in blob)
lines = ["Windows Registry Editor Version 5.00", ""]
for store in ("ROOT", "TrustedPublisher"):
    # hivexregedit does not create missing parents: list each level (TrustedPublisher is not in a WinPE hive)
    lines += [r"[\Microsoft\SystemCertificates\%s]" % store, "", r"[\Microsoft\SystemCertificates\%s\Certificates]" % store, "",
              r"[\Microsoft\SystemCertificates\%s\Certificates\%s]" % (store, thumb), '"Blob"=hex(3):' + hx, ""]
open(sys.argv[2], "w").write("\n".join(lines) + "\n")
print(thumb)
PY
}

# the BCD .reg: set the element on every loader object (an object with a winload path); prints the object ids it touched
pp_write_bcd_reg() { # BCDFILE MODE OUT
    local dump
    dump=$(mktemp "${TMPDIR:-/tmp}/p3bcd.XXXXXX")
    hivexregedit --export --unsafe-printable-strings "$1" '\Objects' > "$dump"
    local rc=0
    pp_py_reg "$dump" "$2" "$3" <<'PY' || rc=$?
import re, sys
dump, mode, out = sys.argv[1:4]
text = open(dump, errors="replace").read()
objs = {}
cur = None
for line in text.splitlines():
    m = re.match(r"\[\\Objects\\(\{[0-9a-fA-F-]+\})\\Elements\\([0-9a-fA-F]{8})\]", line)
    if m:
        cur = (m.group(1), m.group(2).lower())
        objs.setdefault(cur[0], {})[cur[1]] = ""
        continue
    m = re.match(r'"Element"=(.*)$', line)
    if m and cur:
        objs[cur[0]][cur[1]] = m.group(1)
loaders = [o for o, el in objs.items() if "winload" in el.get("12000002", "").lower()]
if not loaders:
    sys.exit("no loader object (an element 12000002 naming winload) in this BCD")
elements = {"testsigning": ["16000049"], "nointegrity": ["16000048"], "both": ["16000049", "16000048"]}[mode]
lines = ["Windows Registry Editor Version 5.00", ""]
for o in sorted(loaders):
    for e in elements:
        lines += [r"[\Objects\%s\Elements\%s]" % (o, e), '"Element"=hex(3):01', ""]
open(out, "w").write("\n".join(lines) + "\n")
print(" ".join(sorted(loaders)))
PY
    rm -f "$dump"
    return "$rc"
}

pp_image() {
    local work="" layout="" winpe="" signed="" tools="" plan="" keyring="" bcd=testsigning out=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --work) work=${2:?}; shift 2;;
            --layout) layout=${2:?}; shift 2;;
            --winpe) winpe=${2:?}; shift 2;;
            --signed) signed=${2:?}; shift 2;;
            --tools) tools=${2:?}; shift 2;;
            --plan) plan=${2:?}; shift 2;;
            --keyring) keyring=${2:?}; shift 2;;
            --bcd) bcd=${2:?}; shift 2;;
            --out) out=${2:?}; shift 2;;
            *) pp_die "image: unknown option $1";;
        esac
    done
    [ -n "$work" ] && [ -n "$layout" ] && [ -n "$winpe" ] && [ -n "$signed" ] && [ -n "$tools" ] && [ -n "$plan" ] && [ -n "$keyring" ] && [ -n "$out" ] \
        || pp_die "image: --work --layout --winpe --signed --tools --plan --keyring --out are all required"
    case "$layout" in gpt|mbr) ;; *) pp_die "--layout must be gpt or mbr";; esac
    case "$bcd" in testsigning|nointegrity|both) ;; *) pp_die "--bcd must be testsigning, nointegrity or both";; esac
    pp_plain_path --signed "$signed"; pp_plain_path --tools "$tools"
    pp_need wimlib-imagex mcopy mdel mdir hivexregedit sfdisk python3 openssl sha256sum
    pp_check_work "$work"
    if [ "$pp_dry" = 1 ]; then
        cat <<EOF
would: copy $winpe to $out (never in place), find the boot partition ($layout), copy sources/boot.wim out with mcopy,
       wimlib-imagex extract startnet.cmd and the SYSTEM and SOFTWARE hives, hivexregedit --merge the service key + Parameters + Secret\\Key
       and the test certificate (Root, TrustedPublisher), generate winrbd-smoke.cmd from $plan,
       wimlib-imagex update boot.wim: add winrbd.sys/.inf/.cat (signed), rbdsmoke.exe, devcon.exe, the smoke script, startnet.cmd, the hives
       (and delete their .LOG1/.LOG2), put boot.wim back with mdel + mcopy, set the BCD element ($bcd) in the BCD stores of the ESP.
EOF
        return 0
    fi
    [ -f "$winpe" ] || pp_die "the WinPE image $winpe is not a file"
    [ ! -e "$out" ] || pp_die "$out exists: an existing output is never overwritten"
    [ -f "$plan" ] && [ -f "$keyring" ] || pp_die "the plan or the keyring is missing"
    local f
    for f in "$signed/winrbd.sys" "$signed/winrbd.inf" "$signed/winrbd.cat" "$tools/rbdsmoke.exe" "$tools/devcon.exe" "$work/cert/test.crt"; do
        [ -f "$f" ] || pp_die "missing input: $f"
    done
    # the throwaway private key must already be gone: a signed package and a key side by side would defeat the point of deleting it
    [ ! -e "$work/cert/test.key" ] || pp_die "$work/cert/test.key still exists: sign first (it deletes the key)"
    pp_init_work "$work"
    local w="$work/image" tmp
    rm -rf "${w:?}"; ( umask 077; mkdir -p "$w/x" )
    tmp=$w

    # --- T1 part 1: the copy and the boot partition
    pp_info "copying the WinPE image (the original is not touched)"
    cp --sparse=always -- "$winpe" "$out"
    chmod 600 "$out"
    local start off
    start=$(pp_boot_part_start "$out" "$layout")
    [[ "$start" =~ ^[0-9]+$ ]] || pp_die "cannot read the start of the boot partition"
    off=$((start * 512))
    local P="$out@@$off"
    mt mdir -i "$P" ::sources >/dev/null 2>&1 || pp_die "the boot partition of $out at sector $start has no sources directory (layout $layout)"
    mt mcopy -n -i "$P" ::sources/boot.wim "$tmp/boot.wim"
    local wimsha0
    wimsha0=$(pp_sha256 "$tmp/boot.wim")
    pp_info "boot.wim: $(stat -c %s "$tmp/boot.wim") bytes, sha256 ${wimsha0:0:16}..."
    wimlib-imagex info "$tmp/boot.wim" 1 >/dev/null 2>&1 || pp_die "boot.wim is not a readable WIM"

    # --- pieces from the WIM
    wimlib-imagex extract "$tmp/boot.wim" 1 /Windows/System32/startnet.cmd /Windows/System32/config/SYSTEM /Windows/System32/config/SOFTWARE \
        --dest-dir="$tmp/x" --no-acls >/dev/null 2>&1 || pp_die "could not extract startnet.cmd and the hives from boot.wim image 1"

    # --- the guest script, and a startnet.cmd that keeps the original lines
    python3 -I "$pp_here/check-serial.py" gen-guest --plan "$plan" --out "$tmp/winrbd-smoke.cmd"
    {
        tr -d '\r' < "$tmp/x/startnet.cmd"
        printf '%s\n' 'rem ---- winrbd Phase 3 smoke test (a throwaway guest only)'
        printf '%s\n' 'call X:\Windows\System32\winrbd-smoke.cmd'
    } | sed 's/$/\r/' > "$tmp/startnet.cmd"

    # --- T2: registry
    local sysreg certreg thumb
    sysreg=$tmp/system.reg; certreg=$tmp/cert.reg
    pp_scrub+=("$sysreg" "$tmp/x/SYSTEM" "$tmp/x/SOFTWARE")
    pp_write_system_reg "$plan" "$keyring" "$sysreg" || pp_die "could not build the registry file (the keyring?)"
    hivexregedit --merge "$tmp/x/SYSTEM" "$sysreg" || pp_die "hivexregedit could not merge the service key into the SYSTEM hive"
    thumb=$(pp_write_cert_reg "$work/cert/test.crt" "$certreg")
    hivexregedit --merge "$tmp/x/SOFTWARE" "$certreg" || pp_die "hivexregedit could not merge the certificate into the SOFTWARE hive"
    shred -u "$sysreg" 2>/dev/null || rm -f "$sysreg"

    # --- T1 part 2: update the WIM
    local cmds=$tmp/update.txt
    {
        echo "add $signed/winrbd.sys /Windows/System32/winrbd/winrbd.sys"
        echo "add $signed/winrbd.inf /Windows/System32/winrbd/winrbd.inf"
        echo "add $signed/winrbd.cat /Windows/System32/winrbd/winrbd.cat"
        echo "add $tools/rbdsmoke.exe /Windows/System32/rbdsmoke.exe"
        echo "add $tools/devcon.exe /Windows/System32/devcon.exe"
        echo "add $tmp/winrbd-smoke.cmd /Windows/System32/winrbd-smoke.cmd"
        echo "add $tmp/startnet.cmd /Windows/System32/startnet.cmd"
        echo "add $tmp/x/SYSTEM /Windows/System32/config/SYSTEM"
        echo "add $tmp/x/SOFTWARE /Windows/System32/config/SOFTWARE"
    } > "$cmds"
    # the hives' transaction logs would be replayed over our changes if they carry newer data: drop them (Windows makes new ones)
    local lg
    for lg in SYSTEM.LOG1 SYSTEM.LOG2 SOFTWARE.LOG1 SOFTWARE.LOG2; do
        if wimlib-imagex dir "$tmp/boot.wim" 1 --path="/Windows/System32/config/$lg" >/dev/null 2>&1; then
            echo "delete /Windows/System32/config/$lg" >> "$cmds"
        fi
    done
    pp_info "updating boot.wim (rebuild: a few minutes at nice 19)"
    wimlib-imagex update "$tmp/boot.wim" 1 --rebuild < "$cmds" >"$tmp/update.log" 2>&1 \
        || { tail -5 "$tmp/update.log" >&2; pp_die "wimlib-imagex update failed"; }
    wimlib-imagex verify "$tmp/boot.wim" >/dev/null 2>&1 || pp_die "the updated boot.wim does not verify"

    # --- put it back
    mt mdel -i "$P" ::sources/boot.wim
    mt mcopy -i "$P" "$tmp/boot.wim" ::sources/boot.wim || pp_die "could not write boot.wim back into the image (is the partition big enough?)"
    mt mcopy -n -i "$P" ::sources/boot.wim "$tmp/back.wim"
    [ "$(pp_sha256 "$tmp/back.wim")" = "$(pp_sha256 "$tmp/boot.wim")" ] || pp_die "the boot.wim read back from the image differs from the one written"
    rm -f "$tmp/back.wim"

    # --- T3: BCD
    local n=0 stores="" touched rel
    for rel in EFI/Microsoft/Boot/BCD boot/BCD; do
        if mt mcopy -n -i "$P" "::$rel" "$tmp/BCD.$n" 2>/dev/null; then
            touched=$(pp_write_bcd_reg "$tmp/BCD.$n" "$bcd" "$tmp/bcd.$n.reg") || pp_die "BCD $rel: no loader object"
            hivexregedit --merge "$tmp/BCD.$n" "$tmp/bcd.$n.reg" || pp_die "hivexregedit could not merge into BCD $rel"
            mt mcopy -o -i "$P" "$tmp/BCD.$n" "::$rel"
            stores="$stores $rel($touched)"
            n=$((n + 1))
        fi
    done
    [ "$n" -ge 1 ] || pp_die "no BCD store found in the image (EFI/Microsoft/Boot/BCD, boot/BCD)"

    local sz
    sz=$(stat -c %s "$tmp/boot.wim")
    echo "T1-inject PASS winrbd.sys/.inf/.cat (signed), rbdsmoke.exe, devcon.exe, winrbd-smoke.cmd, startnet.cmd in boot.wim ($sz bytes, sha256 $(pp_sha256 "$tmp/boot.wim" | cut -c1-16))"
    echo "T2-registry PASS service key winrbd + Parameters + Secret\\Key (sha256 of the key text starts $(pp_key_prefix "$keyring")), certificate $thumb in Root and TrustedPublisher"
    echo "T3-bcd PASS element $bcd set in:$stores"
    rm -rf "${tmp:?}/x" "$tmp"/BCD.* "$tmp"/*.reg "$tmp"/boot.wim
}

# first 8 hex digits of SHA-256 of the key text: lets two runs be told apart without showing the key
pp_key_prefix() { # KEYRING
    python3 -I - "$1" <<'PY'
import hashlib, re, sys
m = re.findall(r'^\s*key\s*=\s*(\S+)\s*$', open(sys.argv[1]).read(), re.M)
print(hashlib.sha256(m[0].encode()).hexdigest()[:8] if len(m) == 1 else "?")
PY
}

pp_verify() {
    local work="" image="" layout=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --work) work=${2:?}; shift 2;;
            --image) image=${2:?}; shift 2;;
            --layout) layout=${2:?}; shift 2;;
            *) pp_die "verify: unknown option $1";;
        esac
    done
    [ -n "$work" ] && [ -n "$image" ] && [ -n "$layout" ] || pp_die "verify: --work --image --layout are required"
    pp_need wimlib-imagex mcopy hivexregedit sfdisk
    pp_check_work "$work"
    if [ "$pp_dry" = 1 ]; then echo "would read the file list, the registry values and the BCD element back from $image"; return 0; fi
    local start off P v="$work/verify" bad=0 f
    start=$(pp_boot_part_start "$image" "$layout"); off=$((start * 512)); P="$image@@$off"
    rm -rf "${v:?}"; ( umask 077; mkdir -p "$v" )
    mt mcopy -n -i "$P" ::sources/boot.wim "$v/boot.wim"
    for f in winrbd/winrbd.sys winrbd/winrbd.inf winrbd/winrbd.cat rbdsmoke.exe devcon.exe winrbd-smoke.cmd; do
        if wimlib-imagex dir "$v/boot.wim" 1 --path="/Windows/System32/$f" >/dev/null 2>&1; then :; else echo "T1-inject FAIL verify /Windows/System32/$f is not in boot.wim"; bad=1; fi
    done
    wimlib-imagex extract "$v/boot.wim" 1 /Windows/System32/config/SYSTEM --dest-dir="$v" --no-acls >/dev/null 2>&1
    local vals
    vals=$(hivexregedit --export "$v/SYSTEM" '\ControlSet001\Services\winrbd\Parameters' 2>/dev/null | grep -c '^"\(Monitors\|User\|Pool\|Image\)"=' || true)
    [ "$vals" = 4 ] || { echo "T2-registry FAIL verify Parameters holds $vals of the 4 values"; bad=1; }
    local kl
    kl=$(hivexregedit --export "$v/SYSTEM" '\ControlSet001\Services\winrbd\Parameters\Secret' 2>/dev/null | grep -c '^"Key"=' || true)
    [ "$kl" = 1 ] || { echo "T2-registry FAIL verify Secret\\Key is missing"; bad=1; }
    local rel found=0 nel
    for rel in EFI/Microsoft/Boot/BCD boot/BCD; do
        if mt mcopy -n -i "$P" "::$rel" "$v/BCD" 2>/dev/null; then
            found=$((found + 1))
            # a count, not 'grep -q' in a pipe: grep -q stops at the first match, the exporter then dies of SIGPIPE and pipefail turns a hit into a miss
            nel=$(hivexregedit --export "$v/BCD" '\Objects' | grep -c '\\Elements\\1600004[89]\]' || true)
            if [ "${nel:-0}" -lt 1 ]; then echo "T3-bcd FAIL verify no test-signing element in $rel"; bad=1; fi
        fi
    done
    [ "$found" -ge 1 ] || { echo "T3-bcd FAIL verify no BCD store"; bad=1; }
    rm -rf "${v:?}"
    [ "$bad" = 0 ] && echo "T1-inject PASS verify: the files, the registry values and the BCD element read back from the image"
    return "$bad"
}

pp_clean() {
    local work=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --work) work=${2:?}; shift 2;;
            *) pp_die "clean: unknown option $1";;
        esac
    done
    [ -n "$work" ] || pp_die "clean: --work is required"
    [ -d "$work" ] || { echo "nothing to clean: $work does not exist"; return 0; }
    [ -f "$work/$pp_marker" ] || pp_die "$work has no $pp_marker: not a work directory of this script, not deleting it"
    if [ "$pp_dry" = 1 ]; then echo "would delete $work (private key first, if it is still there)"; return 0; fi
    pp_shred "$work/cert/test.key" || true
    rm -rf "${work:?}"
    echo "deleted $work"
}

pp_check() {
    pp_need openssl osslsigncode wimlib-imagex mcopy mdel mdir hivexregedit hivexsh sfdisk python3 sha256sum
    echo "all tools present"
}

pp_main() {
    local args=() a
    for a in "$@"; do
        case "$a" in -n|--dry-run) pp_dry=1;; *) args+=("$a");; esac
    done
    set -- "${args[@]+"${args[@]}"}"
    trap pp_scrub_run EXIT
    [ $# -ge 1 ] || { sed -n '4,35p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2; }
    local cmd=$1; shift
    case "$cmd" in
        check) pp_check;;
        cert) pp_cert "$@";;
        sign) pp_sign "$@";;
        image) pp_image "$@";;
        verify) pp_verify "$@";;
        clean) pp_clean "$@";;
        -h|--help|help) sed -n '4,35p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//';;
        *) pp_die "unknown command '$cmd' (check, cert, sign, image, verify, clean)";;
    esac
}

# sourced (the self-test) defines functions only; executed, it runs
if [ "${BASH_SOURCE[0]}" = "$0" ]; then pp_main "$@"; fi
