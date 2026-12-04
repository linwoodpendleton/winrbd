#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Phase 3 WinPE smoke test of the winrbd data-disk driver (design docs/design/windows-driver.md 14.2, steps T0 to T10).
# Runs on the shared Linux build machine, as the user, with no root. The driver is loaded ONLY in a throwaway QEMU guest (a copy of the
# owner's WinPE image, test signing set in the copy's BCD); never on the build host, never on a physical machine.
#
#   run-smoke.sh [-n] preflight   every precondition: tools, KVM, the lab cluster, the budget, the inputs, the toolbox
#   run-smoke.sh [-n] t0          T0: throwaway cephx user and image, a known pattern written from Linux through the core (wr-rbd)
#   run-smoke.sh [-n] prep        T1-T3: certificate, signing, the WinPE copy (prep-winpe.sh, in the toolbox)
#   run-smoke.sh [-n] boot        T4-T10: boot the copy under QEMU, read COM1, drive the cluster fault of T9, count the sessions
#   run-smoke.sh [-n] verify      read the image back on Linux (the core, rbd export, krbd, NTFS) and compare with what Windows printed
#   run-smoke.sh [-n] report      the per-step table (check-serial.py verdict)
#   run-smoke.sh [-n] cleanup     delete everything the run made and print what was deleted (cleanup.sh)
#   run-smoke.sh [-n] all         preflight, t0, prep, boot, verify, report, cleanup (cleanup runs also after a failure)
#   run-smoke.sh [-n] selfcheck-plan   print the plan the guest would get
#
# Inputs (environment; every one has a default or is checked by preflight):
#   LAB_DIR            the Phase 2 lab cluster directory (harness/lab/p2/cluster); the cluster must be running
#   P3_DIR             this run's directory (default: next to LAB_DIR, lab-p3); marked by .winrbd-lab-p3; one that exists, is not
#                      empty and has no marker is refused
#   P3_ARTIFACTS       the build outputs fetched from the Windows build host: Release/winrbd/{winrbd.sys,winrbd.inf,winrbd.cat},
#                      Debug/winrbd/..., tools/rbdsmoke-Release.exe, tools/rbdsmoke-Debug.exe, tools/devcon.exe (README.md)
#   P3_CONFIG          Release (default) or Debug: which build of the driver goes into the guest
#   P3_WINPE_DIR       the owner's WinPE images (winpe-gpt.vhd, winpe-mbr.vhd), read only; copies only are ever changed
#   P3_LAYOUT          gpt (OVMF, default) or mbr (SeaBIOS)
#   P3_TOOLBOX_SSH     the ssh command of the throwaway VM that has wimlib, mtools, hivex and osslsigncode (empty: the tools
#                      are on this machine's PATH)
#   P3_IMAGE (wrtest-p3-a)  P3_SIZE (1G)  P3_FEATURES (layering)  P3_GUEST_IP (10.77.0.21)  P3_GUEST_MAC (52:54:00:77:12:21)  P3_CPUS (2)  P3_MEM_MB (4096)
#   P3_TIMEOUT_S (5400)  P3_ITERATIONS (40)  P3_SSH_CONNECT_S (60)  P3_FAULT_OSDS (2: OSDs stopped in T9; 0 skips the fault)  P3_FAULT_S (20)
#
# Rules it enforces (shared machine): everything below one directory; every process it starts runs as `nice -n 19 choom -n 600 --`;
# the QEMU budget of the whole workflow (24 cores, 32 GiB, every QEMU below the parent of LAB_DIR counted) is checked before the guest
# starts; MemAvailable stays >= 64 GiB; user-mode networking is not even used: the guest has ONE NIC, on the lab's QEMU multicast layer 2
# (127.0.0.1), and nothing else; no bridge, tap, forward, listening socket or host change; only cephx users, images and files named
# wrtest-p3-* are created and deleted; the throwaway private key is deleted right after the one signing.
#
#   -n, --dry-run   print what would be run, change nothing (the selftest uses it)
#
# When sourced, this file defines functions only (cleanup.sh and selftest.sh use them).
set -euo pipefail

p3_here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../p2/cluster/up.sh
. "$p3_here/../p2/cluster/up.sh"

p3_marker=.winrbd-lab-p3

# ----------------------------------------------------------------------------------------------------------------------------
# settings
# ----------------------------------------------------------------------------------------------------------------------------
p3_defaults() {
    : "${P3_CONFIG:=Release}"
    : "${P3_LAYOUT:=gpt}"
    : "${P3_IMAGE:=wrtest-p3-a}"
    : "${P3_SIZE:=1G}"
    : "${P3_FEATURES:=layering}"     # the core opens an image for writing only with the layering feature (design core 25: writer profile P1)
    : "${P3_GUEST_IP:=10.77.0.21}"
    : "${P3_GUEST_MAC:=52:54:00:77:12:21}"
    : "${P3_CPUS:=2}"
    : "${P3_MEM_MB:=4096}"
    : "${P3_TIMEOUT_S:=5400}"
    : "${P3_ITERATIONS:=40}"
    : "${P3_FAULT_OSDS:=2}"
    : "${P3_FAULT_S:=20}"
    : "${P3_FAULT_DELAY_S:=15}"
    : "${P3_BCD:=testsigning}"
    : "${P3_TOOLBOX_SSH:=}"
    : "${P3_KEEP:=0}"
    : "${P3_SSH_CONNECT_S:=60}"
    : "${P3_ARTIFACTS:=}"
    : "${P3_WINPE_DIR:=}"
    P3_MON_ADDR=${LAB_PRIV_CIDR%/*}      # the monitor of the Phase 2 lab cluster, on the lab layer 2
}

p3_validate() {
    local v
    for v in P3_CPUS P3_MEM_MB P3_TIMEOUT_S P3_ITERATIONS P3_FAULT_OSDS P3_FAULT_S P3_FAULT_DELAY_S P3_SSH_CONNECT_S; do
        [[ "${!v}" =~ ^[0-9]+$ ]] || die "$v must be a plain number (got '${!v}')"
    done
    [ "$P3_CPUS" -ge 1 ] && [ "$P3_CPUS" -le 4 ] || die "P3_CPUS must be 1 to 4"
    [ "$P3_MEM_MB" -ge 2048 ] && [ "$P3_MEM_MB" -le 8192 ] || die "P3_MEM_MB must be 2048 to 8192"
    [ "$P3_ITERATIONS" -ge 1 ] && [ "$P3_ITERATIONS" -le 500 ] || die "P3_ITERATIONS must be 1 to 500"
    [ "$P3_FAULT_OSDS" -le 2 ] || die "P3_FAULT_OSDS must be 0, 1 or 2 (a 3-OSD cluster with min_size 2)"
    [ "$P3_FAULT_S" -ge 5 ] && [ "$P3_FAULT_S" -le 60 ] || die "P3_FAULT_S must be 5 to 60 (the request timeout of the driver is 90 s in this run)"
    case "$P3_CONFIG" in Release|Debug) ;; *) die "P3_CONFIG must be Release or Debug";; esac
    case "$P3_LAYOUT" in gpt|mbr) ;; *) die "P3_LAYOUT must be gpt or mbr";; esac
    case "$P3_BCD" in testsigning|nointegrity|both) ;; *) die "P3_BCD must be testsigning, nointegrity or both";; esac
    [[ "$P3_IMAGE" =~ ^wrtest-p3-[a-z0-9][a-z0-9-]{0,30}$ ]] || die "P3_IMAGE must look like wrtest-p3-NAME (the lab only lets wrtest-* names be created and deleted)"
    [[ "$P3_SIZE" =~ ^[0-9]+[MG]$ ]] || die "P3_SIZE must look like 1G or 512M"
    [[ "$P3_FEATURES" =~ ^[a-z0-9,-]+$ ]] || die "P3_FEATURES must be a comma separated list of rbd feature names"
    [[ "$P3_GUEST_IP" =~ ^10\.77\.0\.([2-9][0-9])$ ]] || die "P3_GUEST_IP must be 10.77.0.20 to 10.77.0.99 (the lab's guest range; .50 is the probe guest)"
    [ "$P3_GUEST_IP" != "10.77.0.50" ] || die "10.77.0.50 is the probe guest's address"
    [[ "$P3_GUEST_MAC" =~ ^52:54:00:77:12:[0-9a-fA-F]{2}$ ]] || die "P3_GUEST_MAC must be 52:54:00:77:12:XX (the lab's MAC range)"
}

# size in bytes of 512M / 1G
p3_bytes() {
    local s=$1 n m
    n=${s%[MG]}
    case "$s" in *G) m=1073741824;; *) m=1048576;; esac
    printf '%s' "$((n * m))"
}

# P3_DIR: absolute, outside every git work tree, marked; somebody else's files are never touched
p3_lab() {
    P3_DIR=${P3_DIR:-$(dirname "$LAB_DIR")/lab-p3}
    case "$P3_DIR" in /*) ;; *) die "P3_DIR must be an absolute path (got '$P3_DIR')";; esac
    [ "$(printf '%s' "$P3_DIR" | tr -cd '/' | wc -c)" -ge 3 ] || die "P3_DIR '$P3_DIR' is too shallow; use a dedicated directory"
    # a comma would end the value of a QEMU option (-drive file=...), and the path is put into such options
    case "$P3_DIR" in *' '*|*'*'*|*'?'*|*,*) die "P3_DIR must not contain spaces, commas or glob characters";; esac
    [ "$P3_DIR" != "$LAB_DIR" ] || die "P3_DIR must not be the Phase 2 lab directory"
    local top anc
    anc=$(dirname "$P3_DIR")
    while [ ! -d "$anc" ] && [ "$anc" != / ]; do anc=$(dirname "$anc"); done   # the nearest directory that exists
    if top=$(git -C "$anc" rev-parse --show-toplevel 2>/dev/null); then
        die "$P3_DIR is inside the git work tree $top: the run holds WinPE copies, a cephx key and a certificate, which must never be committed"
    fi
    if [ -e "$P3_DIR" ] && [ ! -f "$P3_DIR/$p3_marker" ]; then
        if [ -d "$P3_DIR" ] && [ -z "$(find "$P3_DIR" -mindepth 1 -maxdepth 1 2>/dev/null | head -n 1)" ]; then
            :   # an empty directory is ours to mark
        else
            die "$P3_DIR exists, has no marker file ($p3_marker) and is not empty: somebody else's files; refusing to use it (set P3_DIR to a new or empty directory)"
        fi
    fi
    if [ -L "$P3_DIR" ]; then die "$P3_DIR is a symbolic link: refusing"; fi
    if [ -d "$P3_DIR" ] && [ ! -O "$P3_DIR" ]; then die "$P3_DIR is owned by another user: refusing"; fi
}

p3_mklab() {
    p3_lab
    if p2_dry; then echo "would create $P3_DIR (mode 700) with the marker $p3_marker"; return 0; fi
    # shellcheck disable=SC2174  # -m applies to the deepest directory on purpose
    mkdir -p -m 700 "$P3_DIR"
    : > "$P3_DIR/$p3_marker"
    # shellcheck disable=SC2174
    mkdir -p -m 700 "$P3_DIR/results" "$P3_DIR/logs"
    if [ ! -s "$P3_DIR/runid" ]; then date -u +%Y%m%dT%H%M%SZ > "$P3_DIR/runid"; fi
}

p3_runid() { if [ -s "$P3_DIR/runid" ]; then cat "$P3_DIR/runid"; else echo DRYRUN; fi; }
p3_run() { printf '%s' "$P3_DIR/run"; }        # the guest's own directory: disk copy, firmware variables, serial log, QMP socket
p3_res() { printf '%s' "$P3_DIR/results/$(p3_runid)"; }  # what is kept: logs, serial log, report, screenshots

# a result of the host side: STEP <TAB> PASS|FAIL|SKIP <TAB> detail (check-serial.py verdict merges them with what COM1 said)
p3_row() { # STEP VERDICT DETAIL
    local line
    line=$(printf '%s\t%s\t%s' "$1" "$2" "$3")
    echo "[p3] $1 $2 $3" >&2
    if p2_dry; then return 0; fi
    mkdir -p "$(p3_res)"
    printf '%s\n' "$line" >> "$(p3_res)/host.tsv"
}

p3_py() { python3 -I "$p3_here/check-serial.py" "$@"; }

# ----------------------------------------------------------------------------------------------------------------------------
# the lab VM (Ceph, wr-rbd, krbd) and the toolbox VM (wimlib, mtools, hivex, osslsigncode)
# ----------------------------------------------------------------------------------------------------------------------------
# the work directory inside the lab VM: the remote shell expands $HOME (single quotes on purpose)
# shellcheck disable=SC2016
p3_vmw='$HOME/w/p3-run'

# put a local file into the lab VM (mode 700): the script runs from a file, never from the ssh pipe
p3_vm_put() { # LOCAL REMOTE
    if p2_dry; then echo "would copy $1 to the lab VM as $2"; return 0; fi
    "${P2_SSH[@]}" "cat > $2 && chmod 700 $2" < "$1"
}

p3_vm_tar() { # SRC_DIR REMOTE_DIR FILE...   (tar of files below SRC_DIR into REMOTE_DIR in the lab VM)
    local src=$1 dst=$2
    shift 2
    if p2_dry; then echo "would copy $* from $src into the lab VM, $dst"; return 0; fi
    tar -C "$src" -cf - "$@" | "${P2_SSH[@]}" "rm -rf $dst && mkdir -p $dst && tar -xf - -C $dst"
}

# the script that runs INSIDE the lab VM: writes, reads and hashes ranges with the core (wr-rbd), rbd export and krbd. Prints one line of JSON per query.
p3_vm_script() {
    cat <<'VMSCRIPT'
#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# runs inside the Phase 2 lab VM, as the lab user, under ~/w/p3-run (its own directory, deleted at the end)
set -euo pipefail
W=$HOME/w/p3-run
MON=${P3_MON:-10.77.0.10:3300}
POOL=${P3_POOL:-winrbd}
PY="python3 -I $W/check-serial.py"
cmd=$1; shift
WR="$W/build/wr-rbd --mon $MON --pool $POOL"

ranges() { $PY ranges --plan "$W/plan.json" --group "$1"; }       # seed TAB off TAB len
range_args() { local g=$1 out="" s o l; while IFS=$'\t' read -r s o l; do out="$out --range $o:$l"; done < <(ranges "$g"); printf '%s' "$out"; }

case "$cmd" in
build)     # detached: the lab VM is slow on a loaded machine, and a dropped ssh connection must not kill the build
    cd "$W"
    rm -f build.rc
    nohup bash -c 'cd "$HOME/w/p3-run" && cmake -S harness -B build -DCMAKE_BUILD_TYPE=Release >build-cfg.log 2>&1 && nice -n 19 cmake --build build --target wr-rbd -j3 >build.log 2>&1; echo $? > build.rc' >/dev/null 2>&1 </dev/null &
    echo started
    ;;
build-state)
    if [ -f "$W/build.rc" ]; then
        if [ "$(cat "$W/build.rc")" = 0 ] && [ -x "$W/build/wr-rbd" ]; then echo built; else echo failed; tail -5 "$W/build.log" >&2 || true; fi
    else
        echo running
    fi
    ;;
keyring)   # the throwaway user's own key, into a file in the work directory (mode 600); never printed
    IMG=$1
    ( umask 077; sudo ceph auth get "client.$IMG" > "$W/keyring" 2>/dev/null )
    chmod 600 "$W/keyring"
    echo ok
    ;;
info)
    IMG=$1
    sudo rbd info --format json "$POOL/$IMG"
    ;;
write)     # GROUP: the ranges of the plan, the pattern of check-serial.py, written through the core with the user's own key
    IMG=$1 G=$2
    while IFS=$'\t' read -r s o l; do
        $PY pattern --seed "$s" --range "$o:$l" --out "$W/r.bin"
        $WR --user "$IMG" --keyring "$W/keyring" --image "$IMG" --rw write "$o" "$l" --file "$W/r.bin" >"$W/write.out" 2>&1 \
            || { tail -3 "$W/write.out" >&2; echo "wr-rbd write $o:$l failed" >&2; exit 1; }
    done < <(ranges "$G")
    rm -f "$W/r.bin"
    echo written
    ;;
core)      # sha256 of every range of GROUP read through the core
    IMG=$1 G=$2
    declare -A H=()
    while IFS=$'\t' read -r s o l; do
        $WR --user "$IMG" --keyring "$W/keyring" --image "$IMG" read "$o" "$l" "$W/r.bin" >"$W/read.out" 2>&1 \
            || { tail -3 "$W/read.out" >&2; echo "wr-rbd read $o:$l failed" >&2; exit 1; }
        H["$o:$l"]=$(sha256sum "$W/r.bin" | cut -d' ' -f1)
    done < <(ranges "$G")
    rm -f "$W/r.bin"
    python3 -I -c 'import json,sys; print(json.dumps(dict(a.split("=",1) for a in sys.argv[1:]), sort_keys=True))' $(for k in "${!H[@]}"; do printf '%s=%s ' "$k" "${H[$k]}"; done)
    ;;
export)    # the same through the stock tool: rbd export of the whole image (as the lab's admin), then the ranges of the file
    IMG=$1 G=$2
    rm -f "$W/export.raw"
    sudo rbd export --no-progress "$POOL/$IMG" "$W/export.raw" >/dev/null 2>&1
    sudo chown "$(id -u)" "$W/export.raw" 2>/dev/null || true
    # shellcheck disable=SC2046
    $PY file-hashes --file "$W/export.raw" $(range_args "$G")
    rm -f "$W/export.raw"
    ;;
krbd)      # the same through the Linux kernel client: mapped read-only with the user's own key, read from the device
    IMG=$1 G=$2
    dev=$(sudo rbd map "$POOL/$IMG" --read-only --id "$IMG" --keyring "$W/keyring")
    trap 'sudo rbd unmap "$dev" >/dev/null 2>&1 || true' EXIT
    # shellcheck disable=SC2046
    sudo $PY file-hashes --file "$dev" $(range_args "$G")
    ;;
ntfs)      # the file the guest wrote on the NTFS volume, read from the image with ntfscat (no mount): sha256 of its bytes
    IMG=$1 NAME=$2
    dev=$(sudo rbd map "$POOL/$IMG" --read-only --id "$IMG" --keyring "$W/keyring")
    trap 'sudo rbd unmap "$dev" >/dev/null 2>&1 || true' EXIT
    sleep 2
    part=""
    for p in "${dev}p1" "${dev}p2"; do
        if [ -b "$p" ] && sudo ntfsinfo -m "$p" >/dev/null 2>&1; then part=$p; break; fi
    done
    [ -n "$part" ] || { echo "no NTFS partition on $dev" >&2; exit 1; }
    sudo ntfsls -f "$part" 2>/dev/null | sed 's/^/LS /' >&2 || true
    sudo ntfscat -f "$part" "$NAME" | sha256sum | cut -d' ' -f1
    ;;
clean)
    cd "$HOME"
    rm -rf "${W:?}"
    echo removed
    ;;
*) echo "unknown command $cmd" >&2; exit 2;;
esac
VMSCRIPT
}

p3_vm_run() { # COMMAND ARGS... : run the staged script in the lab VM (never as a pipe)
    if p2_dry; then echo "would run in the lab VM: p3vm.sh $*"; return 0; fi
    local cmd
    cmd=$(printf '%q ' "$@")
    p3_vmx "P3_MON=$P3_MON_ADDR:3300 P3_POOL=$LAB_POOL ~/w/p3-run/p3vm.sh $cmd </dev/null"
}

p3_toolbox() { # COMMAND...: a command in the toolbox VM (or here when there is none)
    if p2_dry; then echo "would run in the toolbox: $*"; return 0; fi
    if [ -n "$P3_TOOLBOX_SSH" ]; then
        local words cmd
        read -r -a words <<< "$P3_TOOLBOX_SSH"
        cmd=$(printf '%q ' "$@")
        "${words[@]}" "$cmd </dev/null"
    else
        "$@" </dev/null
    fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# preflight
# ----------------------------------------------------------------------------------------------------------------------------
p3_memavail_gb() { awk '/^MemAvailable:/ {printf "%d", $2 / 1048576}' /proc/meminfo 2>/dev/null || echo 0; }

p3_preflight() {
    local fail=0 t
    p3_lab
    for t in python3 ssh tar sha256sum flock nice choom qemu-system-x86_64 jq; do
        if command -v "$t" >/dev/null 2>&1; then :; else
            if p2_dry; then info "warning: missing tool $t (a real run would stop here)"; else info "missing tool: $t"; fail=1; fi
        fi
    done
    if ! p2_dry; then
        [ -r /dev/kvm ] && [ -w /dev/kvm ] || { info "/dev/kvm is not usable: no KVM, no smoke test (TCG would be too slow to be a test)"; fail=1; }
        local mem
        mem=$(p3_memavail_gb)
        [ "$mem" -ge 64 ] || { info "MemAvailable is $mem GiB: below the 64 GiB the shared machine must keep free"; fail=1; }
        [ -n "$(p2_vm_pid || true)" ] || { info "the lab cluster VM is not running (harness/lab/p2/cluster/up.sh)"; fail=1; }
        p2_ssh_ok || { info "the lab cluster VM does not answer on ssh"; fail=1; }
    fi
    # the two firmware files of a gpt run
    if [ "$P3_LAYOUT" = gpt ]; then p3_find_ovmf || fail=1; fi
    # the inputs
    p3_check_inputs || fail=1
    # the budget: every QEMU below the parent of LAB_DIR counts
    if ! p2_dry; then p3_unique_check || fail=1; fi
    p2_budget_check "$P3_CPUS" "$P3_MEM_MB" "@none@" || fail=1
    # the toolbox
    if ! p2_dry; then
        if p3_toolbox bash -c 'command -v wimlib-imagex mcopy hivexregedit osslsigncode openssl sfdisk python3 >/dev/null' 2>/dev/null; then
            info "toolbox: wimlib, mtools, hivex, osslsigncode, openssl, sfdisk, python3 present"
        else
            info "toolbox: a tool is missing (wimlib-imagex, mcopy, hivexregedit, osslsigncode, openssl, sfdisk, python3); see README.md"
            fail=1
        fi
    fi
    [ "$fail" = 0 ] || die "preflight failed"
    info "preflight ok"
}

p3_find_ovmf() {
    local c
    P3_OVMF_CODE=${P3_OVMF_CODE:-}
    P3_OVMF_VARS=${P3_OVMF_VARS:-}
    if [ -z "$P3_OVMF_CODE" ]; then
        for c in /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/edk2/ovmf/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_CODE.fd; do
            if [ -r "$c" ]; then P3_OVMF_CODE=$c; break; fi
        done
    fi
    if [ -z "$P3_OVMF_VARS" ] && [ -n "$P3_OVMF_CODE" ]; then
        c=$(dirname "$P3_OVMF_CODE")/$(basename "$P3_OVMF_CODE" | sed 's/CODE/VARS/')
        [ -r "$c" ] && P3_OVMF_VARS=$c
    fi
    if p2_dry; then : "${P3_OVMF_CODE:=/usr/share/OVMF/OVMF_CODE_4M.fd}"; : "${P3_OVMF_VARS:=/usr/share/OVMF/OVMF_VARS_4M.fd}"; fi
    [ -n "$P3_OVMF_CODE" ] && [ -r "$P3_OVMF_CODE" ] || { info "no OVMF firmware (OVMF_CODE_4M.fd) found"; return 1; }
    [ -n "$P3_OVMF_VARS" ] && [ -r "$P3_OVMF_VARS" ] || { info "no OVMF variable store found"; return 1; }
    case "$(basename "$P3_OVMF_CODE")$(basename "$P3_OVMF_VARS")" in
        *secboot*|*.ms.*|*snakeoil*|*_ms.*) info "the OVMF files must be the Secure Boot OFF ones"; return 1;;
    esac
    case "$P3_OVMF_CODE$P3_OVMF_VARS" in *[[:space:],]*) info "OVMF paths must not contain spaces or commas"; return 1;; esac
}

# the guest must not share its MAC with another QEMU on the lab's layer 2
p3_unique_check() {
    local hit
    hit=$(ps -eww -o pid=,args= 2>/dev/null | awk -v mac="mac=$P3_GUEST_MAC" -v mc="mcast=$LAB_MCAST" -v own="wrp3-$(p3_runid)" '
        $2 ~ /(^|\/)qemu-system-[a-z0-9_]+$/ && index($0, mac) && index($0, mc) && !index($0, own) { print $1 }' | head -n 1)
    if [ -n "$hit" ]; then info "another QEMU (pid $hit) already uses the MAC $P3_GUEST_MAC on $LAB_MCAST"; return 1; fi
}

p3_check_inputs() {
    local ok=0 f d
    d=$P3_ARTIFACTS
    if [ -z "$d" ]; then info "P3_ARTIFACTS is not set (the directory with the driver and tool builds; README.md)"; ok=1; fi
    if [ -n "$d" ] && ! p2_dry; then
        for f in "$d/$P3_CONFIG/winrbd/winrbd.sys" "$d/$P3_CONFIG/winrbd/winrbd.inf" "$d/$P3_CONFIG/winrbd/winrbd.cat" "$d/tools/rbdsmoke-$P3_CONFIG.exe" "$d/tools/devcon.exe"; do
            [ -f "$f" ] || { info "missing input: $f"; ok=1; }
        done
    fi
    if [ -z "$P3_WINPE_DIR" ]; then info "P3_WINPE_DIR is not set (the owner's WinPE images)"; ok=1; fi
    if [ -n "$P3_WINPE_DIR" ] && ! p2_dry; then
        [ -f "$P3_WINPE_DIR/winpe-$P3_LAYOUT.vhd" ] || { info "missing input: $P3_WINPE_DIR/winpe-$P3_LAYOUT.vhd"; ok=1; }
    fi
    return "$ok"
}

# ----------------------------------------------------------------------------------------------------------------------------
# T0
# ----------------------------------------------------------------------------------------------------------------------------
p3_t0() {
    p3_mklab
    p3_plan_file >/dev/null
    local plan; plan=$(p3_plan_path)
    info "T0: the throwaway user and image $P3_IMAGE ($P3_SIZE)"
    if p2_dry; then
        echo "would run: users.sh create $P3_IMAGE --size $P3_SIZE --features $P3_FEATURES (legacy aes key, caps limited to one pool)"
    else
        "$p2_here/users.sh" create "$P3_IMAGE" --size "$P3_SIZE" --features "$P3_FEATURES" >"$P3_DIR/logs/users-create.log" 2>&1 || { tail -5 "$P3_DIR/logs/users-create.log" >&2; p3_row T0-image FAIL "users.sh create failed"; return 1; }
    fi
    # what the cluster says about the image (the id is what the disk's serial number must be)
    local js id sz order
    if p2_dry; then js='{"id":"DRYRUNID","size":1073741824,"order":22,"features":["layering"]}'; else js=$(p3_vmx "sudo rbd info --format json $LAB_POOL/$P3_IMAGE"); fi
    id=$(printf '%s' "$js" | jq -r .id); sz=$(printf '%s' "$js" | jq -r .size); order=$(printf '%s' "$js" | jq -r .order)
    local feat
    feat=$(printf '%s' "$js" | jq -r '.features | join(",")')
    if [ "$feat" != "$P3_FEATURES" ]; then
        p3_row T0-image FAIL "the image has the features '$feat', not '$P3_FEATURES' (an image left from an earlier run: run cleanup first)"
        return 1
    fi
    [ -n "$id" ] && [ "$id" != null ] || { p3_row T0-image FAIL "no image id"; return 1; }
    [ "$sz" = "$(p3_bytes "$P3_SIZE")" ] || { p3_row T0-image FAIL "size $sz, not $(p3_bytes "$P3_SIZE")"; return 1; }
    p3_row T0-image PASS "image $LAB_POOL/$P3_IMAGE id $id size $sz order $order features $feat, user client.$P3_IMAGE created (legacy aes key, caps limited to one pool)"
    if ! p2_dry; then printf '%s\n' "$id" > "$P3_DIR/image-id"; fi
    p3_plan_file >/dev/null   # rewrite the plan now that the id is known

    # the pattern, written from Linux through the core with the user's own key
    info "T0: staging and building wr-rbd inside the lab VM (about 2 minutes), then writing the pattern"
    local stage=$P3_DIR/stage-src
    p3_stage_sources "$stage"
    p3_vm_tar "$stage" "$p3_vmw" core harness
    p3_vm_put "$plan" "$p3_vmw/plan.json"
    p3_vm_put "$p3_here/check-serial.py" "$p3_vmw/check-serial.py"
    if p2_dry; then p3_vm_script >/dev/null; else p3_vm_script > "$P3_DIR/p3vm.sh"; fi
    p3_vm_put "$P3_DIR/p3vm.sh" "$p3_vmw/p3vm.sh"
    p3_vm_run build >/dev/null || { p3_row T0-pattern FAIL "could not start the wr-rbd build in the lab VM"; return 1; }
    local st="" w=0
    if p2_dry; then st=built; fi
    while [ "$st" != built ] && [ "$w" -lt 1800 ]; do
        st=$(p3_vm_run build-state 2>/dev/null || echo unknown)
        case "$st" in built|failed) break;; esac
        sleep 15; w=$((w + 15))
    done
    [ "$st" = built ] || { p3_row T0-pattern FAIL "wr-rbd did not build in the lab VM (state: ${st:-none} after $w s)"; return 1; }
    p3_vm_run keyring "$P3_IMAGE" >/dev/null
    p3_vm_run write "$P3_IMAGE" t0 >/dev/null || { p3_row T0-pattern FAIL "writing the pattern through the core failed"; return 1; }
    p3_compare_group t0 "T0-pattern" "the pattern written from Linux through the core" || return 1
}

# sources the lab VM needs to build wr-rbd: core + the harness tree, copied from the repository this script lives in
p3_stage_sources() { # DIR
    local repo
    repo=$(cd "$p3_here/../../.." && pwd)
    if p2_dry; then echo "would copy core/ and harness/{CMakeLists.txt,cmake,host,src,test,tests} from $repo to $1"; return 0; fi
    rm -rf "${1:?}"
    mkdir -p "$1/harness"
    cp -R "$repo/core" "$1/core"
    local d
    for d in CMakeLists.txt cmake host src test tests; do cp -R "$repo/harness/$d" "$1/harness/$d"; done
}

# read GROUP (t0 or t6) with the three Linux readers and compare each with the pattern of the plan (and, for t6, with what the guest printed)
p3_compare_group() { # GROUP STEPNAME TEXT [GUESTHASHES.json]
    local g=$1 step=$2 text=$3 guest=${4:-}
    local plan; plan=$(p3_plan_path)
    if p2_dry; then echo "would read the $g ranges through the core, rbd export and krbd and compare them with the pattern"; p3_row "$step" SKIP "dry run"; return 0; fi
    local core exp krbd want rc=0 bad=""
    want=$(p3_pattern_hashes "$g")
    core=$(p3_vm_run core "$P3_IMAGE" "$g") || { p3_row "$step" FAIL "reading through the core failed"; return 1; }
    exp=$(p3_vm_run export "$P3_IMAGE" "$g") || { p3_row "$step" FAIL "rbd export failed"; return 1; }
    krbd=$(p3_vm_run krbd "$P3_IMAGE" "$g") || { p3_row "$step" FAIL "reading through krbd failed (is the key legacy aes, and the rbd module there?)"; return 1; }
    local r
    for r in core:"$core" export:"$exp" krbd:"$krbd"; do
        if [ "$(printf '%s' "${r#*:}" | jq -cS .)" != "$(printf '%s' "$want" | jq -cS .)" ]; then bad="$bad ${r%%:*}"; rc=1; fi
    done
    if [ -n "$guest" ] && [ "$(printf '%s' "$guest" | jq -cS .)" != "$(printf '%s' "$want" | jq -cS .)" ]; then bad="$bad windows"; rc=1; fi
    if [ "$rc" = 0 ]; then
        p3_row "$step" PASS "$text: every range reads back identically through the core, rbd export and krbd${guest:+ and as Windows printed it} ($(printf '%s' "$want" | jq 'length') ranges)"
    else
        p3_row "$step" FAIL "$text: differs from the pattern in:$bad"
    fi
    return "$rc"
}

p3_pattern_hashes() { # GROUP -> JSON {"OFF:LEN": sha256 of the pattern}
    local plan g=$1 s o l lines=""
    plan=$(p3_plan_path)
    while IFS=$'\t' read -r s o l; do
        lines="$lines$o:$l $(p3_py pattern-sha --seed "$s" --range "$o:$l" | cut -d' ' -f2)
"
    done < <(p3_py ranges --plan "$plan" --group "$g")
    printf '%s' "$lines" | jq -Rn '[inputs | select(length>0) | split(" ") | {(.[0]): .[1]}] | add'
}

# ----------------------------------------------------------------------------------------------------------------------------
# the plan
# ----------------------------------------------------------------------------------------------------------------------------
p3_plan_path() { printf '%s' "$P3_DIR/plan.json"; }

p3_plan_file() {
    local id=DRYRUNID out
    out=$(p3_plan_path)
    [ -s "$P3_DIR/image-id" ] && id=$(cat "$P3_DIR/image-id")
    if p2_dry; then echo "would write the plan $out (image $P3_IMAGE id $id)"; return 0; fi
    [ -s "$P3_DIR/decoy-key" ] || ( umask 077; p3_py decoy-key > "$P3_DIR/decoy-key" )
    p3_py plan --out "$out" --image-name "$P3_IMAGE" --image-size "$P3_SIZE" --image-id "$id" --pool "$LAB_POOL" --user "$P3_IMAGE" \
        --mac "$P3_GUEST_MAC" --ip "$P3_GUEST_IP" --mon "$P3_MON_ADDR" --ghost "${P3_MON_ADDR%.*}.99" --layout "$P3_LAYOUT" \
        --iterations "$P3_ITERATIONS" --bcd "$P3_BCD" --decoy-key "$(cat "$P3_DIR/decoy-key")"
    printf '%s' "$out"
}

# ----------------------------------------------------------------------------------------------------------------------------
# T1 to T3: the WinPE copy, in the toolbox
# ----------------------------------------------------------------------------------------------------------------------------
p3_prep() {
    p3_mklab
    p3_plan_file >/dev/null
    local plan keyring run tbdir id
    plan=$(p3_plan_path)
    run=$(p3_run)
    id=$(p3_runid)
    if [ -n "$P3_TOOLBOX_SSH" ]; then tbdir=p3-prep-$id; else tbdir=$P3_DIR/p3-prep-$id; fi
    keyring=$LAB_DIR/keys/client.$P3_IMAGE.keyring
    if ! p2_dry; then
        [ -f "$keyring" ] || die "no keyring for client.$P3_IMAGE (run: run-smoke.sh t0)"
        # shellcheck disable=SC2174  # -m applies to the deepest directory on purpose
        mkdir -p -m 700 "$run"
        [ ! -e "$run/guest.img" ] || die "$run/guest.img exists: a guest image is never overwritten (run: cleanup)"
    fi
    local winpe=$P3_WINPE_DIR/winpe-$P3_LAYOUT.vhd art=$P3_ARTIFACTS
    info "T1-T3: staging the inputs in the toolbox ($tbdir)"
    if p2_dry; then
        echo "would send to the toolbox: prep-winpe.sh, check-serial.py, the plan, the driver package ($P3_CONFIG), rbdsmoke.exe, devcon.exe, $winpe and the keyring of client.$P3_IMAGE"
        echo "would run in the toolbox: prep-winpe.sh cert, sign, image (layout $P3_LAYOUT, bcd $P3_BCD), verify; then fetch the image and delete $tbdir"
        p3_row T1-inject SKIP "dry run"
        return 0
    fi
    local tmp="$P3_DIR/tb-stage"
    rm -rf "${tmp:?}"
    # shellcheck disable=SC2174  # -m applies to the deepest directory on purpose
    mkdir -p -m 700 "$tmp/in/drv" "$tmp/in/tools"
    cp "$p3_here/prep-winpe.sh" "$p3_here/check-serial.py" "$plan" "$tmp/in/"
    cp "$art/$P3_CONFIG/winrbd/winrbd.sys" "$art/$P3_CONFIG/winrbd/winrbd.inf" "$art/$P3_CONFIG/winrbd/winrbd.cat" "$tmp/in/drv/"
    cp "$art/tools/rbdsmoke-$P3_CONFIG.exe" "$tmp/in/tools/rbdsmoke.exe"
    cp "$art/tools/devcon.exe" "$tmp/in/tools/devcon.exe"
    cp "$keyring" "$tmp/in/keyring"; chmod 600 "$tmp/in/keyring"
    local words=()
    if [ -n "$P3_TOOLBOX_SSH" ]; then
        read -r -a words <<< "$P3_TOOLBOX_SSH"
        tar -C "$tmp" -cf - in | "${words[@]}" "rm -rf $tbdir && mkdir -m 700 $tbdir && tar -xf - -C $tbdir"
        gzip -1 < "$winpe" | "${words[@]}" "gunzip > $tbdir/in/winpe.vhd"
    else
        rm -rf "${tbdir:?}"; mkdir -m 700 "$tbdir"; cp -R "$tmp/in" "$tbdir/in"; cp "$winpe" "$tbdir/in/winpe.vhd"
    fi
    # the staged keyring copy is overwritten before the directory goes (best effort on a journaling file system; the key is throwaway)
    shred -u -n 1 -- "$tmp/in/keyring" 2>/dev/null || rm -f -- "$tmp/in/keyring"
    rm -rf "${tmp:?}"
    local out="$P3_DIR/logs/prep.out" rc=0
    p3_toolbox bash -c "cd $tbdir && chmod +x in/prep-winpe.sh && W=\$PWD/work && nice -n 19 in/prep-winpe.sh cert --work \$W && nice -n 19 in/prep-winpe.sh sign --work \$W --driver \$PWD/in/drv && nice -n 19 in/prep-winpe.sh image --work \$W --layout $P3_LAYOUT --winpe \$PWD/in/winpe.vhd --signed \$W/signed --tools \$PWD/in/tools --plan \$PWD/in/plan.json --keyring \$PWD/in/keyring --bcd $P3_BCD --out \$PWD/guest.img && nice -n 19 in/prep-winpe.sh verify --work \$W --image \$PWD/guest.img --layout $P3_LAYOUT" > "$out" 2>"$P3_DIR/logs/prep.err" || rc=$?
    # every "T<n>-<name> PASS|FAIL text" line the script printed becomes a host result
    local line step v text
    while IFS= read -r line; do
        case "$line" in
            T[0-9]*-*\ PASS\ *|T[0-9]*-*\ FAIL\ *)
                step=${line%% *}; v=${line#* }; v=${v%% *}; text=${line#* * }
                p3_row "$step" "$v" "$text";;
        esac
    done < "$out"
    if [ "$rc" != 0 ]; then
        tail -5 "$P3_DIR/logs/prep.err" >&2
        p3_prep_cleanup_remote "$tbdir"
        p3_row T1-inject FAIL "prep-winpe.sh failed in the toolbox (exit $rc): see $P3_DIR/logs/prep.err"
        return 1
    fi
    # fetch the image (gzip over the ssh pipe: it is mostly the WIM and zeros)
    info "T1-T3: fetching the prepared guest image"
    if [ -n "$P3_TOOLBOX_SSH" ]; then
        "${words[@]}" "gzip -1 < $tbdir/guest.img" | gunzip > "$run/guest.img"
    else
        cp "$tbdir/guest.img" "$run/guest.img"
    fi
    chmod 600 "$run/guest.img"
    local want got
    want=$(p3_toolbox sha256sum "$tbdir/guest.img" | cut -d' ' -f1)
    got=$(sha256sum "$run/guest.img" | cut -d' ' -f1)
    [ "$want" = "$got" ] || { p3_row T1-inject FAIL "the fetched guest image differs from the prepared one"; p3_prep_cleanup_remote "$tbdir"; return 1; }
    printf '%s  guest.img\n' "$got" > "$P3_DIR/logs/guest.img.sha256"
    p3_prep_cleanup_remote "$tbdir"
    info "T1-T3 done: guest image sha256 ${got:0:16}"
}

# the toolbox directory holds the keyring copy, the signed package and the guest image: it goes right after the image is fetched
p3_prep_cleanup_remote() { # DIRNAME (relative to the toolbox user's home, must be p3-prep-*)
    case "$(basename "$1")" in p3-prep-[0-9A-Z]*) ;; *) die "refusing to delete the toolbox path '$1'";; esac
    if [ -n "$P3_TOOLBOX_SSH" ]; then
        local words
        read -r -a words <<< "$P3_TOOLBOX_SSH"
        "${words[@]}" "rm -rf $1" || true
    else
        rm -rf "${1:?}"
    fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# T4 to T10: boot and watch
# ----------------------------------------------------------------------------------------------------------------------------
# shellcheck disable=SC2054  # the commas in the QEMU option strings are QEMU's syntax, not array separators
p3_qemu_args() {
    local run=$1
    QARGS=(-name "wrp3-$(p3_runid)" -machine q35,accel=kvm -cpu host -smp "$P3_CPUS" -m "$P3_MEM_MB" -rtc base=utc
           -display none -no-reboot)
    if [ "$P3_LAYOUT" = gpt ]; then
        QARGS+=(-drive "if=pflash,format=raw,readonly=on,file=$P3_OVMF_CODE" -drive "if=pflash,format=raw,file=$run/vars.fd")
    fi
    QARGS+=(-drive "file=$run/guest.img,format=raw,if=none,id=boot" -device ide-hd,drive=boot,bus=ide.0,bootindex=1
            -netdev "socket,id=lab,mcast=$LAB_MCAST,localaddr=$LAB_MCAST_LOCALADDR" -device "e1000e,netdev=lab,mac=$P3_GUEST_MAC,rombar=0"
            -serial "file:$run/serial.log" -qmp "unix:$run/qmp.sock,server=on,wait=off"
            -daemonize -pidfile "$run/qemu.pid")
    # a driver built with msbuild /p:WrbLabSerial=true writes its own log lines to COM2: a file here (P3_LAB_SERIAL=1; the ordinary build writes nothing there)
    if [ "${P3_LAB_SERIAL:-0}" = 1 ]; then QARGS+=(-serial "file:$run/serial2.log"); fi
    # headers only of what the guest's NIC sends and receives (maxlen 96), to find out which TCP connections were closed how: P3_PCAP=1
    if [ "${P3_PCAP:-0}" = 1 ]; then QARGS+=(-object "filter-dump,id=pcap0,netdev=lab,file=$run/lab.pcap,maxlen=96"); fi
    p3_check_no_host_net
}

# the last line of defence: no tap, bridge, forward, listening socket or network resource in what was assembled
p3_check_no_host_net() {
    local a
    for a in "${QARGS[@]}"; do
        case "$a" in
            -net|-nic) die "internal: '$a' in the QEMU command line";;
            tap*|*,ifname=*|*bridge*|*hostfwd*|*guestfwd*|*vde*|*vhost*|*user,*|user) die "internal: '$a' would touch the host's network";;
            *tcp:*|*telnet:*|*udp:*|*host=*|*port=*|*connect=*|*listen=*|-vnc|-spice|-gdb|-s|-incoming|-virtfs|-fsdev|-monitor|*usb-host*) die "internal: '$a' would open a socket on the host";;
        esac
    done
}

p3_seen() { # PATTERN : how many lines of the serial log match (0 when none or no file)
    local n
    n=$(tr -d '\000\r' < "$P3_SERIAL" 2>/dev/null | grep -c -E -- "$1" || true)
    printf '%s' "${n:-0}"
}

p3_qemu_alive() {
    local pid
    [ -f "$P3_RUN/qemu.pid" ] || return 1
    pid=$(cat "$P3_RUN/qemu.pid" 2>/dev/null || true)
    [ -n "$pid" ] && [ -d "/proc/$pid" ] && grep -q -a "wrp3-$(p3_runid)" "/proc/$pid/cmdline" 2>/dev/null
}

p3_qmp() { # COMMAND [JSON]
    python3 -I - "$P3_RUN/qmp.sock" "$@" <<'PY'
import json, socket, sys
path, cmd = sys.argv[1], sys.argv[2]
args = json.loads(sys.argv[3]) if len(sys.argv) > 3 else None
s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(path); f = s.makefile("rw"); f.readline()
def call(c, a=None):
    m = {"execute": c}
    if a is not None: m["arguments"] = a
    f.write(json.dumps(m) + "\n"); f.flush()
    while True:
        l = f.readline()
        if not l: return {"error": "closed"}
        r = json.loads(l)
        if "return" in r or "error" in r: return r
call("qmp_capabilities")
r = call(cmd, args)
print(json.dumps(r.get("return", r)))
sys.exit(1 if "error" in r else 0)
PY
}

p3_shot() { # NAME : a screenshot of the guest's screen into the results directory
    p3_qemu_alive || return 0
    local ppm="$P3_RUN/shot-$1.ppm" res
    res=$(p3_res)
    mkdir -p "$res"
    if p3_qmp screendump "{\"filename\":\"$ppm\"}" >/dev/null 2>&1 && [ -s "$ppm" ]; then
        p3_py ppm2png --ppm "$ppm" --out "$res/screen-$1.png" || true
    fi
    rm -f "$ppm"
}

# The guest's source ports of its established connections to the cluster, one per line, sorted, counted in the lab VM. Fails (prints nothing,
# returns 1) when the lab VM cannot be asked: "no connection" must never be read out of "no answer".
p3_ports_all() {
    p3_vmx "ss -Htn state established dst $P3_GUEST_IP | awk '{n=split(\$NF, a, \":\"); print a[n]}' | sort -n # ports" 2>/dev/null
}

# the same minus the connections that were there before this guest booted (the cluster's end of a previous guest's connections stays
# established for minutes after that guest was powered off; the list is taken in p3_boot, before the guest exists)
p3_ports() {
    local all
    all=$(p3_ports_all) || return 1
    comm -23 <(printf '%s\n' "$all" | grep . | sort) <(printf '%s\n' "${P3_STALE_PORTS:-}" | grep . | sort) || true
}

p3_count_lines() { printf '%s\n' "$1" | grep -c . || true; }

p3_cluster_ok() { # all OSDs up and in, every PG active+clean
    local o pg
    o=$(p3_vmx "sudo ceph osd stat -f json" 2>/dev/null | jq -r '(.num_osds == .num_up_osds and .num_osds == .num_in_osds)' 2>/dev/null || echo false)
    pg=$(p3_vmx "sudo ceph pg stat -f json" 2>/dev/null | jq -r '((.pg_summary.num_pg_by_state | map(select(.name=="active+clean").num) | add // 0) == .pg_summary.num_pgs)' 2>/dev/null || echo false)
    [ "$o" = true ] && [ "$pg" = true ]
}

# start OSD daemons (a start of one that is running is harmless); 0 only when every call worked
p3_osds_start() { # ID...
    local o rc=0
    for o in "$@"; do p3_vmx "sudo ceph orch daemon start osd.$o" >/dev/null 2>&1 || rc=1; done
    return "$rc"
}

# T9: stop OSDs that serve the image's first object for P3_FAULT_S seconds under the guest's write loop, start them again, wait for the cluster.
# Whatever goes wrong (a stop that failed half way, a signal, a start that needs a second try) every OSD it may have stopped is started again:
# the lab cluster is shared by the whole workflow and a daemon left stopped would fail the next run for no reason (cleanup.sh also starts
# any stopped OSD, as the last line of defence for a run that was killed).
p3_fault() {
    local id first acting="" osds=() o t0 t1 t2 t3 stop_failed=""
    id=$(cat "$P3_DIR/image-id")
    first=$(p3_vmx "sudo ceph osd map $LAB_POOL rbd_data.$id.0000000000000000 -f json" 2>/dev/null | jq -r '.acting | map(tostring) | join(" ")' || true)
    read -r -a osds <<< "${first:-}"
    if [ "${#osds[@]}" -lt "$P3_FAULT_OSDS" ]; then p3_row T9-fault FAIL "could not find the OSDs that serve the first data object of the image"; return 1; fi
    osds=("${osds[@]:0:$P3_FAULT_OSDS}")
    for o in "${osds[@]}"; do
        # the ids go into ssh command lines and a trap string: digits only
        [[ "$o" =~ ^[0-9]+$ ]] || { p3_row T9-fault FAIL "the cluster named an OSD that is not a number"; return 1; }
        acting="$acting osd.$o"
    done
    info "T9: stopping$acting for $P3_FAULT_S s (the primary of the first object first)"
    # shellcheck disable=SC2064  # the list is the one of this call, on purpose
    trap "p3_osds_start ${osds[*]} || true; exit 130" INT TERM HUP
    t0=$(date +%s)
    for o in "${osds[@]}"; do
        if ! p3_vmx "sudo ceph orch daemon stop osd.$o" >/dev/null 2>&1; then stop_failed=$o; break; fi
    done
    if [ -n "$stop_failed" ]; then
        # a stop whose ssh dropped may still have happened: start them all
        p3_osds_start "${osds[@]}" || info "T9: could not start $acting again: START THEM BY HAND (ceph orch daemon start osd.N)"
        trap - INT TERM HUP
        p3_row T9-fault FAIL "ceph orch daemon stop osd.$stop_failed failed; the OSDs of this test were started again"
        return 1
    fi
    sleep "$P3_FAULT_S"
    t1=$(date +%s)
    if ! p3_osds_start "${osds[@]}"; then
        sleep 10
        if ! p3_osds_start "${osds[@]}"; then
            trap - INT TERM HUP
            p3_row T9-fault FAIL "ceph orch daemon start failed for$acting: START THEM BY HAND (ceph orch daemon start osd.N)"
            return 1
        fi
    fi
    trap - INT TERM HUP
    # how long the cluster itself needed to serve the image's first object again (a read that answers, even "no such object", means the
    # PG is active): the guest's stall can then be told from a slow lab. Read from here, with the admin key of the lab VM, not by the guest.
    local served
    # shellcheck disable=SC2016  # the text is a script for the lab VM's shell: $1, $2 and $t must reach it unexpanded
    served=$(printf '%s\n' 'pool=$1; obj=$2; t=0
while [ "$t" -lt 900 ]; do
    out=$(timeout 4 rados -p "$pool" stat "$obj" 2>&1); rc=$?
    case "$rc$out" in 0*|*"No such file"*) echo "$t"; exit 0;; esac
    t=$((t + 1)); sleep 1
done
echo -1' | p3_vmx "sudo sh -s -- $LAB_POOL rbd_data.$id.0000000000000000" 2>/dev/null || echo -1)
    served=${served//[[:space:]]/}
    [[ "$served" =~ ^-?[0-9]+$ ]] || served=-1
    mkdir -p "$(p3_res)"
    printf '%s\n' "$(( (t1 - t0 + served) * 1000 ))" > "$(p3_res)/t9-cluster-down-ms"
    local waited=0
    while [ "$waited" -lt 300 ]; do
        if p3_cluster_ok; then break; fi
        sleep 5; waited=$((waited + 5))
    done
    t2=$(date +%s)
    t3=$waited
    if p3_cluster_ok; then
        p3_row T9-fault PASS "stopped$acting for $((t1 - t0)) s under the write loop, started again; the first object was served again $served s after the start, all OSDs up and in and every PG active+clean $((t2 - t1)) s after the start"
    else
        p3_row T9-fault FAIL "the cluster was not healthy $t3 s after the OSDs were started again"
        return 1
    fi
}

p3_boot() {
    p3_lab
    P3_RUN=$(p3_run)
    P3_SERIAL=$P3_RUN/serial.log
    local res; res=$(p3_res)
    if ! p2_dry; then
        [ -f "$P3_RUN/guest.img" ] || die "no guest image: run prep first"
        [ ! -e "$P3_RUN/qemu.pid" ] || { p3_qemu_alive && die "the guest is already running"; rm -f "$P3_RUN/qemu.pid"; }
        mkdir -p "$res"
        p3_unique_check || die "the guest's MAC is in use"
    fi
    if [ "$P3_LAYOUT" = gpt ]; then
        p3_find_ovmf || die "no OVMF"
        run cp -f "$P3_OVMF_VARS" "$P3_RUN/vars.fd"
    fi
    p2_budget_check "$P3_CPUS" "$P3_MEM_MB" "@none@"
    p3_qemu_args "$P3_RUN"
    if p2_dry; then
        printf 'would run:'; printf ' %q' "${P2_WRAP[@]}" qemu-system-x86_64 "${QARGS[@]}"; printf '\n'
        p3_row T4-boot SKIP "dry run"
        return 0
    fi
    p3_lock_boot
    # the cluster's ends of connections of an earlier guest (powered off without closing them) stay established for minutes: remember them
    P3_STALE_PORTS=$(p3_ports_all || true)
    P3_STALE_N=$(p3_count_lines "$P3_STALE_PORTS")
    if [ "$P3_STALE_N" -gt 0 ]; then info "T8: $P3_STALE_N connection(s) of an earlier guest are still established at the cluster; they are not counted"; fi
    : > "$P3_SERIAL"; rm -f "$P3_RUN/qmp.sock"
    info "T4: booting the WinPE copy (QEMU, $P3_CPUS cores, $P3_MEM_MB MiB, one NIC on the lab layer 2 as $P3_GUEST_IP)"
    "${P2_WRAP[@]}" qemu-system-x86_64 "${QARGS[@]}" 9>&-
    local pid
    pid=$(cat "$P3_RUN/qemu.pid")
    # the wrapper must really be in force
    local nice oom
    nice=$(awk '{print $19}' "/proc/$pid/stat" 2>/dev/null || echo "?")
    oom=$(cat "/proc/$pid/oom_score_adj" 2>/dev/null || echo "?")
    if [ "$nice" != "$LAB_NICE" ] || [ "$oom" != 600 ]; then
        kill "$pid" 2>/dev/null || true
        die "the guest runs with nice $nice and oom_score_adj $oom, not $LAB_NICE and 600: stopped it"
    fi
    p3_watch "$res"
    p3_end_guest
}

p3_lock_boot() {
    command -v flock >/dev/null 2>&1 || return 0
    exec 9>"$P3_DIR/.boot.lock"
    flock -n 9 || die "another boot of this run is in progress"
}

# the loop that reads COM1 and drives the host side of T7 to T9
p3_watch() {
    local res=$1 start now deadline booted=0 t5=0 t7=0 t8=0 t8b=0 t9=0 done_=0 shot_t6=0 n n_open=0 ports_open=""
    start=$(date +%s)
    deadline=$((start + P3_TIMEOUT_S))
    while :; do
        now=$(date +%s)
        if [ "$now" -ge "$deadline" ]; then
            p3_row T4-boot FAIL "the guest did not finish within $P3_TIMEOUT_S s (the serial log is in the results)"
            p3_shot timeout
            break
        fi
        if ! p3_qemu_alive; then
            info "the guest ended"
            break
        fi
        if [ "$booted" = 0 ] && [ "$(p3_seen 'WINRBD-WINPE-OK')" -gt 0 ]; then
            booted=1
            p3_row T4-boot PASS "WinPE booted with the driver package in place: the marker reached COM1 after $((now - start)) s"
            p3_shot booted
        fi
        if [ "$t5" = 0 ] && [ "$(p3_seen 'WRB-SMOKE T5-info PASS')" -gt 0 ]; then t5=1; p3_shot t5; fi
        if [ "$shot_t6" = 0 ] && [ "$(p3_seen 'WRB-SMOKE T6-done')" -gt 0 ]; then shot_t6=1; p3_shot t6; fi
        if [ "$t7" = 0 ] && [ "$(p3_seen 'WRB-SMOKE T7-done')" -gt 0 ]; then
            t7=1
            if ports_open=$(p3_ports) && [ -n "$ports_open" ]; then
                n_open=$(p3_count_lines "$ports_open")
                p3_row T8-sessions-open PASS "$n_open established TCP connections from the guest to the cluster while the disk is online, source ports $(printf '%s' "$ports_open" | tr '\n' ' ')(the control for the check after the removal; ${P3_STALE_N:-0} left over from an earlier guest are not counted)"
            else
                p3_row T8-sessions-open FAIL "no established connection from $P3_GUEST_IP to the cluster while the disk is online (or the lab VM did not answer)"
            fi
            p3_shot t7
        fi
        if [ "$t8" = 0 ] && [ "$(p3_seen 'WRB-SMOKE T8-removed')" -gt 0 ]; then
            t8=1
            p3_check_closed
        fi
        if [ "$t8b" = 0 ] && [ "$(p3_seen 'WRB-SMOKE T8-find PASS')" -gt 0 ]; then
            t8b=1
            p3_check_again "$n_open" "$ports_open"
        fi
        if [ "$t9" = 0 ] && [ "$(p3_seen 'WRB-SMOKE T9-loop INFO start')" -gt 0 ]; then
            t9=1
            if [ "$P3_FAULT_OSDS" = 0 ]; then
                p3_row T9-fault SKIP "P3_FAULT_OSDS=0: no fault was injected"
            else
                sleep "$P3_FAULT_DELAY_S"
                p3_fault || true
            fi
        fi
        if [ "$done_" = 0 ] && [ "$(p3_seen 'WRB-SMOKE DONE')" -gt 0 ]; then
            done_=1
            p3_shot final
            # the guest powers itself off a moment after DONE
            local w=0
            while p3_qemu_alive && [ "$w" -lt 90 ]; do sleep 2; w=$((w + 2)); done
            break
        fi
        sleep 3
    done
    [ "$booted" = 1 ] || p3_row T4-boot FAIL "the WinPE marker never reached COM1 (the guest did not boot, or COM1 was not found)"
    : "$res"
}

# T8: after the adapter was removed no connection of the first session may be left. Judged by source port: the ports the guest had while the
# disk was online (taken at T7) must be gone; connections of the new session (other ports) and the cluster's half-open ends of an earlier
# guest (taken before the guest booted) do not count. The guest waits 45 s before it installs the adapter again; the ports are looked at once
# a second for up to 40 s, and every look is kept in the message (seconds since the "removed" line was seen: how many of the first session's
# ports are still there), so a slow close can be told from a leak.
p3_check_closed() {
    local i left="" t0 tl="" now nleft=""
    t0=$(date +%s)
    for i in $(seq 1 40); do
        if now=$(p3_ports); then
            left=$(comm -12 <(printf '%s\n' "$ports_open" | sort) <(printf '%s\n' "$now" | sort) | grep . || true)
            nleft=$(p3_count_lines "$left")
        else
            nleft="?"
        fi
        tl="$tl $(( $(date +%s) - t0 )):$nleft"
        if [ "$nleft" = 0 ]; then
            p3_row T8-sessions-closed PASS "none of the first session's $n_open connections was left $(( $(date +%s) - t0 )) s after the removal was seen (seconds:left$tl)"
            return 0
        fi
        if [ "$i" = 6 ] && [ "$nleft" != "?" ]; then
            # still open after a few seconds: keep what is left (states, ports, timers), to see which sockets they are
            { echo "# connections of $P3_GUEST_IP about 6 s after the removal was seen ($(date -u +%FT%TZ)); ports of the first session: $(printf '%s' "$ports_open" | tr '\n' ' ')"
              p3_vmx "ss -tno state all dst $P3_GUEST_IP" 2>&1 || true; } >> "$(p3_res)/sessions-after-removal.txt" 2>/dev/null || true
        fi
        sleep 1
    done
    p3_row T8-sessions-closed FAIL "$nleft of the first session's $n_open connections (source ports $(printf '%s' "$left" | tr '\n' ' ')) were still established 40 s after the adapter was removed (seconds:left$tl)"
}

# T8, after the adapter was installed again: the new session has connections of its own (ports the first session did not have), and
# none of the first session's is left (the closed check looked at those during the wait; this looks again, now with the new session up)
p3_check_again() { # COUNT_BEFORE PORTS_BEFORE
    local before=$1 old=$2 now left new nnew
    sleep 3
    if ! now=$(p3_ports); then p3_row T8-sessions-again FAIL "the lab VM did not answer"; return 0; fi
    left=$(comm -12 <(printf '%s\n' "$old" | sort) <(printf '%s\n' "$now" | sort) | grep . || true)
    new=$(comm -13 <(printf '%s\n' "$old" | sort) <(printf '%s\n' "$now" | sort) | grep . || true)
    nnew=$(p3_count_lines "$new")
    if [ "$nnew" -gt 0 ] && [ "$nnew" -le "$before" ] && [ -z "$left" ]; then
        p3_row T8-sessions-again PASS "$nnew established connections of the new session after the adapter was installed again (the first session had $before), none of the first session's left"
    else
        p3_row T8-sessions-again FAIL "$nnew connections of the new session (the first session had $before); first-session ports still established: $(printf '%s' "$left" | tr '\n' ' ')(expected: at least 1, at most $before, none left over)"
    fi
}

# the guest is gone or must go: never leave a QEMU behind (only a process whose command line carries this run's name is signalled)
p3_end_guest() {
    local pid w=0
    if p3_qemu_alive; then
        info "the guest is still running: powering it off (QMP quit)"
        p3_qmp quit >/dev/null 2>&1 || true
        while p3_qemu_alive && [ "$w" -lt 20 ]; do sleep 1; w=$((w + 1)); done
        if p3_qemu_alive; then pid=$(cat "$P3_RUN/qemu.pid"); kill "$pid" 2>/dev/null || true; fi
    fi
    local res; res=$(p3_res)
    mkdir -p "$res"
    tr -d '\000' < "$P3_SERIAL" > "$res/serial.log" 2>/dev/null || true
    if [ -s "$P3_RUN/lab.pcap" ] && command -v tcpdump >/dev/null 2>&1; then
        # every FIN and RST of the guest's TCP connections, with the time (UTC) and the headers: a few hundred lines
        tcpdump -nn -tttt -r "$P3_RUN/lab.pcap" "tcp[tcpflags] & (tcp-fin|tcp-rst) != 0" > "$res/tcp-fin-rst.txt" 2>/dev/null || true
    fi
    if [ -s "$P3_RUN/serial2.log" ]; then tr -d '\000\r' < "$P3_RUN/serial2.log" > "$res/driver.log" 2>/dev/null || true; fi
    info "serial log: $res/serial.log ($(wc -c < "$res/serial.log") bytes)"
}

# ----------------------------------------------------------------------------------------------------------------------------
# verify (Linux side) and report
# ----------------------------------------------------------------------------------------------------------------------------
p3_verify() {
    p3_lab
    local res serial guest
    res=$(p3_res); serial=$res/serial.log
    if p2_dry; then
        echo "would compare the T6 ranges on Linux (core, rbd export, krbd) with what Windows printed, and read the NTFS file with ntfscat"
        p3_row T6-linux-core SKIP "dry run"
        return 0
    fi
    [ -f "$serial" ] || die "no serial log in $res (run boot first)"
    # what the cluster says about the image now: the id and size the guest was told to expect (and compared itself in T5-info) must still be the ones
    local info_js info_id want_id
    info_js=$(p3_vm_run info "$P3_IMAGE" 2>/dev/null || true)
    info_id=$(printf '%s' "$info_js" | jq -r '.id // empty' 2>/dev/null || true)
    want_id=$(cat "$P3_DIR/image-id" 2>/dev/null || true)
    if [ -n "$info_id" ] && [ "$info_id" = "$want_id" ] && [ "$(printf '%s' "$info_js" | jq -r '.size // empty')" = "$(p3_bytes "$P3_SIZE")" ]; then
        p3_row T5-image-info PASS "$(printf '%s' "$info_js" | jq -r '"image id \(.id), size \(.size), order \(.order), features \(.features | join(","))"') (the guest compared size, sector size and serial itself in T5-info)"
    else
        p3_row T5-image-info FAIL "the cluster did not report image $P3_IMAGE with id '$want_id' and size $(p3_bytes "$P3_SIZE") (lab VM unreachable, or the image was replaced during the run)"
    fi
    # Windows' own hashes of the ranges it wrote (T6-fill), read back (T6-reverify), and both must be the pattern's
    guest=$(p3_py hashes --log "$serial" --step T6-fill)
    local rv
    rv=$(p3_py hashes --log "$serial" --step T6-reverify)
    if [ "$guest" = "{}" ] || [ "$guest" != "$rv" ]; then
        p3_row T6-linux-core FAIL "Windows printed no (or different) hashes for T6-fill and T6-reverify"
        p3_row T6-linux-export SKIP "no Windows hashes to compare"
        p3_row T6-linux-krbd SKIP "no Windows hashes to compare"
    else
        local core exp krbd want
        want=$(p3_pattern_hashes t6)
        core=$(p3_vm_run core "$P3_IMAGE" t6 || echo '{}')
        exp=$(p3_vm_run export "$P3_IMAGE" t6 || echo '{}')
        krbd=$(p3_vm_run krbd "$P3_IMAGE" t6 || echo '{}')
        local name val
        for name in core export krbd; do
            case "$name" in core) val=$core;; export) val=$exp;; *) val=$krbd;; esac
            if [ "$(printf '%s' "$val" | jq -cS .)" = "$(printf '%s' "$guest" | jq -cS .)" ] && [ "$(printf '%s' "$val" | jq -cS .)" = "$(printf '%s' "$want" | jq -cS .)" ]; then
                p3_row "T6-linux-$name" PASS "what Windows wrote in T6 reads back on Linux through $name with the same SHA-256 as Windows printed and as the pattern ($(printf '%s' "$want" | jq length) ranges)"
            else
                p3_row "T6-linux-$name" FAIL "the T6 ranges read through $name differ from what Windows printed or from the pattern"
            fi
        done
    fi
    # the NTFS file
    local want_file got_file plan fsize fseed
    plan=$(p3_plan_path)
    fsize=$(jq -r .t7.size "$plan"); fseed=$(jq -r .t7.seed "$plan")
    want_file=$(p3_py pattern-sha --seed "$fseed" --range "0:$fsize" | cut -d' ' -f2)
    got_file=$(p3_vm_run ntfs "$P3_IMAGE" f64.bin 2>"$P3_DIR/logs/ntfs.err" || true)
    if [ -n "$want_file" ] && [ "$got_file" = "$want_file" ]; then
        p3_row T7-linux-ntfs PASS "the 64 MiB file on the NTFS volume reads on Linux (ntfscat on the krbd-mapped image) with the pattern's SHA-256 ${got_file:0:16}"
    else
        p3_row T7-linux-ntfs FAIL "the NTFS file did not read back as the pattern (got '${got_file:0:16}'; see $P3_DIR/logs/ntfs.err)"
    fi
    # the T0 ranges lie inside the volume: those that the format trimmed read as zeros now (UNMAP reached the image); informational
    local z core0 want0 k n zeros=0 total=0
    core0=$(p3_vm_run core "$P3_IMAGE" t0 || echo '{}')
    for k in $(printf '%s' "$core0" | jq -r 'keys[]'); do
        n=${k#*:}
        want0=$(head -c "$n" /dev/zero | sha256sum | cut -d' ' -f1)
        total=$((total + 1))
        z=$(printf '%s' "$core0" | jq -r --arg k "$k" '.[$k]')
        if [ "$z" = "$want0" ]; then zeros=$((zeros + 1)); fi
    done
    if [ "$total" -gt 0 ] && [ "$zeros" = "$total" ]; then
        p3_row T7-linux-trim PASS "all $total ranges that T0 wrote inside the volume read as zeros on Linux after the quick format: Windows' format-time UNMAP reached the image (discard reads zeros, LBPRZ=1)"
    else
        p3_row T7-linux-trim SKIP "$zeros of $total ranges inside the volume read as zeros after the quick format (informational: Windows decides whether to trim; not a failure)"
    fi
    # T9: the write loop must have felt the stall (only when two OSDs of three, so below min_size, were stopped: one stopped OSD leaves the I/O
    # going after a short failover) and stayed below the driver's request timeout, which is the one the plan wrote into the guest's registry
    local st stall_min io_ms
    io_ms=$(jq -r '.params.io_timeout_ms // 90000' "$plan")
    if [ "$P3_FAULT_OSDS" = 0 ]; then
        st=$(printf 'T9-stall\tSKIP\tP3_FAULT_OSDS=0: no fault was injected, so no stall is required')
    else
        stall_min=0
        if [ "$P3_FAULT_OSDS" -ge 2 ]; then
            stall_min=$(( (P3_FAULT_S - 2) * 1000 ))
            if [ "$stall_min" -gt 8000 ]; then stall_min=8000; fi
        fi
        local cdown=0
        if [ -s "$res/t9-cluster-down-ms" ]; then cdown=$(cat "$res/t9-cluster-down-ms"); fi
        [[ "$cdown" =~ ^[0-9]+$ ]] || cdown=0
        st=$(p3_py stall --log "$serial" --min-ms "$stall_min" --max-ms "$io_ms" --cluster-ms "$cdown" || true)
    fi
    printf '%s\n' "$st" >> "$res/host.tsv"
    info "$(printf '%s' "$st" | tr '\t' ' ')"
}

p3_report() {
    p3_lab
    local res; res=$(p3_res)
    if p2_dry; then echo "would print the verdict table from $res/serial.log and $res/host.tsv"; return 0; fi
    [ -f "$res/serial.log" ] || die "no serial log in $res"
    [ -f "$res/host.tsv" ] || : > "$res/host.tsv"
    cp "$(p3_plan_path)" "$res/plan.json"
    local rc=0
    p3_py verdict --plan "$res/plan.json" --log "$res/serial.log" --host "$res/host.tsv" --out "$res/report.txt" --json "$res/report.json" || rc=$?
    info "report: $res/report.txt"
    return "$rc"
}

# ----------------------------------------------------------------------------------------------------------------------------
# main
# ----------------------------------------------------------------------------------------------------------------------------
p3_init() {
    p2_init "$@"
    p3_defaults
    p3_validate
    # the shared machine is often so loaded that the lab VM (nice 19) needs longer than 10 s to answer an ssh banner
    local i
    for i in "${!P2_SSH[@]}"; do
        if [ "${P2_SSH[$i]}" = "ConnectTimeout=10" ]; then P2_SSH[i]="ConnectTimeout=$P3_SSH_CONNECT_S"; fi
    done
}

# ssh to the lab VM with a retry when ssh itself fails (exit 255: the VM was too busy to answer); a command that really fails is not repeated
p3_vmx() {
    local n=0 rc=0
    while :; do
        if "${P2_SSH[@]}" "$@"; then return 0; else rc=$?; fi
        if [ "$rc" = 255 ] && [ "$n" -lt 3 ]; then n=$((n + 1)); info "ssh to the lab VM failed (busy?); retry $n of 3"; sleep $((n * 15)); continue; fi
        return "$rc"
    done
}

p3_cleanup_call() {
    local a=()
    if p2_dry; then a+=(-n); fi
    "$p3_here/cleanup.sh" "${a[@]+"${a[@]}"}"
}

p3_usage() { sed -n '4,22p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2; }

p3_main() {
    p3_init "$@"
    local cmd=${P2_ARGS[0]:-}
    [ -n "$cmd" ] || p3_usage
    p3_lab
    case "$cmd" in
        preflight) p3_preflight;;
        t0) p3_preflight; p3_t0;;
        prep) p3_prep;;
        boot) p3_boot;;
        verify) p3_verify;;
        report) p3_report;;
        cleanup) p3_cleanup_call;;
        selfcheck-plan) p3_mklab; p3_plan_file; echo;;
        all)
            local rc=0
            p3_preflight
            # the cleanup runs whatever happens next: a failed step, a die(), a signal
            if [ "$P3_KEEP" != 1 ]; then trap 'p3_cleanup_call || true' EXIT; fi
            { p3_t0 && p3_prep && p3_boot && p3_verify; } || rc=$?
            p3_report || rc=$?
            if [ "$P3_KEEP" != 1 ]; then
                trap - EXIT
                p3_cleanup_call || rc=$?
            fi
            exit "$rc";;
        -h|--help|help) p3_usage;;
        *) die "unknown command '$cmd'";;
    esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    p3_main "$@"
fi
