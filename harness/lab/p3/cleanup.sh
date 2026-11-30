#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Phase 3 WinPE smoke test: delete everything the run made, and print what was deleted.
#
#   cleanup.sh [-n] [--purge-all]
#
#   -n, --dry-run   print what would be deleted, change nothing
#   --purge-all     also delete the results (logs, serial log, report, screenshots) and the run directory itself
#
# In order:
#   1. the guest: a QEMU whose command line carries this run's name (wrp3-<runid>) is powered off; nothing else is ever signalled
#   2. the cluster: every client.wrtest-p3-* user and every wrtest-p3-* image in the lab pool (snapshots purged first), any of them
#      still mapped by krbd is unmapped first; the key files in the lab's key directory (users.sh delete does the work)
#   2b. the OSD daemons of the lab cluster: any that is stopped (an interrupted T9 fault) is started again
#   3. the lab VM: ~/w/p3-run (the wr-rbd build, the keyring copy, an export, the staged sources)
#   4. the toolbox: p3-prep-* directories (the keyring copy, the signed package, the prepared guest image); a private key is looked
#      for first and reported (the signing step already shredded it: there must be none)
#   5. the run directory: the guest image and its firmware variables, the serial log copy, the stage copies, the plan, the decoy key,
#      the image id, the script copy and the certificate. The results of the run stay (logs, serial log, report, screenshots), unless
#      --purge-all.
# Only fixed names are removed (no recursive delete of a variable), only below P3_DIR and only when P3_DIR carries the marker file; the
# cluster side only touches names that start with wrtest-p3-. It is safe to run twice, and after a crash at any point.
# Exit status: 0 everything that exists was deleted and nothing is left; 1 something is left (listed).
set -euo pipefail

c_here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=run-smoke.sh
. "$c_here/run-smoke.sh"

c_left=0
c_report=""

c_say() { # a line of the report (printed now, kept for the report file)
    printf '%s\n' "$*"
    c_report="$c_report$*
"
}

c_size() { # PATH -> human size
    du -sh -- "$1" 2>/dev/null | cut -f1 || echo "?"
}

# delete one fixed path below P3_DIR
c_rm() { # PATH (a file or a directory, below P3_DIR)
    local p=$1
    case "$p" in "$P3_DIR"/*) ;; *) die "internal: refusing to delete '$p': not below $P3_DIR";; esac
    [ -e "$p" ] || [ -L "$p" ] || return 0
    local sz
    sz=$(c_size "$p")
    if p2_dry; then c_say "would delete $p ($sz)"; return 0; fi
    # the private key of the throwaway certificate is overwritten first (best effort), wherever it sits
    if [ -d "$p" ]; then
        local k
        while IFS= read -r k; do shred -u -n 1 -- "$k" 2>/dev/null || rm -f -- "$k"; done < <(find "$p" -name 'test.key' -type f 2>/dev/null)
        rm -rf -- "${p:?}"
    else
        rm -f -- "$p"
    fi
    if [ -e "$p" ]; then c_say "NOT deleted: $p"; c_left=1; else c_say "deleted $p ($sz)"; fi
}

c_stop_guest() {
    local pf=$P3_DIR/run/qemu.pid pid name
    name=wrp3-$(p3_runid)
    [ -f "$pf" ] || return 0
    pid=$(cat "$pf" 2>/dev/null || true)
    if [ -n "$pid" ] && [ -d "/proc/$pid" ] && grep -q -a "$name" "/proc/$pid/cmdline" 2>/dev/null; then
        if p2_dry; then c_say "would stop the guest $name (pid $pid)"; return 0; fi
        if [ -S "$P3_DIR/run/qmp.sock" ]; then P3_RUN=$P3_DIR/run p3_qmp quit >/dev/null 2>&1 || true; fi
        local w=0
        while [ -d "/proc/$pid" ] && [ "$w" -lt 20 ]; do sleep 1; w=$((w + 1)); done
        if [ -d "/proc/$pid" ] && grep -q -a "$name" "/proc/$pid/cmdline" 2>/dev/null; then kill "$pid" 2>/dev/null || true; sleep 2; fi
        if [ -d "/proc/$pid" ] && grep -q -a "$name" "/proc/$pid/cmdline" 2>/dev/null; then c_say "the guest $name (pid $pid) is STILL RUNNING"; c_left=1; else c_say "stopped the guest $name (pid $pid)"; fi
    fi
}

# every wrtest-p3-* user and image of the lab pool, and nothing else
c_cluster() {
    if p2_dry; then
        c_say "would delete every client.wrtest-p3-* user and every $LAB_POOL/wrtest-p3-* image (and unmap any of them), via users.sh delete"
        return 0
    fi
    if [ -z "$(p2_vm_pid || true)" ] || ! p2_ssh_ok; then
        c_say "the lab cluster VM is not reachable: the wrtest-p3-* user and image could not be checked (run again when it is up)"
        c_left=1
        return 0
    fi
    local img user names=() mapped
    # krbd mappings of our images
    # JSON, not the table: the table has a namespace column that is empty for most images, and an empty cell shifts every field after it
    mapped=$(p3_vmx "sudo rbd showmapped --format json 2>/dev/null | jq -r '.[] | select(.name | startswith(\"wrtest-p3-\")) | .device'" 2>/dev/null || true)
    for img in $mapped; do
        if p3_vmx "sudo rbd unmap $img" >/dev/null 2>&1; then c_say "unmapped $img"; else c_say "could not unmap $img"; c_left=1; fi
    done
    for img in $(p3_vmx "sudo rbd ls $LAB_POOL 2>/dev/null | grep '^wrtest-p3-' || true" 2>/dev/null); do names+=("$img"); done
    for user in $(p3_vmx "sudo ceph auth ls -f json 2>/dev/null | jq -r '.auth_dump[].entity' | grep '^client[.]wrtest-p3-' || true" 2>/dev/null); do
        user=${user#client.}
        case " ${names[*]:-} " in *" $user "*) ;; *) names+=("$user");; esac
    done
    for img in "${names[@]+"${names[@]}"}"; do
        if LAB_DIR=$LAB_DIR "$p2_here/users.sh" delete "$img" >/dev/null 2>&1; then c_say "deleted image $LAB_POOL/$img and user client.$img (and its key files)"; else c_say "could not delete $img (users.sh delete failed)"; c_left=1; fi
    done
    [ "${#names[@]}" -gt 0 ] || c_say "no wrtest-p3-* image or user was left on the cluster"
    # prove it
    if [ -n "$(p3_vmx "sudo rbd ls $LAB_POOL 2>/dev/null | grep '^wrtest-p3-' || true" 2>/dev/null)" ]; then c_say "an image wrtest-p3-* is STILL on the cluster"; c_left=1; fi
    if [ -n "$(p3_vmx "sudo ceph auth ls -f json 2>/dev/null | jq -r '.auth_dump[].entity' | grep '^client[.]wrtest-p3-' || true" 2>/dev/null)" ]; then c_say "a user client.wrtest-p3-* is STILL on the cluster"; c_left=1; fi
    for user in "$LAB_DIR"/keys/client.wrtest-p3-*; do
        if [ -e "$user" ]; then rm -f -- "$user"; c_say "deleted key file $(basename "$user")"; fi
    done
}

# a T9 fault that was interrupted (a signal, a crash of the script, a failed start) leaves OSD daemons of the shared lab cluster stopped: start them
c_osds() {
    if p2_dry; then c_say "would start every OSD daemon of the lab cluster that is stopped (left by an interrupted T9 fault)"; return 0; fi
    if [ -z "$(p2_vm_pid || true)" ] || ! p2_ssh_ok; then return 0; fi    # c_cluster has said so
    local js id ids
    js=$(p3_vmx "sudo ceph orch ps --daemon_type osd --format json" 2>/dev/null || true)
    if ! printf '%s' "$js" | jq -e 'type == "array"' >/dev/null 2>&1; then
        c_say "could not read the state of the OSD daemons: check by hand that none is stopped (ceph orch ps --daemon_type osd)"
        c_left=1
        return 0
    fi
    ids=$(printf '%s' "$js" | jq -r '.[] | select(.status_desc == "stopped") | .daemon_id' | grep -E '^[0-9]+$' || true)
    if [ -z "$ids" ]; then c_say "no OSD daemon of the lab cluster is stopped"; return 0; fi
    for id in $ids; do
        if p3_osds_start "$id"; then c_say "started osd.$id again (it was left stopped)"; else c_say "could not start osd.$id: START IT BY HAND (ceph orch daemon start osd.$id)"; c_left=1; fi
    done
}

c_labvm() {
    if p2_dry; then c_say "would delete ~/w/p3-run in the lab VM (wr-rbd build, keyring copy, export, staged sources)"; return 0; fi
    if [ -z "$(p2_vm_pid || true)" ] || ! p2_ssh_ok; then return 0; fi
    if p3_vmx '[ -d ~/w/p3-run ]' 2>/dev/null; then
        if p3_vmx 'rm -rf ~/w/p3-run'; then c_say "deleted ~/w/p3-run in the lab VM"; else c_say "could not delete ~/w/p3-run in the lab VM"; c_left=1; fi
    fi
}

c_toolbox() {
    if p2_dry; then c_say "would delete the p3-prep-* directories of the toolbox (after looking for a private key)"; return 0; fi
    local words=() keys left
    if [ -n "$P3_TOOLBOX_SSH" ]; then
        read -r -a words <<< "$P3_TOOLBOX_SSH"
        if ! "${words[@]}" true >/dev/null 2>&1; then c_say "the toolbox is not reachable: its p3-prep-* directories could not be checked"; c_left=1; return 0; fi
        keys=$("${words[@]}" "find . -maxdepth 4 -path './p3-prep-*' -name test.key 2>/dev/null | wc -l")
        c_say "private keys found in the toolbox before deleting: ${keys//[[:space:]]/} (the signing step shreds the key: 0 is the right answer)"
        if "${words[@]}" "ls -d p3-prep-* >/dev/null 2>&1"; then
            left=$("${words[@]}" "for d in p3-prep-*; do find \"\$d\" -name test.key -type f -exec shred -u -n 1 {} + 2>/dev/null; rm -rf \"\$d\"; done; ls -d p3-prep-* 2>/dev/null | wc -l")
            if [ "${left//[[:space:]]/}" = 0 ]; then c_say "deleted the p3-prep-* directories of the toolbox"; else c_say "p3-prep-* directories are STILL in the toolbox"; c_left=1; fi
        else
            c_say "no p3-prep-* directory in the toolbox"
        fi
    fi
}

c_rundir() {
    c_stop_guest
    local f
    for f in run stage-src tb-stage p3vm.sh decoy-key image-id plan.json state; do c_rm "$P3_DIR/$f"; done
    for f in "$P3_DIR"/p3-prep-*; do [ -e "$f" ] && c_rm "$f"; done
    # the guest's files may also have been left by a crashed run under another name
    c_rm "$P3_DIR/logs/guest.img.sha256"
    return 0
}

c_main() {
    local purge=0 a
    p3_init "$@"
    for a in "${P2_ARGS[@]+"${P2_ARGS[@]}"}"; do
        case "$a" in
            --purge-all) purge=1;;
            *) die "unknown option $a";;
        esac
    done
    p3_lab
    if [ ! -d "$P3_DIR" ]; then info "nothing to do: $P3_DIR does not exist"; return 0; fi
    [ -f "$P3_DIR/$p3_marker" ] || die "$P3_DIR has no marker file ($p3_marker): not a run directory of this tool, nothing deleted"
    c_say "cleanup of $P3_DIR (run $(p3_runid))"
    c_cluster
    c_osds
    c_labvm
    c_toolbox
    c_rundir
    local res
    res=$(p3_res)
    if [ "$purge" = 1 ]; then
        c_rm "$P3_DIR/results"; c_rm "$P3_DIR/logs"; c_rm "$P3_DIR/runid"; c_rm "$P3_DIR/.boot.lock"; c_rm "$P3_DIR/$p3_marker"
        if ! p2_dry; then
            if rmdir "$P3_DIR" 2>/dev/null; then c_say "deleted $P3_DIR"; else c_say "$P3_DIR is not empty: $(find "$P3_DIR" -mindepth 1 -maxdepth 1 | tr '\n' ' ')"; c_left=1; fi
        fi
    else
        c_say "kept: $res (logs, serial log, report, screenshots; no key, no image, no certificate)"
        if ! p2_dry; then
            mkdir -p "$res"
            printf '%s' "$c_report" > "$res/cleanup-report.txt"
        fi
    fi
    if [ "$c_left" = 0 ]; then c_say "CLEANUP COMPLETE: nothing of the run is left but the results"; else c_say "CLEANUP INCOMPLETE: see the lines above"; fi
    if [ "$purge" = 0 ] && [ "$c_left" = 0 ] && ! p2_dry; then
        # the report above is written; the next run gets a run id (and a results directory) of its own
        printf '%s' "$c_report" > "$res/cleanup-report.txt"
        rm -f "$P3_DIR/runid"
    fi
    return "$c_left"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    c_main "$@"
fi
