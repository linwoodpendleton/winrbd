#!/bin/bash
# SPDX-License-Identifier: MIT
# drive-lib.sh - Phase 5 part A step 2: helpers of the host-side scripts that m2-run.sh --drive / p4b-pxe.sh --drive run while a guest is up (h1-drive.sh, which also drove the Driver Verifier run H3 with the guest image of that run, h2-drive.sh, h2t-drive.sh, s-drive.sh, smoke-drive.sh).
# Sourced, never run. The environment is the one m2-run.sh gives the script: P5_SSH_PORT, P5_KEY, P5_GUEST_USER, P5_OUT, P5_QMP, P5_PIDF, P5_NAME, P5_SECS, P5_HERE (the harness/lab/p4 directory).
# shellcheck shell=bash
D5=$(cd "$P5_HERE/../p5" && pwd)
SSHO=(-i "$P5_KEY" -p "$P5_SSH_PORT" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=8)
mkdir -p "$P5_OUT/guest"

stamp() { date -u +%FT%TZ; }
say() { echo "$(stamp) drive: $*"; }
# g_ssh CMD...: a command line for the guest's login shell (PowerShell on this image: use `powershell -NoProfile -Command "..."` or a script file for anything but a plain program call) (a limit of its own: a guest under memory pressure answers slowly)
g_ssh() { timeout "${G_TIMEOUT:-180}" ssh "${SSHO[@]}" "$P5_GUEST_USER@127.0.0.1" "$@"; }
g_put() { local dest=${*: -1}; set -- "${@:1:$(($# - 1))}"; timeout 300 scp -q -i "$P5_KEY" -P "$P5_SSH_PORT" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$@" "$P5_GUEST_USER@127.0.0.1:$dest"; }
g_get() { timeout 300 scp -q -i "$P5_KEY" -P "$P5_SSH_PORT" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$P5_GUEST_USER@127.0.0.1:$1" "$2"; }
# g_ps SCRIPT [ARGS...]: a script of C:\lab\p5 (copied there by g_tools)
g_ps() { local s=$1; shift; g_ssh "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\p5\\$s $*"; }
# g_detach 'COMMAND LINE': start it outside the ssh session (h-detach.ps1); the line is run as given
g_detach() { g_ssh "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\p5\\h-detach.ps1 -Cmd '$1'"; }
# g_tools: copy the lab tools and the helper scripts into the guest and build the two tools there
g_tools() {
    g_ssh 'powershell -NoProfile -Command "New-Item -Force -ItemType Directory C:\lab\p5 | Out-Null"' || return 1
    g_put "$D5"/guest/wrbverify.cs "$D5"/guest/wrbmem.cs "$D5"/guest/h-setup.ps1 "$D5"/guest/h-detach.ps1 "$D5"/guest/h-facts.ps1 "$D5"/guest/h-has.ps1 C:/lab/p5/ || return 1
    g_ps h-setup.ps1
}
guest_alive() { p3b_alive_pid "$P5_PIDF" "$P5_NAME"; }
p3b_alive_pid() { local p; [ -f "$1" ] || return 1; p=$(cat "$1" 2>/dev/null) || return 1; [ -r "/proc/$p/cmdline" ] && tr '\0' ' ' < "/proc/$p/cmdline" | grep -q -- "-name $2 "; }
# guest_down_event: the guest asked for a reset or a power-off (QMP event), or QEMU is gone
guest_down_event() { grep -q '"SHUTDOWN"' "$P5_OUT/shots/qmp-events.txt" 2>/dev/null || ! guest_alive; }
# the guest's own clock against this box's, in seconds (guest minus box), measured around one ssh call
clock_offset() {
    local a b g
    a=$(date +%s.%N); g=$(g_ssh 'powershell -NoProfile -Command "[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()"' | tr -d '\r\n '); b=$(date +%s.%N)
    awk -v a="$a" -v b="$b" -v g="$g" 'BEGIN{ printf "%.3f\n", g/1000 - (a+b)/2 }'
}
# ts_driver_log: every new line of driver.log with the box's clock in front (seconds since the epoch), into driver-ts.log: the injections of the fault scripts are box times
ts_driver_log() {
    ( tail -n +1 -F "$P5_OUT/driver.log" 2>/dev/null | while IFS= read -r l; do printf '%s %s\n' "$(date +%s.%N)" "$l"; done > "$P5_OUT/driver-ts.log" ) &
    TS_PID=$!
}
stop_ts() { [ -z "${TS_PID:-}" ] || { pkill -P "$TS_PID" 2>/dev/null; kill "$TS_PID" 2>/dev/null; }; }
# wait_line FILE-IN-GUEST PATTERN SECS: poll the guest file for a line
wait_line() {
    local f=$1 pat=$2 n=$3 i
    for ((i = 0; i < n; i += 10)); do
        if g_ssh "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\p5\\h-has.ps1 -File '$f' -Text '$pat'" >/dev/null 2>&1; then return 0; fi
        guest_down_event && return 2
        sleep 10
    done
    return 1
}
# pull_tail FILE LINES OUT: append the last lines of a guest file (the part the host has not seen is NOT tracked: logs are fetched whole at the end; this is the heartbeat)
pull_tail() { g_ssh "powershell -NoProfile -Command \"Get-Content -Tail $2 $1\"" 2>/dev/null | tr -d '\r' | tail -n "$2"; }
