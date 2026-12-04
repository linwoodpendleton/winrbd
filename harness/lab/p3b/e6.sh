#!/bin/bash
# SPDX-License-Identifier: MIT
# e6.sh - E6, the failure cases, on the lab box. The guest runs the lab-serial build of the driver (the driver's log lines on COM2: W11_DRIVER_LOG=1) and,
# for the fault cases, Driver Verifier; the guest's lab NIC is captured for the polite close (W11_PCAP=1).
#
#   e6.sh lowres NAME [N]      configure and restart the adapter N times (default 8) with the throwaway user NAME's key: under Driver Verifier's random low-resources
#                              simulation an allocation of the attach fails; what each try did and the driver's line for it. Stops at the first try that finds the disk
#   e6.sh wrongkey NAME        the adapter configured with a well-formed key that is nobody's: no disk, the driver's line must say authentication failed
#   e6.sh readonly NAME        the user's OSD capability set to read only, the adapter restarted (a new session): the open must be refused (WR_E_OSD_PERM)
#   e6.sh blocklist NAME       a write load; after 25 s the guest's address is put on the cluster's blocklist for 40 s: what the driver, the SCSI side and Windows do
#   e6.sh drop                 with the disk idle and open by nobody: a firewall DROP of the monitor's address, then a detach; the time it takes, the service state, the log
#   e6.sh pcap SINCE           the FIN and RST packets of the guest's connections after SINCE (the pcap's clock: `date -u +%T`), for the polite close of a detach
# NAME is a throwaway user and image made with cluster.sh create (key type aes) that the guest has the driver package for (run.sh guest-stage LabRelease and guest-sign
# LabRelease; the adapter node by run.sh attach). Nothing here keeps a key: the key files are shredded by attach.ps1.
# shellcheck disable=SC2016  # the guest commands are PowerShell: their $ must reach the guest
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "$HERE/lib.sh"
p3b_need_box
PKG='C:\lab\p3b\pkg\LabRelease'
LOG=$P3B_RAM/w11/driver.log
cd "$HERE" || exit 1
nlog() { tr -d '\r' < "$LOG" | grep -ac winrbd; }
newlog() { tr -d '\r' < "$LOG" | grep -a winrbd | tail -n +$(($1 + 1)); }
attach_try() { # NAME KEYFILE: the key file on this machine goes into the guest and attach.ps1 reads and deletes it; prints the last line
    ./w11.sh put "$2" "C:/lab/p3b/$1.keyring" || return 1
    ./run.sh guest attach.ps1 -Pkg "$PKG" -Monitors 10.77.0.10 -User "wrtest-p3b-$1" -Image "wrtest-p3b-$1" -KeyFile "C:\\lab\\p3b\\$1.keyring" -BlockSize 512 -WaitS "${3:-30}" 2>&1 | tail -n 1 | cut -c1-120
}
case ${1:-} in
  lowres)
    n=${3:-8}; key=$(./cluster.sh keyfile "${2:?NAME}")
    for i in $(seq 1 "$n"); do
        b=$(nlog); out=$(attach_try "$2" "$key" 30); echo "try $i: $out"; newlog "$b" | sed 's/^/    /'
        case $out in *"attach PASS"*) break ;; esac
    done ;;
  wrongkey)
    name=${2:?NAME}; b=$(nlog)
    decoy=$(python3 -I "$HERE/../p3/check-serial.py" decoy-key 2>/dev/null || python3 -I "$HERE/check-serial.py" decoy-key)
    kf=$P3B_RAM/keys/decoy.keyring; mkdir -p "$P3B_RAM/keys"
    ( umask 077; printf '[client.wrtest-p3b-%s]\n\tkey = %s\n' "${name#wrtest-p3b-}" "$decoy" > "$kf" )
    attach_try "${name#wrtest-p3b-}" "$kf" 50; shred -u "$kf"
    echo "--- the driver's lines"; newlog "$b" ;;
  readonly)
    name=${2:?NAME}; n=${name#wrtest-p3b-}; b=$(nlog)
    ./lab-vm.sh ssh "sudo ceph auth caps client.wrtest-p3b-$n mon 'profile rbd' osd 'allow r pool=winrbd'" | tail -n 1
    ./w11.sh ssh 'C:\lab\p3b\bin\devcon.exe restart root\winrbd | Select -Last 1; C:\lab\p3b\bin\rbdsmoke.exe find --wait 60 --step ro-find | Select -Last 1'
    echo "--- the driver's lines"; newlog "$b"
    ./lab-vm.sh ssh "sudo ceph auth caps client.wrtest-p3b-$n mon 'profile rbd' osd 'profile rbd pool=winrbd'" | tail -n 1 ;;
  blocklist)
    name=${2:?NAME}; n=${name#wrtest-p3b-}
    attach_try "$n" "$(./cluster.sh keyfile "$n")" 60
    ./w11.sh ssh 'C:\lab\p3b\bin\rbdsmoke.exe online --step bl-online | Select -Last 1'
    b=$(nlog); out=$P3B_RAM/blocklist-guest.txt; : > "$out"
    ./w11.sh ssh '& C:\tools\diskspd\amd64\diskspd.exe -b64K -w100 -t1 -o4 -d110 -Sh -L -f256M "#1" 2>&1 | Out-String -Width 200' > "$out" 2>&1 &
    gp=$!
    sleep 25; echo "blocklist add at $(date -u +%T)"
    ./lab-vm.sh ssh "sudo ceph osd blocklist add 10.77.0.97 40" | tail -n 1
    wait "$gp"
    echo "--- the guest's load (diskspd): the first lines, and how many 'transferred 0 bytes' warnings"
    tr -d '\r' < "$out" | grep -v '^$' | grep -ac 'transferred 0 bytes' ; tr -d '\r' < "$out" | grep -i 'total:' | head -n 3
    echo "--- the driver's lines"; newlog "$b"
    ./w11.sh ssh 'C:\lab\p3b\bin\rbdsmoke.exe scsi --expect any --step bl-after | Select -First 3; Get-Disk | ft Number,FriendlyName,OperationalStatus,HealthStatus | Out-String -Width 200' ;;
  drop)
    b=$(nlog)
    ./w11.sh ssh 'C:\lab\p3b\bin\rbdsmoke.exe find --wait 60 --step dr-find | Select -Last 1; C:\lab\p3b\bin\rbdsmoke.exe hash --ranges 0:4096 --io 0 --step dr-read | Select -Last 1'
    echo "DROP rule on at $(date -u +%T)"
    ./w11.sh ssh 'New-NetFirewallRule -DisplayName p3b-drop -Direction Outbound -Action Block -RemoteAddress 10.77.0.10 | Out-Null; Start-Sleep 6; Test-NetConnection 10.77.0.10 -Port 3300 -WarningAction SilentlyContinue | % { "a new connection to the monitor succeeded=" + $_.TcpTestSucceeded }'
    echo "detach at $(date -u +%T)"
    ./w11.sh ssh 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\lab\p3b\detach.ps1; sc.exe query winrbd | Select-String STATE'
    ./w11.sh ssh 'Remove-NetFirewallRule -DisplayName p3b-drop; verifier /query | Select-String -Context 0,8 "MODULE: winrbd"'
    echo "--- the driver's lines (a quarantined slot would say: close did not complete in time)"; newlog "$b" ;;
  pcap)
    tcpdump -nn -tttt -r "$P3B_RAM/w11/lab.pcap" 'tcp[tcpflags] & (tcp-fin|tcp-rst) != 0 and host 10.77.0.97' 2>/dev/null | awk -v t="${2:?SINCE}" '$2 >= t' | cut -c1-150 ;;
  *) sed -n '2,19p' "$0"; exit 2 ;;
esac
