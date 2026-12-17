#!/bin/bash
# SPDX-License-Identifier: MIT
# m2-run.sh - Phase 4 part A, milestone 2: boot one QEMU guest from a Windows image that has winrbd.sys injected as a boot-start driver (inject.ps1),
# and record how far it gets. One guest per run, in the lab box's RAM disk, under the VM guard; at most 3 hours (--secs is capped).
#
#   m2-run.sh --mode ivshmem --disk RAW --out DIR [options]     E-C: the firmware reads the image through a virtio-blk disk that stock Windows has no
#                                                                 driver for; the same file is mapped into the guest as the PCI memory region of an
#                                                                 ivshmem device, which is what the driver (ExpMode 2) serves as the disk. The system
#                                                                 volume is then reachable ONLY through winrbd.sys.
#   m2-run.sh --mode local   --disk QCOW2 --out DIR [options]   E-A: the image on an AHCI disk (stock Windows reads it by itself); winrbd.sys is a
#                                                                 boot-start driver of a system that does not depend on it (the control)
#
#   m2-run.sh --mode pxe --image NAME --user U --key-file F --out DIR [--opt readahead=0 ...] [options]
#                                                                E-B: NO local disk at all. The firmware (OVMF + iPXE, PXE from QEMU's own TFTP) reads the image of the pool
#                                                                winrbd-boot as `sanboot rbd://`; Windows loses that disk and gets it again through winrbd.sys over WSK from
#                                                                the same image (the injected image names itself in its Parameters key). The whole Phase 4 path, in QEMU.
#   options: --secs N (900)  --every S (3: a screendump every S seconds, kept when the screen changed)  --mem MB (8192)  --cpus N (4)
#            --shutdown S (Phase 4 part B: after the collect, ask the guest for a CLEAN shutdown over ssh and wait up to S seconds for its power-off: the flush path of the driver and a
#                          cold start from a cleanly stopped system; the time is in shutdown.txt. Without it the guest is stopped like a power cut)
#            --kd-socket PATH (Phase 4 part C: COM1 is a CLIENT of this unix socket, which a second guest serves (../p3b/w11.sh with W11_KD_SOCKET, started first): the kernel debugger runs there: the guest's
#                          BCD must have been made with `p4b-image.sh --kd`; the firmware's COM1 text then goes to the debugger, and iPXE's console is read from COM2's driver.log as usual)
#            --login PWFILE (Phase 5 part A, design 30.3): after the facts were collected, log in AT THE CONSOLE: the screen sampler gets the key script of keys.cmd (a frame of the lock screen, a key to
#                          leave it, a frame of the sign-in, the password typed from PWFILE (a mode-600 file on this box: it is read by the sampler, never logged or copied), Enter, a frame of the desktop, and
#                          one more later); guest/login-facts.ps1 then says over ssh whether a console session of that user is active with a shell. The frames are in shots/ (01 to 04)
#            --extra SCRIPT[,SCRIPT...] (Phase 5 part A) more guest scripts of this tree's harness/lab/p5/guest or p4/guest, copied into the guest and run over ssh right after the collect; each output goes to guest/<script name>.txt
#            --drive SCRIPT [--drive-secs N] (Phase 5 part A step 2) a host-side bash script that drives the running guest for at most N seconds (workloads over ssh, faults on the lab cluster), its environment names the
#                          way in (P5_SSH_PORT, P5_KEY, P5_GUEST_USER, P5_OUT, P5_QMP, P5_PIDF, P5_NAME, P5_SECS, P5_HERE); its output is drive.log in DIR
#            --scratch RAW (Phase 5 part C, design 31.1) a local scratch disk (a raw file below the RAM disk, an AHCI disk with the serial P5SCRATCH) for a trace file that has to survive the loss of the network system disk
#            --mon HOSTS (Phase 5 part C, design 31.4) the monitors of the iPXE script, ip[:port][,ip[:port]...] (default 10.77.0.10:3300; three of them for the monitor failover run)
#            --kdnet-nic (Phase 5 part C, design 31.10) a THIRD e1000e on its own user-mode network (no forward, MAC 52:54:00:77:14:97, PCI slot 6: busparams 0.6.0) for kernel debugging over the network (KDNET);
#                          the image's BCD must have been made with `p5-image.sh --kd-net` naming that slot; the guest's UDP goes out through the host's NAT to the debugger machine
#            --hold S (after the first collect, wait S seconds and collect again)  --no-shm (ivshmem mode without the shared memory device: the control)  --label TEXT
# Output in DIR: command.txt, serial1.log (COM1), driver.log (COM2: the lab-serial driver's lines, each with the time since boot), shots/*.png,
# shots/shots.txt, shots/qmp-events.txt, guest/ (when ssh answered). Nothing else is kept; the disk is the caller's to delete.
set -u -o pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../p3b/lib.sh"
p3b_need_box
kdnic=0 extra="" scratch="" mons=10.77.0.10:3300 login="" drive="" drivesecs=0 ipxe_opts=() image="" user="" keyf="" ipxe_dir="$P3B_RAM/p4/q/ipxe" ip=10.77.0.97 hold=0 shutdown=0 noshm=0 kdsock="" mode="" disk="" out="" secs=900 every=3 mem=8192 cpus=4 label=""
while [ $# -gt 0 ]; do case $1 in
  --mode) mode=$2; shift 2;; --disk) disk=$2; shift 2;; --out) out=$2; shift 2;; --secs) secs=$2; shift 2;; --every) every=$2; shift 2;;
  --opt) ipxe_opts+=(--opt "$2"); shift 2;; --image) image=$2; shift 2;; --user) user=$2; shift 2;; --key-file) keyf=$2; shift 2;; --ipxe-dir) ipxe_dir=$2; shift 2;; --ip) ip=$2; shift 2;;
  --no-shm) noshm=1; shift;; --kdnet-nic) kdnic=1; shift;; --kd-socket) kdsock=$2; shift 2;; --hold) hold=$2; shift 2;; --shutdown) shutdown=$2; shift 2;; --mem) mem=$2; shift 2;; --cpus) cpus=$2; shift 2;; --label) label=$2; shift 2;; --login) login=$2; shift 2;; --drive) drive=$2; shift 2;; --drive-secs) drivesecs=$2; shift 2;; --extra) extra=$2; shift 2;; --scratch) scratch=$2; shift 2;; --mon) mons=$2; shift 2;;
  *) p3b_die "unknown option $1";; esac; done
[ -n "$mode" ] && [ -n "$out" ] && { [ -n "$disk" ] || [ "$mode" = pxe ]; } || p3b_die "usage: see the header"
[[ $secs =~ ^[0-9]{1,6}$ && $hold =~ ^[0-9]{1,6}$ && $every =~ ^[0-9]{1,4}$ ]] || p3b_die "--secs, --hold and --every are whole numbers of seconds"
# the cap counts everything a run can wait for: the poll (secs), the pause between the two collects (hold) and up to two 300 s collects plus the ssh probe
[[ $drivesecs =~ ^[0-9]{1,6}$ ]] || p3b_die "--drive-secs is a whole number of seconds"
[ $(( secs + hold + drivesecs + 700 )) -le 10800 ] || p3b_die "a guest run is capped at 3 hours: --secs + --hold + 700 s (two collects) must be at most 10800 (--drive-secs counts too)"
[ "$mem" -le 16384 ] || p3b_die "--mem above 16384"
if [ "$mode" != pxe ]; then
    case $(readlink -f "$disk") in "$P3B_RAM"/*) ;; *) p3b_die "the disk must be below $P3B_RAM";; esac
    [ -f "$disk" ] || p3b_die "no disk $disk"
fi
NAME=winrbd-p4m2
D=$P3B_RAM/p4m2
QMP=$D/qmp.sock; PIDF=$D/qemu.pid
B=$P3B_BASE/win11
KEY=$B/ssh/id_ed25519
PORT=22341
MAC1=52:54:00:77:11:97
MAC2=52:54:00:77:12:97
GUEST_USER=${W11_USER:?set W11_USER in p3b.env}
SSH_OPTS=(-i "$KEY" -p "$PORT" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8)
p3b_mac_port_free "$MAC1" "$MAC2" -- "$PORT"
rm -rf "$D"; mkdir -p "$D" "$out/shots"; chmod 700 "$D" "$out"
spid=""
# $D holds the iPXE script with the cephx key (pxe mode): whatever ends this script, QEMU is stopped and $D is deleted ($D is the fixed path above)
cleanup() {
    [ -z "$spid" ] || kill "$spid" 2>/dev/null
    if p3b_pid_alive "$PIDF" "$NAME"; then kill "$(cat "$PIDF")" 2>/dev/null; fi
    rm -rf "$D"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
cp "$B/w11/base-OVMF_VARS.fd" "$D/OVMF_VARS.fd"; chmod 600 "$D/OVMF_VARS.fd"
if [ "$mode" = pxe ]; then
    [ -n "$image" ] && [ -n "$user" ] && [ -n "$keyf" ] || p3b_die "--mode pxe needs --image, --user and --key-file"
    [ -f "$ipxe_dir/ipxe.efi" ] || p3b_die "no $ipxe_dir/ipxe.efi"
    mkdir -m 700 "$D/tftp"; cp "$ipxe_dir/ipxe.efi" "$D/tftp/ipxe.efi"
    # the iPXE run script (it holds the key: mode 600, in $D, deleted with it at the end); the lab NIC is found by its MAC
    "$HERE/../p2/qemu/gen-script.sh" -o "$D/tftp/autoexec.ipxe" --row E-B --ip "$ip" --lab-mac "$MAC2" --user "$user" --mon "$mons" --pool winrbd-boot --image "$image" \
        --key-file "$keyf" --action sanboot --on-fail hold "${ipxe_opts[@]}" || p3b_die "gen-script.sh failed"
    tftp_opts=",tftp=$D/tftp,bootfile=ipxe.efi"; nic1_opts=",romfile=,bootindex=1"
fi
: > "$out/serial1.log"; : > "$out/driver.log"
com1=(-serial "file:$out/serial1.log")
if [ -n "$kdsock" ]; then
    [[ $kdsock =~ ^[A-Za-z0-9/._-]{1,200}$ ]] && case $(readlink -f "$(dirname "$kdsock")") in "$P3B_RAM"/*) ;; *) false;; esac || p3b_die "--kd-socket must be a plain path below $P3B_RAM"
    [ -S "$kdsock" ] || p3b_die "no debug socket $kdsock: start the debugger guest first (../p3b/w11.sh with W11_KD_SOCKET)"
    com1=(-chardev "socket,id=kdc,path=$kdsock" -serial chardev:kdc)
fi
# The AHCI controller comes first in EVERY mode, as in ../p3b/w11.sh: Windows knows a NIC by its place on the PCI bus, and the base image's NICs (the static address of the
# lab NIC is bound to its instance) must sit where they sat when the image was made, or they are new adapters with no address (found out in E-A, design 27.4).
# shellcheck disable=SC2054  # QEMU option values contain commas by design
args=(-name "$NAME" -machine "q35,accel=kvm" -cpu host -smp "$cpus" -m "$mem" -rtc base=utc -display none -vga std
    -qmp "unix:$QMP,server,nowait" "${com1[@]}" -serial "file:$out/driver.log"
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd"
    -drive "if=pflash,format=raw,unit=1,file=$D/OVMF_VARS.fd"
    -device ich9-ahci,id=ahci
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$PORT-:22${tftp_opts:-}" -device "e1000e,netdev=n0,mac=$MAC1${nic1_opts:-}"
    -netdev "socket,id=lab,mcast=230.77.12.1:7712,localaddr=127.0.0.1" -device "e1000e,netdev=lab,mac=$MAC2")
if [ -n "$scratch" ]; then
    case $(readlink -f "$scratch") in "$P3B_RAM"/*) ;; *) p3b_die "--scratch must be below $P3B_RAM";; esac
    [ -f "$scratch" ] || p3b_die "no scratch disk $scratch"
    args+=(-drive "if=none,id=scr,file=$scratch,format=raw" -device "ide-hd,drive=scr,bus=ahci.0,serial=P5SCRATCH")
fi
if [ "$kdnic" = 1 ]; then
    args+=(-netdev "user,id=kdn" -device "e1000e,netdev=kdn,mac=52:54:00:77:14:97,addr=0x6")
fi
case $mode in
  ivshmem)
    fmt=raw; case $disk in *.qcow2) fmt=qcow2; noshm=1 ;; esac    # a qcow2 overlay cannot be mapped: control runs only (virtio-blk, no shared memory)
    gib=$(( $(stat -c %s "$disk") / 1073741824 ))
    if [ "$fmt" = raw ]; then [ $(( gib * 1073741824 )) -eq "$(stat -c %s "$disk")" ] && [ $(( gib & (gib - 1) )) -eq 0 ] || p3b_die "the ivshmem region must be a power of two bytes: $disk is not"; fi
    args+=(-drive "if=none,id=fw,file=$disk,format=$fmt" -device "virtio-blk-pci,drive=fw,bootindex=1")
    # --no-shm: the control without the shared memory device (the driver finds no device; shows whether a hang is the device's or the image's)
    [ "$noshm" = 1 ] || args+=(-object "memory-backend-file,id=shm,size=${gib}G,mem-path=$disk,share=on" -device "ivshmem-plain,memdev=shm"
           -fw_cfg "name=opt/ovmf/X-PciMmio64Mb,string=$(( gib * 4096 ))") ;;
  pxe) ;;
  local)
    args+=(-drive "if=none,id=hd0,file=$disk,format=qcow2,discard=unmap,detect-zeroes=unmap"
           -device "ide-hd,drive=hd0,bus=ahci.0,bootindex=1,serial=WINRBD-LOCAL") ;;
  *) p3b_die "--mode ivshmem|local|pxe" ;;
esac
# -no-reboot -no-shutdown: a reset or a power-off of the guest PAUSES it instead of ending QEMU, so the last frame stays readable and the QMP event says which it was
args+=(-no-reboot -no-shutdown -D "$out/qemu.log" -d guest_errors -daemonize -pidfile "$PIDF")
# the lab box's directories are written as placeholders, so the kept file does not carry the box's layout
{ echo "label: $label"; printf '%q ' qemu-system-x86_64 "${args[@]}"; echo; } |
  sed -e "s#$P3B_RAM#\$P3B_RAM#g" -e "s#$P3B_BASE#\$P3B_BASE#g" -e "s#$HOME#~#g" > "$out/command.txt"
p3b_load > "$out/box-load-before.txt"
p3b_launch "${args[@]}" || exit $?
t0=$(date +%s)
# the sampler owns the QMP connection and is the only reader of QEMU's events (qmp-events.txt: SHUTDOWN, RESET): it must run for as long as anything below waits for one. Phase 5 part C (design 31.2):
# it used to run for --secs only, so a clean shutdown that ended after that was never seen and the run said "no power-off event within S s" for a guest that had powered off
python3 -I "$HERE/shots.py" "$QMP" "$out/shots" "$every" "$(( secs + hold + drivesecs + shutdown + 120 ))" &
spid=$!
sshok=0
while p3b_pid_alive "$PIDF" "$NAME"; do
    t=$(( $(date +%s) - t0 ))
    [ "$t" -ge "$secs" ] && { echo "timeout after $secs s" > "$out/stop-reason.txt"; break; }
    if [ "$sshok" = 0 ] && [ "$t" -ge 20 ] && timeout 25 ssh "${SSH_OPTS[@]}" "$GUEST_USER"@127.0.0.1 'echo ssh-ok-p4' 2>/dev/null | grep -q ssh-ok-p4; then
        sshok=1; echo "$t" > "$out/ssh-up-at.txt"
        mkdir -p "$out/guest"
        # the collect script of THIS tree (not the copy that was injected with the image), so that a better one needs no new image
        scp -q -i "$KEY" -P "$PORT" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$HERE/guest/collect.ps1" "$GUEST_USER"@127.0.0.1:C:/lab/p4/collect.ps1 2>/dev/null || true
        timeout 300 ssh "${SSH_OPTS[@]}" "$GUEST_USER"@127.0.0.1 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\lab\p4\collect.ps1' > "$out/guest/collect.txt" 2>&1 || true
        echo "ssh answered at $t s; facts collected" > "$out/stop-reason.txt"
        for x in ${extra//,/ }; do
            xf=$HERE/guest/$x; [ -f "$xf" ] || xf=$HERE/../p5/guest/$x; [ -f "$xf" ] || continue
            scp -q -i "$KEY" -P "$PORT" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$xf" "$GUEST_USER"@127.0.0.1:C:/lab/p4/"$x" 2>/dev/null || true
            timeout 600 ssh "${SSH_OPTS[@]}" "$GUEST_USER"@127.0.0.1 "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\p4\\$x" > "$out/guest/${x%.ps1}.txt" 2>&1 || true
        done
        if [ "$hold" -gt 0 ]; then    # a second look HOLD seconds after the first (the disk of a late attach, the address of a NIC)
            sleep "$hold"; timeout 300 ssh "${SSH_OPTS[@]}" "$GUEST_USER"@127.0.0.1 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\lab\p4\collect.ps1' > "$out/guest/collect2.txt" 2>&1 || true
            echo "ssh answered at $t s; facts collected, and again $hold s later" > "$out/stop-reason.txt"
        fi
        break
    fi
    if grep -q '"SHUTDOWN"' "$out/shots/qmp-events.txt" 2>/dev/null; then
        echo "the guest asked for a reset or a power-off at $t s: $(grep -m1 '"SHUTDOWN"' "$out/shots/qmp-events.txt" | cut -c1-200)" > "$out/stop-reason.txt"; break
    fi
    sleep 3
done
if [ -n "$drive" ] && [ "$sshok" = 1 ] && p3b_pid_alive "$PIDF" "$NAME"; then
    # Phase 5 part A step 2 (design 30.9): a host-side script drives the running guest (workloads over ssh, faults on the lab cluster) for at most --drive-secs; the guest is
    # stopped as usual afterwards. The script gets the way into the guest in its environment and writes into $out; its output is $out/drive.log.
    [ -f "$drive" ] || p3b_die "--drive: no script $drive"
    echo "drive start $(date -u +%FT%TZ)" > "$out/drive-times.txt"
    P5_SSH_PORT=$PORT P5_KEY=$KEY P5_GUEST_USER=$GUEST_USER P5_OUT=$out P5_QMP=$QMP P5_PIDF=$PIDF P5_NAME=$NAME P5_SECS=$drivesecs P5_HERE=$HERE \
        timeout "$(( drivesecs + 300 ))" bash "$drive" > "$out/drive.log" 2>&1
    drc=$?
    echo "drive end $(date -u +%FT%TZ), exit $drc" >> "$out/drive-times.txt"
fi
if [ -n "$login" ] && [ "$sshok" = 1 ] && p3b_pid_alive "$PIDF" "$NAME"; then
    [ -f "$login" ] && [ "$(stat -c %a "$login")" = 600 ] || p3b_die "--login: $login must be a mode-600 file"
    # the frame sampler owns the one QMP connection: it takes this script (shots.py: keys.cmd) and keeps taking frames while it runs; the password file is read there
    printf '%s\n' 'wait 3' 'shot 01-lock-screen' 'key spc' 'wait 8' 'shot 02-signin' "typefile $login" 'key ret' 'wait 40' 'shot 03-desktop' 'wait 25' 'shot 04-desktop-later' > "$out/shots/keys.cmd"
    for _ in $(seq 1 120); do [ "$(wc -l < "$out/shots/keys.done" 2>/dev/null || echo 0)" -ge 11 ] && break; sleep 2; done
    scp -q -i "$KEY" -P "$PORT" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$HERE/guest/login-facts.ps1" "$GUEST_USER"@127.0.0.1:C:/lab/p4/login-facts.ps1 2>/dev/null || true
    timeout 120 ssh "${SSH_OPTS[@]}" "$GUEST_USER"@127.0.0.1 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\lab\p4\login-facts.ps1' > "$out/guest/login-facts.txt" 2>&1 || true
    cp "$out/shots/keys.done" "$out/login-keys.txt" 2>/dev/null || true
    rm -f "$out/shots/keys.cmd.taken"
fi
if [ "$shutdown" -gt 0 ] && [ "$sshok" = 1 ] && p3b_pid_alive "$PIDF" "$NAME"; then
    ts=$(date +%s)
    timeout 25 ssh "${SSH_OPTS[@]}" "$GUEST_USER"@127.0.0.1 'shutdown /s /t 0' >/dev/null 2>&1 || true
    res="no power-off event within $shutdown s"
    while p3b_pid_alive "$PIDF" "$NAME" && [ $(( $(date +%s) - ts )) -lt "$shutdown" ]; do
        if grep -q '"SHUTDOWN"' "$out/shots/qmp-events.txt" 2>/dev/null; then res="clean power-off after $(( $(date +%s) - ts )) s: $(grep -m1 '"SHUTDOWN"' "$out/shots/qmp-events.txt" | cut -c1-200)"; break; fi
        sleep 2
    done
    echo "$res" > "$out/shutdown.txt"
fi
[ -s "$out/stop-reason.txt" ] || echo "the guest exited by itself after $(( $(date +%s) - t0 )) s" > "$out/stop-reason.txt"
sleep 4
kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
if p3b_pid_alive "$PIDF" "$NAME"; then
    python3 -I - "$QMP" <<'PY' 2>/dev/null || true
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(8); s.connect(sys.argv[1]); s.recv(4096)
s.sendall(b'{"execute":"qmp_capabilities"}\n'); s.recv(4096); s.sendall(b'{"execute":"quit"}\n')
PY
    for _ in 1 2 3 4 5; do p3b_pid_alive "$PIDF" "$NAME" || break; sleep 1; done
fi
p3b_pid_alive "$PIDF" "$NAME" && kill "$(cat "$PIDF")"
rm -rf "$D"
p3b_load > "$out/box-load-after.txt"
echo "stop: $(cat "$out/stop-reason.txt"); ssh up at: $(cat "$out/ssh-up-at.txt" 2>/dev/null || echo never); driver log: $(wc -l < "$out/driver.log") lines; frames: $(grep -c . "$out/shots/shots.txt" 2>/dev/null || echo 0)"
