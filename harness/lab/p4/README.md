<!-- SPDX-License-Identifier: MIT -->
# Phase 4 lab: Windows on RBD, from `bootmgr` to the boot-adapter question (part A), the boot-time network (part B), and the debugger, the least wait and the bind fallback (part C)

Phase 4 asks for a Windows installation on an RBD image that boots through iPXE with no iSCSI and no gateway. **Part A** answers the three questions that decide whether the rest of the phase can be built the way `docs/design/windows-driver.md` 13.3 assumes. The results and what they mean are in that document, **section 27**; this directory has the scripts and the evidence.

| # | Question | Answer, in one line (details: design 27) |
| --- | --- | --- |
| M1 | Do `bootmgr` and `winload` of a stock, installed Windows start from a disk that iPXE shows as `rbd://`, and where does the boot stop? | UEFI: yes, through the kernel, then stop code `INACCESSIBLE_BOOT_DEVICE` (0x7B) after about 100 s, as predicted (no driver for the disk). BIOS (Windows 10, MBR, SeaBIOS): the same stop code after 61 s |
| M2 | Is the root-enumerated virtual Storport miniport `winrbd.sys`, injected offline as a **boot-start** driver, loaded by `winload`, and does it become the adapter of the **boot disk**? | **Yes**, in a guest whose system disk is reachable only through it (QEMU `ivshmem` as the local copy, no network): `Disk 0 WINRBD RBD DISK`, `IsBoot` and `IsSystem` true, to the lock screen. Details, what DISM does and does not do, and the failures on the way: 27.3 |
| M3 | Boot-time network: NIC and `tcpip` early, or a minimal network path in the driver? | **Chosen in 27.4: the OS stack, with the NIC miniport promoted to boot-start.** Not implemented. The measured timeline of the driver against `NDIS` / `NETIO` / `tcpip` is in 27.4 |

## Part B (2026-12-15): the driver reads the handoff table, and the system disk behind the network

Part B's question is the one part A left open (design 27.4.1): **can the kernel mount the boot volume from a driver that needs the network?** The answer, measured with the scripts below, is in `docs/design/windows-driver.md` **section 28**; the evidence is `results/run-20261215-p4b-*` (list in `results/README.md`); the procedure for preparing such an image is `docs/boot-image-preparation.md`. In one sentence: **yes, in QEMU (UEFI): a Windows 11 system disk served from RBD over the network through `winrbd.sys` reaches the lock screen, five cold boots in a row, no local disk, no gateway**; the driver reads `rBFT` in a boot-start `HwFindAdapter`, the boot NIC is boot-start with a static address from the image, and it takes three measures, two of which were each shown necessary by a failing run: `winrbd` loads **after** the network stack (a service group at the end of `ServiceGroupOrder\List`), `afd.sys` is boot-start, and `AttachWaitMs` is 90 s (28.5, 28.6). Not shown: hardware, BIOS, crash dump, a debugger, the least working wait.

| File | Purpose |
| --- | --- |
| `p4b-sign.sh` | test-signs freshly built packages **inside the throwaway tool guest** (`guest/sign-pkg.ps1`; the key is deleted there) |
| `p4b-image.sh` | one injected boot image from the prepared image (`prep.raw`): `--mode handoff` (no identity in the registry, the loader's `rBFT` table says where the disk is) or `--mode rbd` (the cluster configuration in the registry, a local-disk boot for the ordering experiments), `--nic MAC,IP` (boot-start NIC miniport and its static address, no gateway), `--svc Afd=0` (start type of other services), `--load-group G --tag N` (load order), `--exp 'ExpAttachMode=1,...'` (the lab-only values of `wrb_attachexp.c`) |
| `p4b-local.sh` | boots such an image from a **local AHCI disk** through a throwaway qcow2 overlay (the disk never depends on the network, so the boot always ends and the log says when the adapter, the NIC and the network came up): the ordering experiments E1 to E11 (the lab VM and the RAM disk: see the warning below) |
| `p4b-pxe.sh` | the whole chain: injected image in handoff mode, imported into the lab cluster, PXE guest with **no local disk** (`m2-run.sh --mode pxe`), `readahead=0` and `handoff=key` by default (`--default-readahead` drops the first); `--keep-image` / `--reuse-image` boot one cluster image again (the cold boots of B4), `--shutdown S` asks the guest for a clean shutdown after the facts were collected (`m2-run.sh --shutdown`, the time is in `shutdown.txt`), without it the guest is killed like a power cut |
| `guest/nic-inject.ps1` | the boot NIC of the offline image: miniport `Start=0` (and optionally `BootFlags`), the static address in its `Tcpip` interface key (no DHCP, no gateway, no APIPA), other services' start type (`-Services`), and what sits on the NIC's stack |
| `../../../windows/driver/src/wrb_attachexp.c` | **lab builds only** (`msbuild /p:WrbBootExp=true`): the attach-ordering experiments (`ExpAttachMode` 0 / 1 / 2, `ExpProbe`) of design 28.5; not in any release |
| `guest/collect.ps1` | (extended) the Kernel-PnP start events, the order of the boot log (`BOOTLOG_LOADED`) |
| `guest/inject.ps1` | (extended) `-Mode handoff`, `-LoadGroup`/`-Tag`, `-ExpValues` |

**Two lab traps found on the way.** (1) The RAM disk fills: the lab cluster's OSD disks are qcow2 files in it and **grow with every import and never shrink** (about 37 GiB at the start, 102 GiB after about twelve 12 GiB imports); when it is full, QEMU kills the lab VM (it did, twice) and the VM guard refuses new guests below 12 GiB free. `prep.raw` therefore lives on the box's disk (`$P3B_BASE/p4-store/`, with a symlink in the RAM disk: only the *target* of an image copy has to be in the RAM disk), the pristine `p4-w11p` image was deleted from the cluster when it was not needed, and every run script deletes its raw image after the import. (2) The lab VM must be started with `P3B_EXTRA_OSDS=3` after any stop, or its three extra OSDs have no disks and the pool is degraded.

```sh
# on the lab box (the same environment as above); the signed packages are in the tool guest after p4b-sign.sh
./p4b-sign.sh LabBootExp=$P3B_RAM/p4/pkgsrc/LabBootExp LabRelease=$P3B_RAM/p4/pkgsrc/LabRelease
./p4b-image.sh --prep $P3B_RAM/p4/prep.raw --out $P3B_RAM/p4/e.raw --mode rbd --pkg 'C:\lab\p4\pkg\LabBootExp' \
    --rbd "10.77.0.10 wrtest-p4-b winrbd-boot p4-data $P3B_RAM/keys/wrtest-p4-b.key" --attach-wait 20000 --exp ExpAttachMode=1,ExpProbe=1 \
    --nic 52:54:00:77:12:97,10.77.0.97 --svc Afd=0
./p4b-local.sh $P3B_RAM/p4/e.raw $P3B_RAM/p4/runs/e --secs 300 --every 5                 # the ordering experiments
./p4b-pxe.sh --name h1 --out $P3B_RAM/p4/runs/h1 --attach-wait 90000 --load-group 'winrbd late' --tag 1 --secs 360   # the whole chain
```

## Part C (2026-12-15): a kernel debugger on the boot, the least attach wait, the bind fallback, a lab that cannot fill its RAM disk

Part C closes Phase 4 in QEMU. What it found, and the numbers, are in `docs/design/windows-driver.md` **section 29**; the evidence is `results/run-20261215-p4c-*` (list in `results/README.md`). The scripts below are new in this part; the ones of parts A and B are unchanged except where this table says so.

| File | Purpose |
| --- | --- |
| `cluster.sh discard-on` / `trim` / `ram`, `ram.sh` | **C0.** BlueStore sends discards for the space it frees (`bdev_enable_discard`), the OSD disks of the lab VM are qcow2 files opened with `discard=unmap`, so the RAM disk gets it back; `trim` (pool empty) runs `ceph-bluestore-tool trim` on every OSD in turn; `ram` / `ram.sh` print the RAM disk's use and every OSD file's allocated and virtual size. `import` refuses when `copies x data + P4_RAM_FLOOR_GB` (30) does not fit in the free RAM disk. `../p3b/lab-vm.sh prepare` refuses OSD disks above `P3B_OSD_CAP_GB` (72) GiB in all (virtual), the extra disks are 12 GiB each (they were 24) |
| `kdctl.sh`, `guest/kdrun.ps1`, `guest/kd-install.ps1`, `guest/kd-symfetch.ps1` | **C1.** The kernel debugger side: a second throwaway Windows guest (the base image's overlay, `../p3b/w11.sh` with its own directory, ssh port, MACs and layer 2; COM1 = the server side of a unix socket) runs Microsoft's `kd.exe` against COM1 of the guest under test. **WinDbg is downloaded from Microsoft into that guest only** (`kd-install.ps1`: the bundle that `windbg.appinstaller` names, signature checked, unpacked, not installed) and goes with the guest when it is cleaned; `kd-symfetch.ps1` puts the public symbols of a few drivers into the guest's cache (the debugger must not look for hundreds of modules on a 115200 baud line) |
| `kd-capture.sh`, `kd/*.txt` | one debugged boot of a kept image: breakpoints and the commands of each stop (`kd/early.txt`: the loader's view at the first kernel module load; `kd/at1.txt`, `kd/at2.txt`: `winrbd!DriverEntry` and `nt!IopMarkBootPartition`; `kd/c2-at*.txt`: snapshots in the attach wait) |
| `p4b-image.sh --kd`, `guest/inject.ps1 -KernelDebug serial`, `m2-run.sh --kd-socket`, `p4b-pxe.sh --kd SOCKET` | the image's BCD gets `debug on` and `dbgsettings serial debugport:1 baudrate:115200`; COM1 of the guest under test is a client of the debugger guest's socket |
| `wait-bisect.sh`, `reg-dword-patch.py` | **C2.** The least working `AttachWaitMs` on ONE image of the cluster: the value cell is found in the raw image and written in the cluster image through the kernel RBD client of the lab VM (four bytes), then the image is booted again (`p4b-pxe.sh --reuse-image`) |
| `p4b-pxe.sh --image-ip A.B.C.D` | **C3.** the address the IMAGE gives the boot NIC, when it differs from the table's |
| `collect-results.sh` | copies the evidence of runs out of the box's RAM disk with the box's paths and account rewritten |
| `../p3b/w11.sh` (extended) | `W11_NAME`, `W11_DIR`, `W11_PORT`, `W11_MAC1/2`, `W11_LAB_MCAST`, `W11_KD_SOCKET`: a second instance next to the first |

**Two traps found in part C** (both cost hours): (1) `kd.exe` run with its stdout redirected into a pipe that nobody reads stops after a few KB of output and then looks "deaf" (a breakpoint was hit, the target waited, the transcript was silent); leave stdout alone. (2) A debugger over a serial line must never be asked for symbols of hundreds of modules (`.reload`, `!drvobj` flags that resolve every dispatch routine, `kn` through a module the debugger does not know): put the few `.pdb` files it needs into its cache first (`kd-symfetch.ps1`) and use `.sympath` with the cache only.

## Phase 5 part A (2026-12-16): changes to the scripts of this directory

The new scripts are in `../p5/` (README there). What changed here: `shots.py` takes a key script (`keys.cmd`: `shot`, `key`, `typefile`, `wait`) and `m2-run.sh --login PWFILE` / `p4b-pxe.sh --login` use it for a login at the console (`guest/login-facts.ps1` reads the session); `m2-run.sh --extra SCRIPT,...` / `p4b-pxe.sh --extra` run more guest scripts after the collect; `stage-inject.sh` also puts `../p5/guest/*.ps1` into the tool guest; `collect-results.sh` keeps the named login frames, `login-keys.txt`, `etw-*.txt`, `kd-*.txt`, `note-*.txt`, writes the guest's own account and computer names neutrally and takes `P5_NO_FRAMES=1`; `p4b-pxe.sh --attach-wait` defaults to 60000; `guest/kd-install.ps1` downloads with BITS (resumable) and checks the length, because one `Invoke-WebRequest` died at 990 MB of 1,231 MB.

## What is here (part A)

| File | Purpose |
| --- | --- |
| `cluster.sh` | the lab cluster side: `grow` (the extra OSD disks of the lab VM), the pool `winrbd-boot`, `import` of a raw disk image into RBD (zero runs are not written), throwaway users and images (`wrtest-p4-*` / `p4-*` only), `delete-all` |
| `image.sh` | raw disk images on the box without root: `raw-from` (qcow2 overlay of a stopped guest to a sparse raw image, the backup GPT moved with `sgdisk -e`), disk and **partition GUIDs** (`isolate`, `restore`), sparse `copy` |
| `boot-run.sh` | **M1**: one PXE guest of `../p2/qemu` (UEFI or BIOS) that does `sanboot rbd://...` into the image, with a screenshot sampler (`shots.py`) and the serial console of iPXE |
| `shots.py` | a QMP screendump every few seconds, a PNG when the screen changed, the QMP events of the guest (`qmp-events.txt`, next to the frames) |
| `fixpng.py` | repairs PNG files of the first version of `shots.py` (no filter bytes) |
| `windows-build.cmd` | builds the lab flavours of `winrbd.sys` on the Windows side of the build host (`LabRelease`: the normal driver with its log on COM2; `LabBootExp`: plus the local experiment disk, `windows/driver/src/wrb_bootexp.c`) |
| `stage-inject.sh` | runs one stage of the offline injection in the throwaway tool guest (`../p3b/w11.sh` with the target image as its second disk), then puts the target's GUIDs back |
| `m2-run.sh` | **M2**: one guest from an injected image: `--mode ivshmem` (firmware reads the image through `virtio-blk`, the driver serves the same file mapped as `ivshmem`: the system volume is reachable only through the driver) or `--mode local` (AHCI, the control), COM1 and COM2 logs, screenshots, and the facts of `guest/collect.ps1` when ssh answers |
| `guest/prep-image.ps1` | makes the guest disk a boot image: no hibernation or Fast Startup, no recovery partition, C: shrunk so the disk is 32 GiB, `\EFI\BOOT\BOOTX64.EFI` on the ESP |
| `guest/inject.ps1` | **the offline injection** (stages `dism`, `reg`, `bcd`): `DISM /Add-Driver`, the service and the root device node in the offline `SYSTEM` hive, the configuration, the image's own BCD; prints what DISM alone did |
| `guest/hive-set.ps1` | one DWORD in the offline `SYSTEM` hive (bisecting, and the NIC driver's start type) |
| `guest/sign-pkg.ps1` | test-signs a built package **inside the throwaway guest** with `../p3b/guest/sign.ps1` (the certificate and its private key are made and deleted there; `stage-inject.sh` puts that script next to the others) |
| `guest/facts.ps1`, `guest/collect.ps1` | read-only facts of a guest: stack start types, the boot log, the device nodes, the code-integrity events |
| `results/` | the evidence of every run (below) |

## The order of a run

```sh
# on the lab box (env from ../p3b/p3b.env; P3B_EXTRA_OSDS=3 makes lab-vm.sh give the lab VM three more OSD disks)
../p3b/lab-vm.sh prepare && ../p3b/lab-vm.sh start
./cluster.sh grow && ./cluster.sh pool-create                       # more room: a Windows image is 13 GB of data, three copies
# a prepared image: the throwaway Windows 11 guest, prep-image.ps1 in it, a clean stop, then
./image.sh raw-from "$P3B_RAM/w11/overlay.qcow2" "$P3B_RAM/p4/prep.raw" 32
./cluster.sh import w11p "$P3B_RAM/p4/prep.raw"; ./cluster.sh user-create m1
./boot-run.sh --fw uefi --image p4-w11p --user wrtest-p4-m1 --key-file "$(./cluster.sh mon-key-file m1)" --out results/m1-uefi --secs 420 --every 1      # M1
# M2: build (windows-build.cmd on the Windows side), sign in the tool guest, inject, boot
./stage-inject.sh "$P3B_RAM/p4/target.raw" fresh "$P3B_RAM/p4/prep.raw"
./stage-inject.sh "$P3B_RAM/p4/target.raw" all ivshmem 32768
./m2-run.sh --mode ivshmem --disk "$P3B_RAM/p4/target.raw" --out results/m2-ec --secs 600 --every 1
# the end
./cluster.sh delete-all; ./cluster.sh pool-delete; ../p3b/lab-vm.sh stop && ../p3b/lab-vm.sh clean   # and delete $P3B_RAM/p4
```

## Rules (the same as `../p3b/README.md`, and no looser)

- Test signing exists **only inside throwaway QEMU guests**. The tool guest turns it on in its own BCD; the target image's BCD gets it from `inject.ps1`; the build host and the box never do. The certificate of a package is made inside the tool guest by `../p3b/guest/sign.ps1` and its private key is deleted by that script (the run printed no log of that step that was kept: see `results/README.md`). No company key. The project ships no signed binary.
- Every writable VM disk is in the RAM disk of the box (`P3B_RAM`), under the VM guard; a guard refusal means wait. No guest runs longer than 3 hours (none ran longer than about 15 minutes).
- Only the lab cluster of this project (`winrbd-p2-ceph`), only `wrtest-p4-*` users and `p4-*` images, in the pool `winrbd-boot` that `cluster.sh` made. No other Ceph cluster, no customer disk. The sealed cloud-PC template was **not** fetched (an open question, design 27.7).
- Keys: the throwaway user's key lives in mode-600 files in the RAM disk, is never in an argument, a log or a result directory, and the user is deleted at the end.
- The Windows images themselves are the owner's and never leave the box; no result directory holds one.

## Results

See `results/README.md`.
