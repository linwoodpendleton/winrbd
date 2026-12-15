<!-- SPDX-License-Identifier: MIT -->
# Phase 4 part A lab: Windows on RBD, from `bootmgr` to the boot-adapter question

Phase 4 asks for a Windows installation on an RBD image that boots through iPXE with no iSCSI and no gateway. **Part A** answers the three questions that decide whether the rest of the phase can be built the way `docs/design/windows-driver.md` 13.3 assumes. The results and what they mean are in that document, **section 27**; this directory has the scripts and the evidence.

| # | Question | Answer, in one line (details: design 27) |
| --- | --- | --- |
| M1 | Do `bootmgr` and `winload` of a stock, installed Windows start from a disk that iPXE shows as `rbd://`, and where does the boot stop? | UEFI: yes, through the kernel, then stop code `INACCESSIBLE_BOOT_DEVICE` (0x7B) after about 100 s, as predicted (no driver for the disk). BIOS (Windows 10, MBR, SeaBIOS): the same stop code after 61 s |
| M2 | Is the root-enumerated virtual Storport miniport `winrbd.sys`, injected offline as a **boot-start** driver, loaded by `winload`, and does it become the adapter of the **boot disk**? | **Yes**, in a guest whose system disk is reachable only through it (QEMU `ivshmem` as the local copy, no network): `Disk 0 WINRBD RBD DISK`, `IsBoot` and `IsSystem` true, to the lock screen. Details, what DISM does and does not do, and the failures on the way: 27.3 |
| M3 | Boot-time network: NIC and `tcpip` early, or a minimal network path in the driver? | **Chosen in 27.4: the OS stack, with the NIC miniport promoted to boot-start.** Not implemented. The measured timeline of the driver against `NDIS` / `NETIO` / `tcpip` is in 27.4 |

## What is here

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
