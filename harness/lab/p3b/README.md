<!-- SPDX-License-Identifier: MIT -->
# Phase 3 part B lab: the full Windows guest runs of the `winrbd` data-disk driver

**Status: E1 to E7 ran on 2026-12-04**; the evidence is [`results/run-20261204-live/`](results/run-20261204-live/) (its README is the table of what each check showed) and the discussion is in [`docs/design/windows-driver.md`](../../../docs/design/windows-driver.md) 26.11. The driver was loaded in a throwaway Windows 11 guest, test-signed there with a certificate made in the guest (the key deleted), against the Phase 2 lab cluster. **No defect of the driver was found; what is not shown:** several hours under Driver Verifier (about one hour ran), Static Driver Verifier, the Debug build in a guest, `fio`, a flush with a bounce pool of one slot (the stock pool of 8 large slots was driven into back-pressure instead), real hardware.

## What the run has to show

| # | Question | How it is answered |
| --- | --- | --- |
| E1 | Does Windows see the same identity and the same bytes at 512 and at 4096 bytes per sector? | a 512 and a 4096 disk of one image family; `disk.ps1 info` and `fsutil fsinfo sectorinfo`, partition alignment, NTFS cluster size; SHA-256 of the same ranges on Windows (`rbdsmoke fill` / `hash`), through the core, through `rbd export` and through krbd (`oracle.sh`), across object boundaries |
| E2 | Does a long verify run on the raw disk and on NTFS find no corruption? | `guest/load.ps1`: parallel `rbdsmoke` workers write and verify seeded patterns in disjoint ranges while `diskspd` loads the same disk, at several queue depths and thread counts, both block sizes; then the Linux side hashes the same ranges; on NTFS the same with seeded files (`rbdsmoke filegen` / `filecheck`) and `chkdsk`. `fio` is not in the guest and nothing may be downloaded: `diskspd` has no verify mode, so the verified part is `rbdsmoke` |
| E3 | Does an NTFS volume survive a copy, a restart and a re-attach? | copy, hash, `w11.sh stop` and `start --reuse`, detach, attach, hash, `chkdsk` |
| E4 | Do flush, unmap and re-trim behave? | a bounce pool of one slot with a held write, then `SYNCHRONIZE CACHE` (completion order, data after killing the guest); `Optimize-Volume -ReTrim` and `oracle.sh du`; the time of one capped UNMAP |
| E5 | Is the data-disk path clean under Driver Verifier (standard settings, Storport, low-resources simulation) for the whole verify hour and the fault cases? | `guest/verifier.ps1`, a restart with `w11.sh start --reuse`; no bugcheck, no quarantine |
| E6 | Do the failure cases end cleanly? | a wrong key (`WR_E_AUTH_DENIED` and its sentence in the log), a key whose capabilities are revoked in mid-run, a monitor or OSD path dropped by a firewall DROP during detach (no quarantined slot, the driver unloads), a header capture of a polite close (`W11_PCAP=1`: FIN, FIN, no RST) |
| E7 | How fast is it next to the Ceph client for Windows (`rbd-wnbd`)? | interleaved runs, at least three each, median and spread, the load of the host recorded; **the interoperability of the 19.1.0 client with the 20.2.5 cluster was checked first (below)** |

## The scripts

| File | Purpose |
| --- | --- |
| `p3b.env.example` | where the lab machine keeps the base images and the RAM disk; copy to `p3b.env` (git-ignored) |
| `lib.sh` | settings and helpers; starts QEMU `nice -n 19`, through the machine's VM guard when there is one; refuses writable disks outside `P3B_RAM` |
| `lab-vm.sh` | the Phase 2 Ceph VM from a RAM copy of its disks: `prepare`, `start`, `health`, `ssh`, `stop`, `clean`; `P3B_EXTRA_OSDS=N` (Phase 4) adds N empty sparse virtio disks of `P3B_EXTRA_OSD_GB` (12) GiB, the OSD disks together capped at `P3B_OSD_CAP_GB` (72) GiB (virtual), which `harness/lab/p4/cluster.sh grow` turns into OSDs |
| `w11.sh` | the throwaway Windows 11 guest as an overlay of the prepared base image: `start [--wait\|--reuse]`, `stop`, `status`, `shot`, `ssh`, `put`, `get`, `clean`; `W11_PCAP=1` captures the lab NIC (headers only) |
| `cluster.sh` | throwaway cephx users and images (`wrtest-p3b-*` only), the key files, the staging and build of `wr-rbd` in the lab VM, `oracle` passthrough, `clean` |
| `oracle.sh` | runs inside the lab VM: SHA-256 of ranges through the core, krbd and `rbd export`, `rbd du`, an NTFS file with `ntfscat`, "zero or data" of a range |
| `run.sh` | the stages: `preflight`, `guest-stage`, `guest-sign`, `attach`, `detach`, `guest` (any guest script), `evidence`, `teardown` |
| `compare.sh` | the check that Windows' hashes (a log of the lines of `rbdsmoke hash`, `fill` or `verify`) equal the cluster's: through the core, krbd and `rbd export`, and the seeded pattern |
| `killtest.sh` | E4: a streamed write load, the guest killed after some completions had been reported, every reported write checked on the cluster |
| `e6.sh` | E6: `lowres`, `wrongkey`, `readonly`, `blocklist`, `drop` and `pcap` (the failure cases; the lab-serial build of the driver on COM2, `W11_DRIVER_LOG=1`, and the header capture, `W11_PCAP=1`) |
| `e7-summary.py` | E7: the medians and spreads from the log of `guest/e7.ps1`, and the verdict per case (a difference is claimed only above the wider spread) |
| `guest/facts.ps1` | what the guest looks like before a run (read only) |
| `guest/sign.ps1` | a throwaway certificate made **inside the guest**, `winrbd.sys` and `winrbd.cat` signed there, the private key deleted and checked deleted |
| `guest/attach.ps1`, `guest/detach.ps1` | install the package (`devcon install ... root\winrbd`), `winrbd-config.ps1 Set`, restart the adapter, wait for the disk; `devcon remove`, with the time it took |
| `guest/disk.ps1` | `info` (sizes, sector sizes, partitions), `format` (GPT, NTFS, drive letter, `fsutil` sector info), `chkdsk`, `online` |
| `guest/load.ps1` | E2 on the raw disk |
| `guest/verifier.ps1` | E5: Driver Verifier on, query, off |
| `guest/interop.ps1` | E7's first question: can the guest's Ceph client read the cluster with a given user |
| `guest/raw.ps1`, `guest/e2.ps1`, `guest/e3.ps1`, `guest/e4raw.ps1`, `guest/e4trim.ps1` | E1 (raw ranges), E2 (profiles of `load.ps1`), E3 (NTFS: make, check), E4 on the raw disk and on NTFS (re-trim) |
| `guest/scsi.ps1` | SCSI pass-through to the disk: `SYNCHRONIZE CACHE`, `UNMAP`, and the flush barrier under back-pressure (32 overlapped 1 MiB writes and a flush behind them) |
| `guest/wnbd.ps1`, `guest/e7.ps1` | E7: map and unmap an image with `rbd-wnbd`; `diskspd` cases against two raw disks, interleaved |

Usage of one run, on the lab machine (the scripts take their settings from `p3b.env`):

```sh
./lab-vm.sh prepare && ./lab-vm.sh start && ./lab-vm.sh health      # once per machine restart / run
./w11.sh start --wait
./cluster.sh stage && ./cluster.sh stage-wait                        # builds wr-rbd in the lab VM from the tree in $P3B_TREE
./run.sh guest-stage Release && ./run.sh guest-sign Release
./run.sh attach t512 512 Release                                    # image, user, key, install, configure, disk
./run.sh guest disk.ps1 info                                         # and the checks of E1 to E7 from the table above
./run.sh detach
./run.sh teardown; ./w11.sh stop; ./w11.sh clean; ./lab-vm.sh stop   # the end: nothing of the run is left
```

## How the lab was prepared (2026-12-03, before the run)

* **The tree.** The working tree is the part B tree of the review round (the same 38 paths, nothing older or newer). It was built again from a fresh copy: `winrbd.sys` Release **318,976** bytes and Debug **510,976** bytes, the figures of the review round; `/W4 /WX` 0 warnings, Code Analysis `DriverMustFixRules` (Release and Debug) and `DriverRecommendedRules` (Release) 0 diagnostics, `check-driver-sources.sh` clean, `rbdsmoke` Release and Debug 0 warnings. The binaries of a run are those, with the SHA-256 recorded in the run's directory under `results/`.
* **The Linux harness** on this tree (Ubuntu 26.04, gcc 15.2.0 and clang 21.1.8, `-Werror`): all four flavours of both compilers and the gates ran, no build printed a warning, the gates pass; the tests that failed in the loaded matrices (script self-tests with time limits, `host.loop`, `host.loop.osd`) pass alone, except `faultinject.selftest`, the known flake (design 26.6, 26.10).
* **The lab cluster** (Ceph 20.2.5, the Phase 2 VM, from a RAM copy of its disks): 3 OSDs up and in, 33 placement groups `active+clean`, `HEALTH_WARN` only for the legacy-key warnings the lab accepts on purpose (muted) and for the four crash records of 24 to 27 November; the 30 November `osd.2` record is archived (it was the OSD's own suicide timeout while the lab VM's vCPUs were frozen by an overloaded host, not a Ceph or `winrbd` fault).
* **The guest**: Windows 11 IoT Enterprise LTSC 2024 (26100.1742), UEFI, Secure Boot off, test signing on, a lab NIC `10.77.0.97` that reaches the monitor at `10.77.0.10:3300`, `sshd`, `diskspd` 2.3.0, `verifier.exe`, the Ceph client 19.1.0 (`ceph-rbd` and `wnbd` services running), 60 GiB free. It boots from an overlay in RAM in about a minute on a quiet machine and about 2.5 minutes on a loaded one; `stop` and `start --reuse` keep what the guest wrote (checked).
* **Signing inside the guest** works: `sign.ps1` signed `winrbd.sys` and `winrbd.cat` (both `Valid`), and `pnputil /add-driver` accepted the package into the guest's driver store (catalog and signature checked there). It was removed again; nothing was installed on a device. The certificate's private key is deleted by the script.
* **The Linux oracle** works: `wr-rbd` built in the lab VM from this tree; one range read through the core, krbd and `rbd export` gave the same SHA-256, a seeded pattern written through the core read back equal to `check-serial.py`'s hash, the user and image were created and deleted.
* **The Ceph client in the guest vs the cluster.** `rbd ls` and `rbd info` with a **legacy `aes` key** work (client 19.1.0 against 20.2.5). With an **`aes256k` key** (the cluster's default for new users) the 19.1.0 client fails to read the keyring (`Malformed input`). So E7 uses `aes` users for both clients; that is also what the lab uses for krbd. Nothing was mapped.
* **`pnputil` of this Windows has no `/add-device`**, so the adapter's device node is created with the WDK's `devcon.exe` (the NuGet WDK carries it; it is Microsoft's, **lab use only, never committed**). The scripts expect it at `C:\lab\p3b\bin\devcon.exe`.

## Rules (the same as `harness/lab/p3/README.md`, and no looser)

- The driver is test-signed with a certificate made for the run, inside the throwaway guest, whose private key is deleted by the script. Test signing is on **only inside a throwaway QEMU guest**, never on the build host, the Linux box or any physical machine. No company key and no Microsoft test certificate is used.
- The guest is a throwaway: an overlay of the prepared image; the run leaves no cephx key, image, certificate, overlay or run directory behind, and says what it deleted. Base images are never opened for writing.
- One throwaway cephx user per image, images named `wrtest-p3b-*`, only on the Phase 2 lab cluster; nothing is written to a customer's or another line's disk or image.
- Builds are made on the Windows side of the build host from a **copy** of the repository, below the build directory only.
- The machine is shared: QEMU through its guard and under `nice`, the budget of the whole run at most 32 GiB and 24 cores, a guard refusal means wait and retry.
- Logs that become evidence are committed under `results/` (the `.gitignore` keeps `*.log` there); they carry no key.

## Results

| Directory | What |
| --- | --- |
| [`results/run-20261204-live/`](results/run-20261204-live/) | **E1 to E7 in a Windows 11 guest** (the first live run of part B): the table in its README, the guests' own output of every step (`*.log`), the Linux side's comparison with the cluster (`linux-*.txt`), the driver's log lines of the lab build (`driver-*.log`), the capture of the polite close, the E7 log and its summary |

Notes for the next run, from this one: the first PowerShell command in a freshly booted guest can take minutes on a loaded machine; `devcon remove` of the adapter while a process holds the disk open ends "Removed on reboot" (take the volume offline and end the process first); under Driver Verifier's random low-resources simulation the attach does not succeed (use the standard set without it for the functional cases, 0x1B09BB); `rbd-wnbd map` reads only the default `ceph.conf`; the guest's Ceph client 19.1.0 cannot read an `aes256k` key (use `cluster.sh create NAME SIZE aes`).
