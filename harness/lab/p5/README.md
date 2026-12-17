<!-- SPDX-License-Identifier: MIT -->
# Phase 5 part A lab: Phase 4's leftovers (the bind grace, a console login) and the network floor of 36 to 38 s

What the runs found and what they mean: `docs/design/windows-driver.md` **section 30**; the evidence is `results/run-20261216-p5a-*` (list in `results/README.md`). The lab is the one of Phase 4 part C (`../p4/README.md`, the same rules: test signing only inside throwaway QEMU guests, a certificate per round whose key is deleted, every writable disk in the RAM disk, only the lab cluster, no Microsoft binary anywhere but in the throwaway debugger guest). Nothing here is a product tool.

| File | Purpose |
| --- | --- |
| `../p4/shots.py` (extended), `../p4/m2-run.sh --login PWFILE`, `../p4/p4b-pxe.sh --login PWFILE`, `../p4/guest/login-facts.ps1` | **L2.** The console login: the frame sampler (which owns the guest's one QMP connection) takes a key script (`keys.cmd`): a frame of the lock screen, one key, a frame of the sign-in, the password typed from a mode-600 file of the box (read in the sampler, never logged: the record `login-keys.txt` says `typefile (the argument is not recorded)`), Enter, a frame of the desktop; `login-facts.ps1` then reads over ssh whether a console session is active with a shell |
| `../p4/collect-results.sh` (extended) | copies the named frames (`01-lock-screen`, `03-desktop`), `login-keys.txt` and the digests `etw-*.txt`, `kd-*.txt`, `note-*.txt` of a run |
| `p5-image.sh` | **L3.** One injected image for the network-floor experiments: the recipe of part C plus `--etw` (an ETW AutoLogger session), `--kd` (kernel debugging over COM1), `--hive 'KEY NAME VALUE'` (the ONE change of an experiment, an offline registry DWORD), `--from RAW` (a variant of an earlier image) |
| `guest/etw-inject.ps1`, `guest/etw-collect.ps1`, `guest/etw-summary.ps1` | the AutoLogger session in the offline image (the providers of the TCP/IP stack, NDIS, the PnP manager) and its digest after the boot, with times that can be put next to the driver's log |
| `../p4/m2-run.sh --extra SCRIPT,...` | runs more guest scripts after the collect |

The order of an experiment (all on the lab box; the image of one experiment is one raw file that is copied for the next):

```sh
./p5-image.sh --out $P3B_RAM/p4/e0.raw --etw                                  # the recipe of part C, handoff mode, ETW on
../p4/p4b-pxe.sh --name e0 --reuse-raw --keep-raw --keep-image --out RUN1 --extra etw-collect.ps1 --shutdown 120   # boot 1 (inject-free: the raw is imported)
../p4/p4b-pxe.sh --name e0 --reuse-image --keep-image --out RUN2 --extra etw-collect.ps1 --shutdown 120            # boot 2 of the same image
./p5-image.sh --from $P3B_RAM/p4/e0.raw --out $P3B_RAM/p4/e1.raw --hive 'Services\Tcpip6\Parameters DisabledComponents 255'   # ONE change
../p4/cluster.sh image-delete e0; ../p4/cluster.sh delete-all                # the end
```

## Step 2 (2026-12-16): the paging path, the cluster changing under I/O, Driver Verifier

What the runs found and what they mean: `docs/design/windows-driver.md` **section 30.9 to 30.13**; the evidence is `results/run-20261216-p5b-*` (list in `results/README.md`). The same lab and the same rules; the images and the runs are made with the scripts of part A and these:

| File | Purpose |
| --- | --- |
| `../p4/m2-run.sh --drive SCRIPT --drive-secs N`, `../p4/p4b-pxe.sh --mem MB --cpus N --drive ...` | a host-side script drives the running guest (workloads over ssh, faults on the lab cluster); the guest is stopped as usual afterwards. The whole run still counts against the 3 hour cap |
| `drive-lib.sh` | the helpers of the drive scripts: ssh / scp into the guest, a process started outside the ssh session (WMI), polling a guest log, the guest's clock against the box's, the driver's serial log with the box's clock in front |
| `p5-image.sh --pagefile MB --verifier HEXFLAGS --storport-verify`, `guest/h-inject.ps1` | the offline image gets a fixed pagefile on C: and, for H3, the Driver Verifier settings of `winrbd.sys` (`VerifyDriverLevel`, `VerifyDrivers`) and Storport Verification (`Control\StorPort\Verifier`) |
| `guest/wrbverify.cs` | the verified workload (a lab tool, built in the guest with the `csc.exe` every Windows has): an unbuffered write-through file and a memory-mapped file, runs of 1 to 4 blocks written at a new generation and read back against a table, a scanner thread, a line a second, a final full check; exit code 0 only without a mismatch |
| `guest/wrbmem.cs` | the memory pressure (a lab tool): commits more than the machine has, touches it with several threads (a page that comes back from the pagefile is checked), CPU-bound threads on request |
| `guest/h-setup.ps1`, `h-detach.ps1`, `h-has.ps1`, `h-facts.ps1`, `counters.txt` | build the tools in the guest, start a process outside the ssh session, poll a log, read the facts (memory, pagefile, disk, verifier settings), the counters `typeperf` samples every 5 s |
| `h1-drive.sh` | **H1** and **H3**: the network system disk with the pagefile on it, 3 GiB of memory, 5.2 GiB committed, the verified workload, 35 minutes |
| `h2-drive.sh`, `vm/netem.sh`, `../../tools/fault_inject.sh` | **H2**: OSD kill, monitor restart, `osd out/in`, pg-upmap (the Phase 1 injector, one fault of a kind per call), CRUSH reweights, an OSD removed and made again, the cephx ticket time-to-live cut to 60 s, `tc netem` loss / delay / reorder / outages on the lab layer 2 (both directions, in the lab VM) |
| `h2t-drive.sh` | H2, the cephx ticket rollover on its own (the monitor restarted with `--force` after the time to live was cut, so that the client's new tickets are the short ones) and an OSD made again under the workload; **in the last run its test for "six OSDs" did not match the cluster's wording, so the OSD branch ran against the live OSD 5: it failed at the first command and changed nothing; the test is fixed in the script now, but the branch still wipes a disk: read it before running it** |
| `s-drive.sh` | the shutdown matrix of design 30.11 (`S_MODE=dirty` or `pressure`; run it with `p4b-pxe.sh --shutdown 300`) |
| `h-perf.py` | the digest of the guest's counters (`typeperf` CSV) and of the driver's counter lines |
| `h-analyze.py` | the digest of an H2 run: per phase the errors, mismatches, the longest stall and the driver's event lines with their time |
| `smoke-drive.sh` | a 3 minute check of the tools on a fresh guest |

The driver builds of this step print, besides the lines of part A, an engine-thread priority line, and, in lab builds only (`WRB_LAB_SERIAL_LOG`), one line per event of the cluster (session lost / up, map epoch, tickets renewed, I/O stall / resume), the core's own records of level INFO and above on the serial port, and a block of counters every 10 s: the I/O pool, the bounce slots, the core's pools, the random-byte reserve.

## Part C (2026-12-16): the shutdown that was said to hang, the address-class fallback, three monitors

What the runs found and what they mean: `docs/design/windows-driver.md` **section 31**; the evidence is `results/run-20261216-p5c-*` (list in `results/README.md`). The same lab and the same rules (test signing only inside throwaway QEMU guests, a certificate per signing session whose key is deleted, every writable disk in the RAM disk, only the lab cluster, no Microsoft binary on the box beyond the tool guest and the WDK's `devcon.exe` of the build host).

| File | Purpose |
| --- | --- |
| `s2-drive.sh` | the shutdown (`S2_MODE=shutdown`) or restart (`S2_MODE=restart`) after the verified workload (`S2_SECS`, default 60 s): the script asks for it itself, writes the time, and watches the guest (every 5 s: ssh and the driver log's last line) for up to `S2_WAIT` s for QEMU's power-off or reset event; `S2_ETW=1` starts the trace session of the next two files first. Needs `m2-run.sh --scratch RAW` for the trace |
| `guest/s-etw-start.ps1`, `guest/s-etw-read.ps1`, `s-etw-read.sh` | an ETW session (Kernel-Power, Kernel-PnP, NDIS, TCPIP interface state) whose file is on a **local scratch disk**, so that it goes on being written when the network system disk is gone; the file is decoded afterwards in the throwaway tool guest (the scratch disk is its second disk) into one line per event with the UTC time of the day in milliseconds, which is the clock of the driver's `diag:` lines |
| `m3-drive.sh` | **monitor failover** under the verified workload on the system disk, against a lab cluster with three monitors (made by hand, as given here; no script): finds the monitor the driver is on (`ss` in the lab VM), stops it, kills it, and stops it together with the one the driver moved to; phases and notes in `phases.txt` and `vm/mon-notes.txt`; digest with `h-analyze.py`. The three monitors are made by hand in the lab VM (`ceph orch apply mon --unmanaged`, two more addresses on the lab NIC, `ceph orch daemon add mon winrbd-p2-ceph:10.77.0.11=b`, `...12=c`); they are three daemons of one VM |
| `chain.sh` | the chain of design 31.2.2 / 31.2.4 / 31.9: one cluster image booted again and again, each boot with the verified workload (`S2_SECS`, default 30 s) and then a shutdown or a restart (`s2-drive.sh`, `S2_ETW=0`), the first run from the raw image (a fresh image), the others from the image the last run left; per run the time from the request to QEMU's event |
| `shutdown-digest.py` | the facts of one shutdown or restart run, read from its files (`shutdown.txt`, `driver.log`, `drive.log`, `guest/collect.txt`): the time from the request to QEMU's event, the shutdown lines of the driver, the reads after the second one, `ScsiStopAdapter` against the second and third line, the request against the first lines (+-1 s), the driver's events from the first line on; nothing is judged |
| `kd-shutdown.sh`, `kd-s2-drive.sh`, `kd/shutdown-setup.txt` | design 31.9.4, **written, shell-checked, not run**: one boot of a `p5-image.sh --kd` cluster image with Microsoft's kernel debugger on COM1 (the debugger guest of `../p4/kdctl.sh`), the verified workload and the shutdown; the setup file lists the kernel's two shutdown notification queues and sets print-and-go breakpoints (`.time`, a short stack) on NDIS's miniport shutdown, Storport's shutdown IRP, the adapter's own shutdown function and the file systems' shutdown, so that the order is the order of the transcript |
| `f2-drive.sh` | every monitor stopped for `F2_HOLD` s (default 120) under the workload: the run of the address-class fallback rule (design 31.3), also against the driver of 30.2 as the control |
| `../p4/m2-run.sh --scratch RAW --mon A,B,C` (`p4b-pxe.sh` passes both on) | a local scratch disk (AHCI, serial `P5SCRATCH`); the monitor list of the iPXE script. **Also a fix of the harness:** the screen sampler, the only reader of QEMU's events, now runs for `--secs` + `--hold` + `--drive-secs` + `--shutdown` + 120 s (it ran for `--secs` only, so a power-off after that was never seen: design 31.2) |

The driver builds of this part have lab-only diagnostics (`WRB_LAB_SERIAL_LOG`): `diag:` lines for `HwAdapterControl`, for every SRB that is not a plain read or write, for every SRB after the first `SRB_FUNCTION_SHUTDOWN` and for every PnP action, each with the system clock in UTC milliseconds of the day.

**Traps found in part C.** (1) **The sampler's horizon** (above): a harness that waits for an event it has stopped listening for reports a hang. (2) **The lab serial sink formatted into 192 bytes** (the time stamp and prefix included) and replaced a longer line by `(log line too long)`: a 216-byte warning was lost in a run whose point was that line. The lab sink (`windows/driver/src/wrb_lab_serial.c`, `WRB_LAB_SERIAL_LOG` builds only) takes 512 bytes since the follow-up of 2026-12-17 (design 31.9); the release build's sink is `DbgPrintEx` and is unchanged. Keep log lines short anyway. (3) **`ceph orch daemon stop` only schedules the stop** (nothing happened in 60 s): stop a monitor with `systemctl stop ceph-<fsid>@mon.<id>.service`; `ceph` commands without a quorum wait for their own time-out (minutes). (4) **The RAM-disk guard of `cluster.sh import`** (`P4_RAM_FLOOR_GB`) needs 3 x 12 GiB + 30 GiB free: one run was refused after 20 minutes of waiting; delete the raw images and `d1.raw` first. (5) An ETW session with StorPort and Kernel-IO wrote 740 to 780 MB in one shutdown and could not be decoded in reasonable time; NDIS and TCPIP at level 4 and Kernel-Power / Kernel-PnP are enough to see the shutdown. **Found in the follow-up of 2026-12-17:** (6) **A tool guest made from the base needs the WDK's `devcon.exe` at `C:\lab\p4\bin\` before any image is injected** (`inject.ps1` harvests the device node from an online install with it): without it the step prints `P4-LAB inject FAIL` and the script goes on, and the image boots to `INACCESSIBLE_BOOT_DEVICE`; grep the inject log for `FAIL` before importing. (7) `p4b-pxe.sh --reuse-raw` deletes the raw image when the import is refused (the RAM-disk guard): a kept image needs `--keep-raw`. (8) A script that a detached shell is still reading must not be overwritten (bash reads it by offset): give every launch its own file name. (9) A stage of `stage-inject.sh` killed by hand leaves the tool guest running: stop it with `w11.sh stop` first.

## Results

See `results/README.md` (the follow-up of 2026-12-17, `run-20261217-p5c-*`: design section 31.9).

**Licences.** Everything in this directory is MIT, as the SPDX line of each script says. `guest/counters.txt` (one performance counter name per line, read by `typeperf -cf`) cannot carry a comment and is MIT as well; the two WinDbg command files `kd/early.txt` and `kd/at1.txt` start with a `$$` comment line that holds the SPDX identifier.
