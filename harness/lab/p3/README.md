<!-- SPDX-License-Identifier: MIT -->
# Phase 3 lab: the WinPE smoke test of the `winrbd` data-disk driver

The live test of Phase 3 part A (design: [`docs/design/windows-driver.md`](../../../docs/design/windows-driver.md), 14.2, steps T0 to T10). It answers one question: **does the driver load in a Windows, find its configuration, connect to a real Ceph cluster, open an RBD image through the core, and does Windows see a disk of the right size and identity that reads, writes, holds a file system, survives a detach and a cluster stall, and says "no disk" for a wrong setting?** It is not the Phase 3 exit (4K blocks, hours of `diskspd` / `fio` verify, `chkdsk /f`, flush and unmap, performance against `rbd-wnbd`, Driver Verifier): that is part B, on a full Windows guest.

Everything here is a shell script, a Python file or this text. The driver is loaded **only in a throwaway QEMU guest** that boots a **copy** of the owner's WinPE image; it is never installed on the build host, on the Linux box or on any physical machine. WinPE and the Windows files that go into the copy are the owner's: this directory contains none, and its scripts refuse a work directory inside a git work tree.

| File | Purpose |
| --- | --- |
| `run-smoke.sh` | the orchestrator: `preflight`, `t0`, `prep`, `boot`, `verify`, `report`, `cleanup`, `all`; also the function library of `cleanup.sh` and `selftest.sh` |
| `prep-winpe.sh` | T1 to T3 on Linux: a throwaway code-signing certificate, signing, the driver / tools / test script / registry / BCD into a copy of the WinPE image (`wimlib`, `mtools`, `hivex`) |
| `check-serial.py` | the plan, the guest script it generates, the seeded pattern, the serial-log parser and the per-step verdict. One file, so that what the guest is told to do and what the host expects to read cannot drift apart |
| `cleanup.sh` | deletes everything the run made (guest, cluster user and image, key files, certificate and key, copies) and prints what was deleted |
| `selftest.sh` | offline test of all of the above: stand-ins for the process list, the lab VM, QEMU and the signing tool; no VM, no network |

## The machines

| Where | What runs there | Rules |
| --- | --- | --- |
| the Mac (or any workstation) | nothing is compiled; scripts are copied from here | |
| the Windows side of the build host | builds `winrbd.sys` and `rbdsmoke.exe` (`windows/build/README.md`) | builds only: no certificate, no test-signing, no driver install, writes only below its build directory |
| the shared Linux box (WSL on the build host) | `run-smoke.sh`, the guest (QEMU/KVM), the lab scripts | everything below one directory; `nice -n 19 choom -n 600 --`; at most 24 cores / 32 GiB for the whole workflow (every QEMU below the parent of `LAB_DIR` is counted); `MemAvailable` stays at least 64 GiB; user-mode networking is **not used at all**: the guest has one NIC on the lab's QEMU multicast layer 2 (`230.77.12.1:7712` on `127.0.0.1`) and nothing else; no bridge, tap, forward, TCP / UDP listening socket or host change (the only socket the guest adds is its QMP Unix socket, in the run directory, mode 700) |
| the lab Ceph VM (`harness/lab/p2/cluster`) | the cluster, `wr-rbd` (built there), krbd, `rbd export` | only `wrtest-p3-*` users and images; one throwaway cephx user per image, legacy `aes` key so that krbd can be the oracle; the image has the `layering` feature only (the core opens an image for writing with no other feature) |
| the toolbox VM (a throwaway Ubuntu guest: `ci26` / `builder26` of `harness/lab/p2/builder`, or any guest with the packages) | `wimlib-tools`, `mtools`, `libhivex-bin`, `osslsigncode`, `openssl`, `fdisk`, `python3` | holds the keyring copy, the signed package and the prepared image for the minutes `prep` takes; `p3-prep-*` is deleted right after the image is fetched |
| the guest | WinPE (build 26100) in test-signing mode, `e1000e` NIC `52:54:00:77:12:21` = `10.77.0.21`, 2 vCPU, 4 GiB, COM1 to a file | throwaway |

## Inputs

1. **The driver and the tools**, built on the Windows side of the build host from a copy of the repository (`windows/build/README.md`):
   ```
   build\build-driver.cmd Release <root> <packages>      rem winrbd.sys, winrbd.inf, winrbd.cat under windows\driver\out\Release\winrbd\
   build\build-driver.cmd Debug   <root> <packages>
   msbuild windows\tools\rbdsmoke\rbdsmoke.vcxproj /p:Configuration=Release /p:Platform=x64     rem and Debug
   ```
   Copy the outputs to one directory on the Linux box (`P3_ARTIFACTS`): `Release/winrbd/{winrbd.sys,winrbd.inf,winrbd.cat}`, `Debug/winrbd/...`, `tools/rbdsmoke-Release.exe`, `tools/rbdsmoke-Debug.exe` and `tools/devcon.exe` (from the WDK's `Tools\<version>\x64`: Microsoft's, **lab use only, never committed**).
2. **The owner's WinPE images** (`P3_WINPE_DIR`: `winpe-gpt.vhd`, `winpe-mbr.vhd`), read only; only copies are changed. `startnet.cmd` of the image must make COM1 appear and write `WINRBD-WINPE-OK` to it (the owner's does).
3. **The lab cluster** running (`harness/lab/p2/cluster/up.sh`), reachable as in that README.

## Running it

```sh
export LAB_DIR=/path/to/lab-p2                 # the Phase 2 lab cluster directory (must be running)
export P3_DIR=/path/to/lab-p3                  # this run's directory, next to it (new, or empty, or marked .winrbd-lab-p3)
export P3_ARTIFACTS=/path/to/artifacts  P3_WINPE_DIR=/path/to/winpe
export P3_TOOLBOX_SSH='ssh -i KEY -p PORT -o BatchMode=yes ci@127.0.0.1'      # empty: the tools are on this machine's PATH
harness/lab/p3/run-smoke.sh -n all             # look first: prints every command, changes nothing
harness/lab/p3/run-smoke.sh all                # preflight, T0 to T10, verify, report, cleanup (cleanup also after a failure)
harness/lab/p3/run-smoke.sh preflight|t0|prep|boot|verify|report|cleanup     # one stage at a time
P3_CONFIG=Debug  P3_LAYOUT=mbr  P3_FAULT_OSDS=0  harness/lab/p3/run-smoke.sh all
```

Settings (environment): `P3_CONFIG` Release (default) or Debug; `P3_LAYOUT` gpt (OVMF, default) or mbr (SeaBIOS); `P3_IMAGE` (`wrtest-p3-a`), `P3_SIZE` (`1G`), `P3_FEATURES` (`layering`); `P3_GUEST_IP` / `P3_GUEST_MAC` (`10.77.0.21` / `52:54:00:77:12:21`: the lab's range, never `.50`); `P3_CPUS` (2), `P3_MEM_MB` (4096); `P3_ITERATIONS` (40: the write loop of T9); `P3_FAULT_OSDS` (2: how many OSDs T9 stops; 0 skips the fault and the stall check; 1 stops only the primary, which a 3-OSD pool with `min_size` 2 survives after a short failover, so no stall is demanded either) and `P3_FAULT_S` (20); `P3_TIMEOUT_S` (5400: the shared machine is often loaded 3 times over; a WinPE boot that takes 55 s on a quiet machine took 3 minutes); `P3_SSH_CONNECT_S` (60: `ssh` to the lab VM retries when the busy VM does not answer a banner); `P3_BCD` (`testsigning`; `nointegrity` or `both` are the fallback of design 12.4; the guest looks for the element it was told was set); `P3_KEEP=1` (do not clean up at the end of `all`); `P3_LAB_SERIAL=1` (a second serial port to a file: the driver's own log lines, only with a driver built with `/p:WrbLabSerial=true`, below); `P3_PCAP=1` (headers only, 96 bytes per packet, of everything the guest's NIC sends and receives, in the run directory; the FIN and RST packets are kept in the results as `tcp-fin-rst.txt`).

## The steps

`run-smoke.sh` and the guest each print one line per fact; `check-serial.py verdict` merges the host's rows (`host.tsv`) and the serial log into one table. A step is PASS only when every line it needs is there and says what it must; a line that never came is MISSING (the guest never got there), which is a failure of its own kind.

| Step | What happens | Shown by |
| --- | --- | --- |
| T0 | throwaway cephx user and `wrtest-p3-a` (1 GiB, order 22, `layering`); six ranges (512 B to 4 MiB + 1 KiB, one request spanning three objects) written **from Linux through the core** (`wr-rbd`, the user's own key); read back through the core, through `rbd export` and through krbd: all three must equal the pattern of `check-serial.py` | `T0-image`, `T0-pattern` |
| T1 | a copy of the WinPE image; `boot.wim` gets the signed driver package (`X:\Windows\System32\winrbd\`), `rbdsmoke.exe`, `devcon.exe`, the generated `winrbd-smoke.cmd` and a `startnet.cmd` that keeps the original lines and then calls it | `T1-inject` (read back from the image) |
| T2 | the SYSTEM hive inside the WIM: service key (`Type 1`, `Start 3`, `Group SCSI Miniport`), `Parameters` (monitors, user, pool, image, timeouts) and `Parameters\Secret\Key`; the test certificate in the SOFTWARE hive's Root and TrustedPublisher stores | `T2-registry` (the key is shown by the first 8 hex digits of its SHA-256) |
| T3 | test signing in the copy's BCD (`0x16000049` on every loader object of `EFI\Microsoft\Boot\BCD` and `boot\BCD`); `winrbd.sys` and `winrbd.cat` signed with the throwaway certificate (OpenSSL + `osslsigncode`, SHA-256, no timestamp) and the private key **shredded right after the one signing** | `T3-bcd`, `T3-sign`, guest `T4-bcd` |
| T4 | QEMU boots the copy; the guest finds its one NIC, sets `10.77.0.21`, pings the monitor, installs the adapter with `devcon install winrbd.inf root\winrbd` and checks it is running | `T4-boot` (the marker reached COM1), `T4-net`, `T4-bcd`, `T4-install`, `T4-load` |
| T5 | `rbdsmoke find --wait` finds a disk with INQUIRY vendor `WINRBD`; size, 512-byte sectors and **serial = the image id** are compared with `rbd info`; `TEST UNIT READY`, INQUIRY, VPD 0x80 / 0x83, READ CAPACITY(16); `diskpart list disk / detail disk` | `T5-find`, `T5-info`, `T5-scsi`, `T5-image-info` |
| T6 | `online`; **verify** the pattern Linux wrote in T0 (reads of 512 B to 2.5 MiB, one request spanning two and one spanning three objects); **fill** other ranges with another seed, `hash`, verify again; on Linux the same ranges are then read through the core, `rbd export` and krbd: **every SHA-256 must equal what Windows printed and the pattern** (both directions: Linux writes, Windows reads; Windows writes, Linux reads) | `T6-online`, `T6-verify`, `T6-fill`, `T6-hash`, `T6-reverify`, `T6-linux-core`, `T6-linux-export`, `T6-linux-krbd` |
| T7 | `diskpart`: online, clean, GPT, one 512 MiB NTFS partition, `R:` (Windows may send UNMAP for any part of the volume while it formats, so the T6 ranges lie outside it and stay readable for the Linux comparison at the end; in the recorded run 2 of the 6 T0 ranges inside it did read as zeros afterwards); a 64 MiB seeded file, read back unbuffered; `chkdsk R:` exit code 0; then on Linux the file is read out of the krbd-mapped image with `ntfscat` (no mount) and its SHA-256 compared with the pattern | `T7-format`, `T7-filegen`, `T7-filecheck`, `T7-chkdsk`, `T7-linux-ntfs` |
| T8 | `diskpart` offline, `devcon remove`: the disk is gone; **none of the connections the first session had (judged by the guest's source ports, taken while the disk was online) may be left**, looked at once a second for up to 40 s and kept as a timeline; the guest also prints its own `netstat -ano` before, 4 s and 25 s after the removal and after the reinstall; `devcon install` again 45 s after the removal: the disk is back, the new session has connections of its own and none of the first one's are left, and the NTFS file still checks. Connections that the cluster still holds from an **earlier guest** (a guest that was powered off without closing them keeps the cluster's end established for minutes) are listed before the guest boots and are not counted | `T8-remove`, `T8-gone`, `T8-sessions-open`, `T8-sessions-closed`, `T8-reinstall`, `T8-find`, `T8-sessions-again`, `T8-volume`, `T8-filecheck` |
| T9 | a write loop on the NTFS volume (seeded 8 MiB file written and read back, `P3_ITERATIONS` times); the host stops the OSDs that serve the image's first object (the primary and the next one) for `P3_FAULT_S` seconds, starts them, waits for every OSD up+in and every PG active+clean. With two OSDs stopped the loop must see a stall (the slowest step at least 8 s, or `P3_FAULT_S` minus 2 s when that is shorter), finish **without an I/O error** (each step's PASS line), the slowest step must stay below the request timeout (the plan's `io_timeout_ms`, 90 s in this run), and the 64 MiB file must be intact. After the OSDs are started the host asks the lab VM how long the cluster itself needed to serve the image's first object again (`rados stat`: any answer, also "no such object", means the PG is active) and keeps it (`t9-cluster-down-ms`): a step that is slower than the request timeout is **SKIP (inconclusive)** when the cluster itself was down for about that long (a loaded shared machine), and FAIL when the cluster was back long before. Every OSD the step may have stopped is started again on every path, also on a signal; `cleanup.sh` starts any OSD still stopped | `T9-w<n>`, `T9-c<n>`, `T9-fault`, `T9-stall`, `T9-intact` |
| T10 | a wrong **pool**, an unreachable **monitor** (an address nobody owns), a bad **BlockSize** (1000) and a wrong **key** (a well-formed one that is nobody's) each in turn: remove the adapter, change one value, install it again; no WINRBD disk may appear within 25 s (`OpenTimeoutMs` is 8 s here); then the right value goes back, together with the ordinary open timeout (the failing attempts use a short one), and the disk must come back (the control that the failure was the value) | `T10-<variant>-nodisk` (expected FAIL), `T10-<variant>-disk` |

## What the result files say

`$P3_DIR/results/<run id>/`: `serial.log` (COM1 of the guest: the `WRB-SMOKE <step> INFO|PASS|FAIL <text>` lines, `WRB-RC` exit codes, the outputs of `ipconfig`, `devcon`, `diskpart`, `chkdsk`, `bcdedit`), `host.tsv` (the host's rows), `plan.json`, `report.txt` (the table), `screen-*.png` (the WinPE command window at the start, at T5, T6, T7 and the end; these may go into the repository), `cleanup-report.txt`. Nothing in it is a key, an image or a certificate.

## The recorded runs

| Directory | What |
| --- | --- |
| [`results/run-20261130-debug-mbr/`](results/run-20261130-debug-mbr/) | **the last complete run, 11 of 11 groups PASS**: the **Debug** driver (a lab-serial build, so `driver.log` has the driver's own log lines), **SeaBIOS + the MBR image**, `P3_FAULT_OSDS=2` (two of three OSDs stopped for 24 s under the write loop; the slowest step 32 s), `P3_LAB_SERIAL=1`. `report.txt`, the COM1 log, `driver.log`, four screenshots of the WinPE window |
| [`results/run-20261130-release-gpt/`](results/run-20261130-release-gpt/) | the **product Release** build (no lab code), GPT / OVMF, two OSDs stopped (the slowest step 45 s): 10 of 11, **T10 failed in the "right value is back" control of the unreachable-monitor case**: the image did not open within the 8 s open timeout that the failing attempts use, on a guest and a cluster that were slow (WinPE took 230 s to boot; host load average above 60). The guest script now gives that control the ordinary open timeout; the run is kept as it is |
| [`results/run-20261130-t8-evidence/`](results/run-20261130-t8-evidence/) | what settled the T8 question (below): the FIN and RST packets of a run (header capture, `P3_PCAP=1`), the cluster's half-open connections of an earlier guest, and a lab-build `driver.log` of a full T10 sequence |
| [`results/run-20261129/`](results/run-20261129/) | the first complete run (Release, GPT, 11 of 11) on the first version of these scripts, kept for the record |

Five things the runs showed that are worth knowing when you read a later one:

* **T8 once failed for a reason that was not the driver.** The check counted the guest's connections at the cluster by number. The cluster's end of the connections of the **previous** run's guest (powered off without closing them) stays established for about 15 minutes, and a slow `ssh` to the lab VM let the check run after the guest had installed the adapter again. The header capture shows the first session's four connections **reset by the guest within about a second of the removal**. The check is now by source port, the connections that exist before the guest boots are listed and not counted, the guest waits 45 s before the reinstall, and the guest detaches the adapter before it powers off.
* **The driver ends a connection with a TCP reset, not a FIN** (`tcp-fin-rst.txt`): `WskCloseSocket` on a connected socket. It is immediate and harmless to an OSD; a `WskDisconnect` first would be the polite form (design 24.2).
* **T9 on a loaded machine.** One run had a write step of 432 s: the lab VM itself was starved and the cluster did not serve the first object for minutes; Windows retries the requests the driver fails at `IoTimeoutMs` with the retryable status. T9 now measures the cluster's own outage (`rados stat` in the lab VM) and calls a slow step that follows it **SKIP, inconclusive**. In the worst case of this work the lab VM stopped answering ssh for 20 minutes (soft lockups in its console, four vCPUs at their nice-19 share on a host with a load average of 90); a run that meets that is aborted and cleaned up, not judged.
* **Windows trims some of the T0 ranges inside the new volume** (`T7-linux-trim`, informational).
* **The wrong-key log line said `WR_E_M2_BAD_METHOD`** in these runs (`driver.log`): the core's status then for a cephx refusal, which does not say "key" (design 24.2). Since part B it is `WR_E_AUTH_DENIED` and the driver adds a sentence (design 26.5); the recorded runs were not repeated.

## Secrets and what is deleted

* The throwaway cephx key lives in `LAB_DIR/keys` (mode 600, created by `users.sh`), in a copy in the toolbox's `p3-prep-*` directory and in the **guest copy's registry** (`Parameters\Secret\Key`): that is where the driver reads it, and the copy is deleted. The `.reg` file that carries it is mode 600 and shredded after the merge. No script prints the key; the verdict shows the first 8 hex digits of its SHA-256.
* The certificate and its private key are created in the toolbox for this run. The key is shredded **right after** `osslsigncode` ran (also when it failed); `image` refuses to run while a key still exists. No company key and no Microsoft test certificate is used or created, and the Windows build host never sees a certificate.
* `cleanup.sh` (also the last step of `all`) stops the guest (only a process whose command line carries this run's name), deletes every `wrtest-p3-*` user (with its key files) and image, `~/w/p3-run` in the lab VM, the `p3-prep-*` directories of the toolbox (looking for a leftover private key first and reporting it), the guest image, the firmware variables, the stage copies, the plan and the decoy key, and prints each. The results stay (`--purge-all` removes them and the run directory). It is safe to run twice and after a crash at any point.
* The **decoy key** of T10 is a well-formed cephx key of random bytes that belongs to nobody.
* **T10 "wrong key" keeps a copy of the real key for a few minutes outside the protected key**: the guest script does `reg copy Secret Parameters\SecretSave`, writes the decoy, and copies it back afterwards (`reg delete` at the end). `SecretSave` is a sibling of `Secret`, so it has the ACL of `Parameters` and not the protected one. That is acceptable only because the registry of a WinPE guest lives in RAM, has one account (SYSTEM) and is thrown away at `wpeutil shutdown`; **do not reuse this step on an installed Windows**, where the wrong-key test would have to hold the real value some other way (for example in a variable of the script's own process).

## Design decisions this test relies on (marked for the owner)

* **Where the key lives** (design 8.4): the registry value `Parameters\Secret\Key`. Offline, `hivex` cannot attach a security descriptor, so in this test the key inherits the ACL of its parent; the protected ACL `D:PAI(A;;KA;;;SY)(A;;KA;;;BA)` is what `windows/tools/winrbd-config.ps1` creates in a real Windows and is not exercised here.
* **The adapter is installed by `devcon install`** (the WDK's, lab only), because creating a `root\` device node needs a tool; the driver itself needs no tool and no service to attach (it reads its own registry key when Storport starts it).
* **`IoTimeoutMs` is 90 s in this run** (the default is 45 s) so that a slow OSD restart on a loaded shared machine does not turn the T9 stall into a false failure; the verdict still demands that no step reaches it.

## What it cannot show (part A)

* The driver's own log lines (`DbgPrintEx`) are not visible without a kernel debugger. For a run that should show them, build the driver with `msbuild ... /p:WrbLabSerial=true` (design 12.2; `windows/build/README.md`): that build also writes every log line, the same text and the same numeric arguments, to the 16550 at I/O port 0x2F8, and `P3_LAB_SERIAL=1` makes the guest's second serial port a file; the lines come back as `driver.log` in the results. T10 then shows the line that names the core status of each refusal, and T8 the engine's STARTING / READY / STOPPING changes. The ordinary build has no such code and the ordinary run does not use it; a serial kernel debugger (`bcdedit /dbgsettings serial`) remains the other way.
* Nothing is said about 4K sectors, queue depths above 1, flush and unmap, performance, Driver Verifier, a mounted-volume surprise removal, or boot-start (Phase 4).
* A WinPE guest has no PowerShell: `winrbd-config.ps1` and the `Secret` ACL are not run here (first run: a full Windows guest, `windows/tools/README.md`).

## Tests

```sh
harness/lab/p3/selftest.sh            # offline: no VM, QEMU, ssh or network; 14 cases
harness/lab/p3/selftest.sh --case boot
P3_SELFTEST_WINPE=/path/winpe-gpt.vhd harness/lab/p3/selftest.sh --case realimage   # the whole image step against a copy of a real WinPE image (needs the hive tools)
```

The cases are described at the top of `selftest.sh`. They cover the pattern (pinned to a value a real WinPE run of `rbdsmoke` printed), the guest script, the verdict (PASS, FAIL, MISSING, a wrong exit code on a negative step), every refusal of `run-smoke.sh`, the dry run (no file, a wrapped QEMU command with one lab NIC), the network guard, the budget and MAC checks, the whole host side of a boot against a stand-in QEMU and a stand-in lab VM, `prep-winpe.sh`'s key handling, `cleanup.sh` against a stand-in cluster (including an OSD left stopped by an interrupted fault and a still-mapped image), the T9 fault that must never leave an OSD stopped, and `shellcheck`.
