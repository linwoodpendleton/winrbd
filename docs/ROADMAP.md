# winrbd roadmap

[English](#en) | [中文](#zh)

No dates, on purpose. This is a spare-time project; phases are ordered by dependency, not by calendar. A phase is done when its exit criteria are met, not when time has passed.

---

<a name="en"></a>

## English

### Ground rules

- One portable C core, hosted three ways: Linux harness, iPXE, Windows kernel. Protocol bugs get fixed in the harness, where debugging is cheap.
- Linux krbd is the oracle: for any image, bytes read through our core must equal bytes read through krbd.
- Nothing is assumed about Ceph or Windows internals. Every claim is either checked against source / a live cluster / Microsoft documentation, or listed as an open question.
- First target is **one pinned Ceph release** and **one narrow image profile**. Widening comes later.

Proposed v1 image profile (to be confirmed in Phase 0): RBD format 2, default striping (stripe_count 1, stripe_unit = object size), replicated data pool, no parent (not a clone), journaling off, object-map and fast-diff off. exclusive-lock handling is an open question (see Phase 1).

### Starting point: what the pinned reference trees contain

Checked against the submodules in `third_party/` (iPXE `9261ebe38`, WNBD `20e029d04`, tag 0.7.0).

iPXE:

- `src/core/sanboot.c` is a generic SAN layer over a block interface; the EFI backend `src/interface/efi/efi_block.c` publishes a SAN device as EFI_BLOCK_IO, then connects firmware filesystem drivers to it.
- A new URI scheme is registered with a `struct uri_opener` (as `iscsi`, `aoe`, `usb` do). No `rbd` or `ceph` scheme exists.
- The ACPI mechanism (`struct acpi_descriptor`, `struct acpi_model`, `acpi_install`) is generic. `src/net/aoe.c` (aBFT) is the smallest complete example; `src/drivers/block/ibft.c` the larger one. On EFI the tables are installed through the firmware's ACPI table protocol, and iPXE overwrites the table header's OEM ID and OEM table ID, so our table must be identified by its 4-character signature or by body fields. Without the firmware's ACPI table protocol, `efi_block_describe` returns "not supported" and the whole `sanhook` / `sanboot` of the device fails, not just the table. Each description pass uninstalls and reinstalls all tables, so the table must be rebuilt idempotently every time.
- The SAN layer issues one command at a time (15 s timeout; 10 retries by default, configurable with the `san-retries` setting); parallelism across OSDs has to happen inside one command. The `malloc()` heap is a fixed 4 MiB (`HEAP_SIZE` in `src/core/malloc.c`), but large allocations can use `umalloc()`, which on EFI is backed by `AllocatePages` (`src/interface/efi/efi_umalloc.c`), so the heap limit only binds `malloc()`. There are no threads; everything runs from the main loop.
- AES (CBC, GCM), SHA-1/2, HMAC, HKDF and a DRBG exist; **CRC-32C does not** (only the IEEE CRC-32, in `src/crypto/crc32.c`), so it must be written new in the core, for example as a table-driven or slicing-by-8 routine.
- After `ExitBootServices`, iPXE's block devices and network are not usable.

WNBD:

- `wnbd.sys` is a storport virtual miniport. Disks are created at run time by a user-space IOCTL; I/O is forwarded to a user-space process through fetch/respond IOCTLs. The driver contains no network code today.
- It cannot boot a system volume as is: the adapter is root-enumerated, every disk depends on a user-space process, and there is no dump-mode or hibernate handling. The INF declares `SERVICE_BOOT_START`, but whether that alone yields a boot-critical adapter is unverified.
- WNBD's history contains an in-kernel NBD client over WSK, with per-device request and reply threads and no reconnect logic. The driver dropped it in commit `59da53f` ("driver: drop NBD implementation"); the last tree that has it is `59da53f^`. It used the ksocket_wsk library (MIT, Petr Benes). Useful as a structural reference.
- Block size is hard-limited to 512 bytes in the current driver. Build uses VS2019 / WDK 10.0.20348, x64 only.

### Phase 0: protocol study and spec notes

**Goal.** Know exactly what bytes go on the wire for one pinned Ceph release, before writing the core.

**Deliverables.**
- `docs/spec/` notes (own words, with sources) for: msgr2 banner, frames, handshake and tags; cephx exchanges and cipher details; mon subscribe and map delivery; OSDMap and Incremental encoding (the subset needed); CRUSH map encoding, hash and straw2; MOSDOp / MOSDOpReply encoding and op codes; RBD format-2 header access (cls_rbd methods or omap keys) and data object naming.
- A chosen supported Ceph release and the v1 image profile, written down.
- Packet captures from a live test cluster (secrets scrubbed) used as test vectors.

**Exit criteria.** Each wire structure the core needs is described in the notes with a source reference and has been confirmed against a capture or `ceph` / `rbd` / `crushtool` output from the test cluster.

**Open questions / risks.**
- Which Ceph release to pin (Quincy / Reef / Squid or later)? Encodings are versioned.
- msgr2 versions: the [msgr2 page](https://docs.ceph.com/en/latest/dev/msgr2/) says `CEPH_MSGR2_FEATURE_REVISION_1` lets 2.0 and 2.1 peers talk; which one the pinned release expects from a client still has to be confirmed on the test cluster.
- crc mode vs secure mode: the [msgr2 configuration page](https://docs.ceph.com/en/latest/rados/configuration/msgr2/) lists `ms_client_mode`, `ms_service_mode` and `ms_cluster_mode` as defaulting to "crc secure", so crc-only should be accepted by default, but fails on clusters configured secure-only; confirm with `ceph config help ms_service_mode` on the test cluster. Secure mode needs AES-128-GCM; the msgr2 page gives the nonce construction (seeded from the connection secret) but not the key derivation.
- What the public docs do not give: numeric tag values, the full `ceph_msg_header2` layout, secure-mode key derivation, cephx cipher / IV / digest details (the [cephx page](https://docs.ceph.com/en/latest/dev/cephx_protocol/) is high-level only), and the RBD header method names for size / features / snap context (the [rbd-layering page](https://docs.ceph.com/en/latest/dev/rbd-layering/) covers `rbd_header.$id`, `rbd_id.$name`, `rbd_directory` and some `cls_rbd` methods, not those). What the docs do give: the 32-byte frame preamble, CRC-32C parameters (polynomial 0x1EDC6F41, init values), the `ceph v2\n` banner and the nonce layout.
- Ceph user-space file licenses need confirming before we rely on them as a reference.

### Phase 1: portable C core and Linux harness

**Goal.** A C library that opens an RBD image and reads / writes it, driven from a Linux program, byte-identical to krbd.

**Milestones.**
1. Shim interface defined (sockets, allocation, time, random, crypto, logging); Linux implementation.
2. Connect to a mon over msgr2 (banner, hello, frames, CRC-32C).
3. cephx authentication; obtain tickets for mon and OSD services; renew them before expiry.
4. Subscribe to and receive the OSDMap; decode the needed subset; follow incrementals, or re-fetch the full map when one is missing.
5. CRUSH mapping: object name -> PG -> OSD list. **Matches `ceph osd map` for a large set of synthetic object names** across several pools, including upmap / pg_temp cases.
6. OSD sessions and object read / write with tid tracking, resend on map change or connection reset.
7. RBD format-2 open: resolve image name to id, read size / order / object prefix / features / snap context; reject unsupported profiles with a clear error.
8. Image-level read / write with correct sparse (missing object reads as zeros) semantics.
9. Byte-compare against krbd on the same image with random and patterned I/O, including unaligned and cross-object requests.
10. Unit tests and fuzzing of every decoder (frames, OSDMap, CRUSH, replies). Memory-bounded mode: fixed budgets and no unbounded allocation, because iPXE has a 4 MiB heap and Windows needs preallocated pools.
11. Optional stage: secure mode (AES-GCM) in addition to crc mode.

**Status.** The wire and authentication half is done and hardened, and so is the map and placement half (milestones 4 and 5); the object I/O half (milestones 6 to 8) is done, hardened and checked against the lab cluster, with a killed OSD and map changes under I/O; the comparison with krbd (milestone 9) and secure mode (milestone 11) are done and were shown on the lab cluster, with zero byte differences against a kernel-mapped device in crc and in secure mode (rows 9 and 11); Phase 1 itself is not closed, because one clause of its exit criteria, the long run with an OSD and a monitor killed under it, has not reported (below). The details, with the evidence, are in [`core/README.md`](../core/README.md) and [`harness/README.md`](../harness/README.md).

| # | Milestone | State |
|---|---|---|
| 1 | Shim interface and Linux implementation | done: the core takes memory and time as data and calls the host only for `random` and `log`; the Linux host is in `harness/host/` |
| 2 | msgr2 to a mon | done: banner, hello, frames, CRC-32C, crc mode, revision 1; checked against the public captures and the lab cluster |
| 3 | cephx, tickets, renewal | done: both key types (`aes`, `aes256k`), mon and OSD tickets, the authorizer, renewal inside a session |
| 4 | OSDMap | done, behind `wr_config_enable_maps()`: the engine decodes the monitor's `MOSDMap` messages itself into a compact map of the tracked pools, follows the cluster by incrementals, re-fetches a full map after a gap or a bad map, and keeps the held map while the monitor session is down; without the call the raw `MMonMap` / `MOSDMap` bytes are delivered as before. Checked against the lab cluster's own maps, incrementals and `ceph osd dump`, and live: the client logs in to the real monitor with both key types and takes its maps |
| 5 | CRUSH, object to PG to OSD | done, same switch: replicated pools, `firstn` rules over straw2, straw, list and uniform buckets, `choose_args`, upmap, upmap primaries, `pg_temp`, `primary_temp`, primary affinity, reweight, out, split and merge in progress, pools with and without HASHPSPOOL. Compared with Ceph's own tools on the lab (`ceph osd map`, `osdmaptool`, `crushtool`): 132,358 comparisons (53 saved cluster states, 82 `crushtool` runs), 0 differences. Tree buckets, `indep` and MSR rules, erasure-coded pools, cache tiers and stretch pools are refused with a per-pool status |
| 6 | OSD sessions, object read / write, resend | done, behind `wr_config_enable_osd()`: OSD connections are ordinary slots of the engine's table with their own cephx handshake context, MOSDOp v9 / v8, MOSDOpReply, MOSDBackoff, the operation table with tids, resend under the same tid after a lost connection or a map change, timeouts with a session reset, cancel with zombie copies of sent writes. Against simulated OSDs (`osd.*`, `client.osd.*`) and the real lab cluster with both key types, including an OSD stopped or killed and started again, an OSD marked out and in, and `pg-upmap` moving primaries while I/O runs: zero byte differences from the model and from `rbd export` |
| 7 | RBD format 2 open | done: name to id, one message for the header calls, size / order / prefix / features / snapshot context, the refusals with stable statuses (default features as a writer, a clone, fancy striping, a snapshot context the profile cannot hold), the periodic header refresh of a writer. Live: the writer profile opens, the refused images are refused with their statuses, a data-pool image opens with the pool named by the host |
| 8 | Image block I/O | done: READ, WRITE, FLUSH, DISCARD and WRITE_ZEROES, overlapping requests run in submission order (the fence), request timeouts and cancel, completions pulled by the host. Byte for byte against a flat model in simulation (`rbd.*`, `client.osd.*`) and against the stock tools on the lab (`harness/lab/live-rbd.sh`, `harness/tools/osd_fault_lab.sh`) |
| 9 | Comparison with krbd | done: the comparison engine and the tool `wr-krbdcmp` (random, patterned, unaligned and cross-object I/O through the core against a kernel-mapped device of the same image, checkpoint scans, a three-way digest with `rbd export`, an attribution of every difference to the device or to the core) and the lab script around it, with unit tests against a simulated cluster and a dry run of the script. **Shown on the lab cluster (Ceph v20.2.5): zero byte differences.** Eight images per run, orders 12, 16, 22 and 25 (4 KiB, 64 KiB, 4 MiB and 32 MiB objects) with sizes that are not a whole number of objects; the core as `client.winrbd` (aes256k) in half of the cases and as `client.winrbd-aes` (legacy) in the other half, krbd always as the legacy-key user. Per case: the edges (object boundaries, the last partial object, refusals past the end), then random unaligned and object-spanning read, write, discard, write-zeroes and flush in all three directions (core writes and krbd reads, krbd writes and core reads, interleaved), full-image scans compared across the core, krbd and a model, and the stock `rbd export` against the core. The crc run (krbd `prefer-crc`, 4 images in parallel): 8 of 8 cases passed, 40,641 operations, the core wrote 20.0 GiB and krbd 15.7 GiB, each side read about 46.5 GiB, 16 full scans of about 18.2 GiB each, 0 differences. An independent three-way SHA-256 of the whole image (the kernel device with O_DIRECT, `rbd export`, the core's read) agreed in all three cases it was taken (crc, order 25, 614,400,000 B; secure, order 16, 79,643,648 B; secure with the legacy key, order 22, 409,601,024 B). The script of the crc run exited 1 once although every case passed: krbd logged `encountered watch error: -107` on four devices while the lab VM's disk stalled BlueStore for 5 to 10 s with four images in parallel, each device re-established its watch and every comparison after it agreed; the script counts any new kernel message as a failure, and the two-image secure runs had none. Not part of this row: the same comparison with an OSD and a monitor killed under it (the exit criteria, below) |
| 10 | Unit tests, fuzzing, bounded memory | done for every module that exists: unit tests, replay of the public captures, the committed lab vectors, libFuzzer targets for the msgr2 frame decoder, the cephx reply decoders, the mon message decoders, the CRUSH decoder and rule interpreter, the full-map and incremental decoders, the map store and the whole engine (every committed seed is replayed by ctest; the part B targets ran 16 minutes each with ASan and UBSan, 18.6 million executions, no crash), exact memory budgets per profile with and without maps, a call-depth and stack check on every chain; the decoders and engines of milestones 6 to 8 have joined them: libFuzzer targets for the OSD reply and backoff decoders, the RBD class calls, the OSD session table, the request engine, the open machine and the whole client with an image (7 targets, 390 million executions at 16 minutes each with ASan and UBSan, no crash in the core; a second run of 11 minutes each found one defect in the OSD session table, the cool-down slot of a failed OSD being reused so that a dead OSD was redialled at every pass, fixed with two tests and a regression seed, and the fixed code ran again without a finding), clean-copy builds and tests with gcc and clang in Debug, Release and MinSizeRel and with the sanitizers (ten builds before the fix; after it the plain Debug builds and a Mac build, the rest to be re-run), an i386 run of the suite, static analysis, and the licence and copying checks, a call-depth and stack budget per part C entry point including the reply path through the msgr2 table, and the exact memory rows with the OSD client on (iPXE 257 KiB of arena against a budget of 264 KiB, 2.5 MiB of bulk). The decoders of secure mode (milestone 11) have joined them: libFuzzer targets for the GCM operation scripts, the secure transmit and receive codecs, a whole secure connection and the whole client under a secure policy (5 targets, 30 s smoke runs in CI, every seed replayed by ctest), a constant-time check of the crypto under Valgrind and by a scan of the object code, the call-depth and stack budget of each secure-mode chain, and the Ubuntu 26.04 matrix (gcc 15.2, clang 21.1.8) next to the 24.04 one; and the long fuzz run: all 27 targets ran their full 8 CPU hours each with libFuzzer, ASan and UBSan (clang 14 on the 100-core box; `fuzz_smoke` one CPU hour), no crash, timeout, out-of-memory or leak, so there was nothing to fix; the only artifacts were six `slow-unit` files of `fuzz_mapstore`, judged expected behaviour, and 308 small coverage-adding inputs were added to `harness/fuzz/seeds/` (the four secure targets that spend most of their time in the constant-time crypto ran one hour fully instrumented and one hour with the AES, GHASH and GCM files built without the sanitizers, which is 5 to 9 times faster; `fuzz_gcm` ran its 8 hours fully instrumented). The final pass of part D also took the 1,024-byte frame rule back to where it was: clang 21 with the sanitizers had measured 1,048 bytes for two functions of the map half, and the ceiling that had been loosened for it was removed again after the two functions were split |
| 11 | secure mode | done: msgr2 secure mode (AES-128-GCM) in the core with constant-time AES, GHASH and GCM in portable C and an optional host hook for AES-NI (or the Windows kernel's BCrypt), the connection secret, nonce handling exactly as the secure-mode note says, the five mode policies (`WR_MODE_CRC_ONLY` stays the default), the switch at AUTH_DONE, the counters and the log record; tested against simulated peers in every policy and allowed-mode combination, against the core's own sessions captured from a real v20.2.5 monitor and OSDs (in both key types, and the answers of daemons that allow only one mode) and in the tools. **Shown on the lab cluster:** `secure-live.sh --keys both`, 202 checks passed, 0 failed, the five policies (`crc`, `crc-first`, `secure-first`, `secure`, `stock`) each ended in the mode the stock client ends in, the cluster's messenger mode options restored and its state equal to the snapshot taken first; and the krbd comparison of row 9 in secure mode (krbd `ms_mode=secure`, the core `--mode secure --require-mode secure`, 2 images in parallel): 8 of 8 cases passed, 83,917 operations, the core wrote 12.0 GiB and krbd 11.4 GiB, each side read about 30.2 GiB, 26 full scans of about 21.4 GiB each, `conns_crc=0`, `sec_failures=0`, the kernel log quiet, 0 differences |

**Deliverables.** `core/`, `harness/`, test scripts that build a test image on the test cluster and run the comparison.

**Exit criteria.** Harness reads and writes an image written / read via krbd with zero byte differences over a long randomized run; survives killing and restarting an OSD and a mon mid-run without data loss or hang; decoders pass fuzzing without crashes for an agreed duration.

**Where the exit criteria stand.** *Zero byte differences against krbd:* shown in crc and in secure mode (rows 9 and 11: 124,558 operations in 16 cases, 0 differences, the three-way digests equal), at the scale reported there. The design's default for the "long" run (five runs of at least 2 hours and 500,000 operations per image each, `docs/design/core-architecture.md` section 40.1) was not reached by these runs, so whether this scale counts as long is for the maintainers to say; the longer run is the exit run below. *Killing and restarting an OSD and a monitor mid-run:* shown for an OSD under I/O against the stock reader in part C (23 fault cycles, 0 differing bytes, both key types) and for the monitor session (connections killed while maps changed); **not yet shown** for an OSD and a monitor daemon killed under the krbd comparison in both modes, which is what the exit run (`harness/lab/exit-run.sh`, design section 40) does: it has started on the lab and has not reported. *Decoders pass fuzzing without crashes:* shown, 27 targets of 8 CPU hours each, no finding (row 10). Phase 1 is therefore **not closed yet**: it closes when the exit run has reported and the maintainers accept the scales above.

**Open questions / risks.**
- exclusive-lock: may a non-librbd writer ignore it when object-map, fast-diff and journaling are off, or must we take the lock (cls_lock plus watch / notify handling)? Read-only use does not need to resolve this; read-write does. Writers must carry the image's snap context or snapshot copy-on-write breaks.
- Watch / notify on the header (resize, snapshot events): skip for v1 by declaring the image immutable in size while attached?
- Memory budget for OSDMap + CRUSH on large clusters (matters most for iPXE): budgeted and measured on generated clusters for the map half (a compact map of 50 to 80 bytes per OSD, the raw monitor message 0.43 to 0.49 KiB per OSD; the iPXE profile takes clusters up to 2,048 OSDs, the kernel profile 8,192, the harness 32,768, and a bigger iPXE cluster needs a bigger `mon_msg_cap`); the figures on iPXE itself are a Phase 2 measurement.
- Erasure-coded data pools and cloned images: out of v1.

### Phase 2: iPXE `rbd://` SAN driver

**Goal.** `sanboot rbd://...` in iPXE boots a Linux or WinPE image straight from RBD with no gateway, under both UEFI (QEMU + OVMF) and legacy BIOS (QEMU + SeaBIOS), from PXE or from local boot media.

**Milestones.**
1. Build the core into iPXE with a new SAN protocol option (config define, object requirement, URI opener), following the iSCSI / AoE pattern.
2. Block interface: read, write, capacity; per-chunk splitting into object-sized sub-requests issued in parallel inside one SAN command.
3. EFI device path for the device; EFI_BLOCK_IO exposed through the existing EFI SAN backend.
4. `sanhook` of the image visible to OVMF; GPT and ESP readable by firmware.
5. `sanboot` of a Linux image, then a WinPE image.
6. Handoff ACPI table (see `docs/design/handoff-table.md`) installed and visible in a Linux guest (`/sys/firmware/acpi/tables`) and dumpable.
7. Boot-time robustness: reopen after a path failure, cached maps across reopen, sane behavior when a mon or OSD is down.
8. Legacy BIOS: the same device exposed as an INT 13h disk through iPXE's generic SAN layer (`arch/x86/interface/pcbios/int13.c`). Under QEMU + SeaBIOS: `sanhook` visible to the BIOS, `sanboot` of an MBR-partitioned Linux image and a WinPE image, and the handoff table installed and visible as on UEFI.
9. Boot media without PXE: `ipxe.usb` (written to a USB stick with `dd`, BIOS), `ipxe.iso`, and `ipxe.efi` as `EFI/BOOT/BOOTX64.EFI` on a USB stick (UEFI), each with an embedded script (`EMBED=`) that runs `sanboot rbd://...`. The cephx key may be embedded on the media: the user keeps the media safe like any other credential and revokes a lost one with `ceph auth rm`; use one cephx user per image so that revocation is narrow.

**Status.** The driver is written, reviewed and exercised: every milestone works end to end in QEMU against a real Ceph v20.2.5 (a dedicated lab VM on the build machine, its own layer 2, no gateway). Nothing has run on real hardware. The evidence is `harness/lab/p2/results/` (one directory per row, with the command line, the hashes of the binaries, the guest's console and the verdict); the design, the notes, the review and the open issues are in `docs/design/ipxe-driver.md` (the review is its section 18), the measured figures in `docs/design/ipxe-driver-measurements.md`.

| # | Milestone | State |
|---|---|---|
| 1 | The core in iPXE with a new SAN protocol option | done: `SANBOOT_PROTO_RBD`, the `rbd` URI opener, four small patches to iPXE (hooks and error file ids, the BIOS table area, the self-test wiring, the BIOS object), `ipxe/tools/build.sh` imports the glue and the core flat into a copy of the pinned tree. Builds with iPXE's own `-Werror` and no warning for `bin-x86_64-efi/ipxe.efi`, `bin/` (64-bit BIOS) and `bin-i386-pcbios/` (32-bit BIOS) `undionly.kpxe`, `ipxe.pxe`, `ipxe.usb`, `ipxe.iso`; iPXE's licence check on real builds says GPL-2.0-or-later; a Secure Boot build is refused by design and every driver object is `FILE_SECBOOT ( FORBIDDEN )`; 72,520 self-tests of the glue in the 64-bit program (the 32-bit one runs 75 more; both plain and with UBSan) |
| 2 | Block interface | done: iPXE's block interface directly (no SCSI layer), 512-byte blocks, up to 4 MiB per SAN command cut into object operations that run in parallel inside the core, a readahead cache for the 64 KiB reads of boot loaders, synchronous cancel, no copy |
| 3 | EFI device path | done: network path plus one vendor node (default), a SATA node or a URI node on request; the firmware's shell shows the node of each flavour |
| 4 | `sanhook` visible to OVMF | done: row U0, `map -r` lists the device and its partitions, `ls` reads the ESP |
| 5 | `sanboot` of Linux, then WinPE | done for Linux (rows U1 to U3, B1 to B3: GRUB, kernel and initramfs read through the driver, the kernel client then takes the root); WinPE: see "Where the exit criteria stand" |
| 6 | Handoff table installed and visible | done: `/sys/firmware/acpi/tables/rBFT` on UEFI, the low-memory scan on BIOS, all 40 fields of the guest's check agree with the design; `docs/design/handoff-table.md` is v1; the codec was fuzzed for 8 CPU-hours (644 million executions, no finding), like the URL parser (700 million). Windows' own view is not tested |
| 7 | Boot-time robustness | done: a killed and restarted monitor or OSD, a paused guest, a cut link, stopped OSDs, a cluster that is gone for minutes (rows of `harness/lab/p2/results/robust`); the reopen finds the cached session; a path that the cluster does not answer for 30 s is closed and reopened by the SAN layer. The receive window is capped at 64 KiB per connection (review finding R-1); packet loss of 2 % and 8 % on the replies was run, no boot failed because of it |
| 8 | Legacy BIOS | done: the same device as an INT 13h drive; `sanhook` visible (`/sys/firmware/edd`), `sanboot` of an MBR Linux image, the table found by the scan; stack, table area and transfer limits measured; the 32-bit images (`bin-i386-pcbios/`) run the core on its own 16 KiB stack |
| 9 | Boot media without PXE | done: `ipxe.usb` (BIOS), `ipxe.iso` (BIOS and UEFI), `ipxe.efi` as `EFI/BOOT/BOOTX64.EFI` on a USB stick image; each with the script embedded or served |

**Deliverables.** `ipxe/` patch / driver files, build instructions pinned to the submodule revision, QEMU run scripts, the handoff table spec promoted from DRAFT to v1.

**Exit criteria.** In QEMU with OVMF (Secure Boot off) and in QEMU with SeaBIOS, the VM boots a Linux and a WinPE image over `rbd://`, both via PXE and from an iPXE USB image; the handoff table appears in the guest and matches the design.

**Where the exit criteria stand.** *Linux, OVMF and SeaBIOS, PXE and USB stick (and CD):* shown, rows U1, U2, U3, B1, B2, B3 on the final binaries. *The handoff table appears in the guest and matches the design:* shown, 40 of 40 fields on both firmwares. *WinPE:* **shown on the owner's images** (built with the Windows ADK, kept outside the repository): UEFI over PXE and from a USB stick image, BIOS over PXE and from a USB stick image, two or three runs each and no failed run; each boots through the driver to the point where `startnet.cmd` has run `wpeinit` and written `WINRBD-WINPE-OK` to the serial port (61 to 95 s), and the `sata` and `uri` device path flavours boot too. This shows that the boot manager and WinPE's own start work from the driver's disk; it does not show what Windows does with the disk afterwards (WinPE has no `rbd` driver: Phase 3). *Not shown:* real hardware, Secure Boot (refused by design), Windows' view of the table (WinPE has no `rbd` driver in this phase), a network that loses packets for longer than the 30 s watchdog tolerates, an image above 2 TiB.

**Open questions / risks.**
- Direct block ops (ATA / HTTP-block style) vs going through the SCSI layer (iSCSI / usbblk style): **decided: direct** (`docs/design/ipxe-driver.md`, D1); it works for both firmwares.
- Which EFI device path shape lets stock `bootmgr` / `winload` accept the device? **Partly answered:** the default (the network path plus one vendor-defined messaging node) lets the stock boot manager of the owner's WinPE image load `boot.wim` through the driver; the `sata` and `uri` flavours boot it too on the owner's current images (the first matrix's `sata` row stuck on the earlier images, and which of the two changed the outcome is not shown); `winload` for an installed Windows system (WinPE runs from a RAM disk that the boot manager loaded) is **unverified**.
- Choosing a table signature that does not collide with any registered ACPI signature; whether Windows tolerates iPXE's forced OEM ID fields. **Partly answered:** no collision in the pinned iPXE tree or in ACPICA's list; WinPE boots with iPXE's forced OEM fields on UEFI and on BIOS; a Windows boot-start driver reading an unknown signature early, and Microsoft's own list, are **unverified**.
- Boot throughput with a one-command-at-a-time SAN layer while loading the kernel and boot-start drivers. **Measured:** a Linux guest reaches its login prompt in about a minute over PXE on UEFI (the firmware reads 27 MiB); GRUB on BIOS reads in pieces of at most 64 sectors and 98 % of its reads continue the previous one; the first measurements found readahead hurting 1 MiB and 4 MiB commands 5 to 7 times, and the close-out review traced that to the receive window the driver announced (the core's whole room, megabytes, which iPXE's TCP and heap cannot absorb): with the window capped at 64 KiB per connection the default readahead gives 16.4 / 18.4 / 18.5 MiB/s for 127-sector / 1 MiB / 4 MiB commands against 8.8 / 18.3 / 25.7 without it, so the default stays; writes are slow on a long round trip because iPXE's TCP sends one packet per round trip (a boot is read-dominated). Figures: `docs/design/ipxe-driver-measurements.md`.
- 4 MiB `malloc()` heap versus map sizes. **Measured:** iPXE's heap peaks at 248 to 601 kB of 4 MiB with the image hooked; the core's block (4.78 MiB, arena + bulk + readahead cache + core stack) comes from `umalloc()` and a BIOS guest with 12 MiB of RAM opens the image, one with 10 MiB refuses with a line that says how many bytes it wanted. The review found that iPXE's TCP can queue out-of-order data inside the window the driver announces, in that heap, so the window is capped at 64 KiB per connection (finding R-1); heap exhaustion itself was not reproduced with 2 % and 8 % of the replies lost.
- Legacy BIOS: memory for large buffers comes from extended memory below 4 GiB rather than EFI pages; INT 13h addressing and transfer limits through the generic SAN layer, and how Windows on BIOS (MBR, `bootmgr` / `winload.exe`) reads through INT 13h at boot. **Answered for WinPE:** the owner's MBR WinPE image boots through INT 13h (no `edd_describe`) from PXE and from a USB stick image on the 32-bit images (rows W3, W4, two runs each). The `bin/` targets are 64-bit BIOS images; the 32-bit ones (`bin-i386-pcbios/`, 4 KiB stack, the core on its own 16 KiB stack) are what most BIOS machines need, and both are built and booted.
- Upstream iPXE has its own contribution policy: follow its `CONTRIBUTING.md` in full before proposing anything there (each submission needs an accountable author who has reviewed and understands it). New iPXE files also need a `FILE_LICENCE` and a `FILE_SECBOOT` decision; files not marked `FILE_SECBOOT ( PERMITTED )` are not allowed in UEFI Secure Boot signed iPXE builds, and per `compiler.h` third-party contributions need an approved security review to be marked permitted. **Unchanged:** the driver stays out of tree, every file is `FORBIDDEN`, nothing is proposed upstream.
- Licensing inside an iPXE build: tag core files `MIT` and glue files `GPL2_OR_LATER_OR_UBDL`, then run the iPXE licence check (`make bin/<target>.licence`) on a real build to confirm. **Done:** the check reports GPL version 2 or later (the binary links the CRUSH tables, LGPL-2.1-only), so a binary with the driver is distributable under the GPL, not under the UBDL; README.md says so.

### Phase 3: Windows kernel driver as a data disk

**Goal.** A Windows VM attaches an RBD image as a normal (non-boot) data disk through our driver, matching the user-space reference client for correctness and in the same range for performance.

**Milestones.**
1. Fork `wnbd.sys`; strip the user-space request channel and the create / remove machinery that a boot disk does not need; keep storport registration, SCSI emulation, abort / reset handling.
2. WSK transport shim for the core (connect, send, receive, with timeouts); preallocated buffers; dedicated worker threads.
3. Attach by configuration (registry parameters or a small control tool), open image through the core, report size and identity from the image header.
4. Support 512 and 4096 byte logical blocks (WNBD currently rejects anything but 512; root cause not examined).
5. Correctness: `diskspd` / `fio` verify runs, NTFS volume with `chkdsk`, flush semantics, unmap.
6. Performance comparison against Ceph's Windows client (`rbd-wnbd`) on the same cluster and VM.
7. Driver Verifier and static analysis clean on the data-disk path.

**Status.** Part A (milestones 1 to 3) is done and shown live: the driver `windows/driver/winrbd.sys` loads in a test-signed WinPE guest (QEMU/KVM, a copy of the owner's WinPE image), connects to a real Ceph v20.2.5 (the Phase 2 lab cluster), opens an RBD image through the core and Windows shows a disk of the right size and identity. Part B (milestones 4 to 7) **ran on 2026-12-04 in a Windows 11 guest** (`harness/lab/p3b/results/run-20261204-live/`, design section 26.11): 512 and 4096 byte disks, verified I/O under `diskspd` load, NTFS with `chkdsk`, a restart and a re-attach, flush as a barrier under back-pressure, a guest killed under a write load, UNMAP and re-trim, Driver Verifier for about an hour with no bugcheck, the failure cases (a wrong key says so; a polite close ends in FIN, not RST; a dropped peer does not quarantine a slot) and a comparison with `rbd-wnbd`. **No defect of the driver was found; what is not shown is the length of the verifier run (about one hour, not several), Static Driver Verifier, the Debug build under the Verifier, real hardware, and a Windows other than 11 and WinPE.** The evidence of part A is `harness/lab/p3/results/` (one directory per run: the table, the COM1 log of the guest, the driver's own log lines of a lab build, screenshots; the last complete run is `run-20261130-debug-mbr`, 11 of 11) and `docs/design/windows-driver.md` (the design, section 24 for the live test, section 25 for the final review and build matrix, section 26 for part B).

| # | Milestone | State |
|---|---|---|
| 1 | Fork `wnbd.sys` | done: the storport virtual-miniport registration and the SCSI emulation (rewritten: the defects W1 to W9 of the design are not inherited), abort / reset / stop / restart, one fixed LUN; the user-space request channel, the device list, the IOCTLs and the persistent options are gone. WNBD-derived files stay LGPL-2.1-only with WNBD's notices (`wrb_driver.c`, `wrb_adapter.*`, `wrb_sense.*`, `wrb_srb_helper.h`, `winrbd.inf`, `winrbd.rc`); everything else is new and LGPL-2.1-or-later; `third_party/wnbd` is untouched |
| 2 | WSK transport shim | done: one engine thread owns the core and the shim; per connection preallocated IRPs, MDLs and staging buffers; the completion routines only record a result; timeouts are the core's plus two shim deadlines; all I/O-path memory is non-paged and allocated at attach (no allocation per I/O); no kernel API unavailable to a boot-start driver (the table with IRQL and the Microsoft page is design section 11). Shown live: reads and writes across object boundaries, and a 24 s stall of two of three OSDs under a write loop with no I/O error and the first session's connections reset within about a second of a detach |
| 3 | Attach by configuration, size and identity from the image header | done: the driver reads its own registry key at start (`Parameters`: monitors, user, pool, image and options; the cephx key as `Parameters\Secret\Key`) into the struct that the Phase 4 handoff table also fills, validates it once and opens the image through the core; no user-mode service. `INQUIRY` vendor `WINRBD`, serial = the image id, size and 512-byte sectors equal `rbd info` (step T5). A wrong pool, monitor, key or block size gives an adapter that started and no disk (T10). The key's registry ACL (SYSTEM and Administrators) is a decision for the owner and is not exercised in WinPE |
| 4 | 512 and 4096 byte blocks | **done and shown live** (2026-12-04): both disks report 512 / 512 and 4096 / 4096 bytes per sector, raw ranges across object boundaries have one SHA-256 on Windows, the core, krbd and `rbd export`; at 4096 NTFS has 4096-byte sectors and clusters, an aligned partition and `chkdsk` exit 0; nothing crashed (WNBD's 4K crash has no counterpart). Design 26.11 |
| 5 | Correctness: `diskspd` / `fio` verify, NTFS with `chkdsk`, flush, unmap | **done and shown live, with limits**: `diskspd` load beside verified `rbdsmoke` ranges (no `fio` in the guest; `diskspd` has no verify mode), 12 ranges per block size equal on four sides; NTFS with a 192 MiB file and its copy, `chkdsk` and `chkdsk /f` exit 0, kept across an ACPI restart and a re-attach; **flush as a barrier**: 32 writes of 1 MiB in flight (the stock pool has 8 large slots) and a `SYNCHRONIZE CACHE` behind them completed last in 4 of 4 runs, and every write reported complete before a killed guest was on the cluster (13 and 14 of 64); UNMAP: partial and whole objects read back as zeros, a 2 GiB descriptor is refused (cap 1 GiB), one capped command took 75 ms; `Optimize-Volume -ReTrim` took the image from 492 to 112 MiB with the kept file intact. Not shown: the barrier with a pool of one slot (the stock pool forced the backlog; no counter shows it was taken), `fio` |
| 6 | Performance against `rbd-wnbd` | **measured**: `rbd-wnbd` 19.1.0 maps an image on the 20.2.5 cluster (an `aes` key; not an `aes256k` key); interleaved A / B runs, 3 repetitions (5 for the contested cases), host load 6 to 60: `winrbd` is ahead in 4 KiB random read (QD 1 and QD 32) and 4 KiB random write at QD 32, `rbd-wnbd` in 4 KiB write at QD 1 (about 2 ms less per write) and 64 KiB sequential read, and the other cases are not distinguishable (the difference is inside the spread). The lab cluster is one 4-vCPU VM: the numbers are relative and say nothing about real hardware. Design 26.11 |
| 7 | Driver Verifier and static analysis | **partly, shown live**: Code Analysis for Drivers (`DriverMustFixRules` Release and Debug, `DriverRecommendedRules` Release) reports nothing at `/W4 /WX`; **Driver Verifier** (standard set plus randomized low resources, port / miniport interface and additional DDI checking) for about one hour of verified I/O and every failure case: no bugcheck, no corruption, no leak; the attach fails cleanly under injected allocation failures. Static Driver Verifier is not run (owner decision O9: before a release); the Debug build was not run under the Verifier |

**Deliverables.** `windows/` driver and INF, build instructions (VS and WDK versions confirmed against Microsoft documentation), test-signing instructions.

**Exit criteria.** Several hours of verify-mode I/O with Driver Verifier enabled, no corruption, no bugchecks; throughput and latency reported next to the reference client.

**Where the exit criteria stand.** *Several hours of verify-mode I/O with Driver Verifier enabled, no corruption, no bugchecks:* **partly shown**: about one hour of verified I/O under Driver Verifier (two soaks of four profiles at 300 s on the raw disk, NTFS, the flush, unmap and fault cases, a killed guest), no corruption, no bugcheck; **not the several hours**. *Throughput and latency next to the reference client:* **reported** with their spread and the load of the host (design 26.11, `harness/lab/p3b/results/run-20261204-live/e7-summary.txt`); two cases differ by more than the spread, the others do not. *Deliverables:* the driver and INF (`windows/driver/`), build instructions confirmed on the build host (`windows/build/README.md`, a CI job in `.github/workflows/windows-driver.yml` that has not yet run on a hosted runner) and test-signing instructions (`windows/README.md`; test signing was done only in throwaway guests, the certificate made inside the guest and its key deleted; the project signs nothing).

**Open questions / risks.**
- Toolchain: WNBD uses VS2019 and WDK 10.0.20348; confirm which current VS / WDK to use, and whether ARM64 matters. **Decided and built:** Visual Studio 2022 Build Tools 17.13 (MSVC 14.43, `v143`) with the WDK / SDK 10.0.26100.6584 from NuGet, x64 only (`windows/build/README.md`, with the hashes of the packages); ARM64 is out of scope until the owner asks.
- Per-I/O context: storport SRB extension or an own preallocated pool. **Decided:** an own pool; the SRB extension holds a pointer and a generation, because a request inside the core cannot be torn out when storport must complete the SRB in a reset (design D3).
- Whether a storport virtual miniport can be the boot disk adapter at all (see Phase 4) should be tested early, even in this phase, to avoid a dead end. **Partly answered:** a root-enumerated virtual miniport loads and serves a data disk in WinPE; whether it can be the *boot* adapter (critical device database, `Enum\Root` without a user-mode install step) is **unverified** and is the first experiment of Phase 4 (design 13.3).
- Licensing: keep WNBD-derived files LGPL-2.1-only; keep the MIT notice if any code from the old WSK wrapper is reused. **Done:** every file derived from WNBD is LGPL-2.1-only with WNBD's notice and a statement of what changed; no code of the old WSK wrapper was copied.
- Where the cephx key lives (registry value under a key with an ACL for SYSTEM and Administrators): **an open decision for the owner** (design 8.4). It protects from non-administrators only.

### Phase 4: boot-start system disk

**Goal.** A Windows installation lives on an RBD image and boots through iPXE with no iSCSI and no gateway; the Windows driver takes over the same image.

**Milestones.**
1. Prove the plain case first: install Windows to a disk image, then make the disk visible to iPXE and firmware; confirm `bootmgr` / `winload` start from it (read-only is enough here).
2. Find out how a boot-start storport driver reads our handoff table early in boot (statements about Windows boot-start drivers and the boot process in this plan are to be verified against Microsoft Learn before we rely on them), and what Windows requires for a boot-critical storage adapter (hardware-ID enumeration, boot-critical device database, driver service group and ordering).
3. Boot-start NIC and TCP/IP: make the NIC driver and tcpip load before the storage driver needs the network, or decide to run a minimal network path in the driver. Choose and document.
4. Driver takes the NIC identity and address from the handoff table, connects, opens the image, becomes the system disk with the right disk signature / identity so the boot volume is found.
5. Offline driver injection (DISM) of the boot-start driver and required service registry entries into the image; documented, scripted.
6. Full boot to desktop in QEMU / KVM, then on one physical machine with PXE.

**Status.** Part A (milestones 1 to 3 and the boot-adapter question) **ran on 2026-12-15** in throwaway QEMU guests against the Phase 2 lab cluster (`harness/lab/p4/`, evidence in `harness/lab/p4/results/`, design section 27 of `docs/design/windows-driver.md`). A stock Windows 11 IoT LTSC 2024 image on RBD starts `bootmgr`, `winload` and the kernel through iPXE `sanboot rbd://` and stops with `INACCESSIBLE_BOOT_DEVICE`, as predicted. `winrbd.sys`, injected **offline** with DISM plus the service and device-node registry entries as a **boot-start** driver, is loaded by `winload`, its root-enumerated device node is made from the offline registry, and Windows accepts the disk behind it as the **boot and system disk** (`IsBoot`, `IsSystem`, lock screen in 49 s) when that disk is a local copy of the image mapped into the guest (QEMU `ivshmem`), with no network. The boot-time network was measured (a boot-start driver gets WSK 2.6 s after `DriverEntry`; `tcpip` and `NDIS` are boot-start, the NIC miniport is not; a static address works without a user-mode service; DHCP is a user-mode service, so the address has to be static or come from the firmware) and the choice is documented: **the OS stack with the NIC miniport promoted to boot-start**. **The disk over the network is not reached**: with iPXE as the firmware leg the kernel loads the driver, but with a 90 s wait in `HwFindAdapter` WSK was not ready (the reading that the wait holds up the network's start is inferred, not measured) and with no wait `INACCESSIBLE_BOOT_DEVICE` came first; iPXE also stalled on the injected image at the default read-ahead (cause not determined). **Not shown (after part A):** the handoff table read by a boot-start driver, crash dump and hibernation, a production-signed driver, real hardware, a sealed real-world Windows template (not fetched).

Part B (the same lab, **2026-12-15**; design section 28; the image procedure is `docs/boot-image-preparation.md`) **boots a Windows 11 system disk served from RBD over the network through `winrbd.sys`, to the lock screen, five cold boots in a row (three with a clean shutdown, one ended by a power cut, one after it), in QEMU / UEFI with no local disk and no gateway.** The boot-start driver reads the iPXE `rBFT` table (AuxKlib from `HwFindAdapter`; the key rides in the table with `handoff=key`), the NIC miniport is boot-start with a static address written into the image, the driver binds to the table's address. Three measures were needed, two of them shown necessary by a failing run each: `winrbd.sys` loads after the network stack (a service group at the end of `ServiceGroupOrder\List`: with the default order the adapter's PnP start comes before the NIC's and a long `HwFindAdapter` wait blocks the NIC, which is one of two defects part A's run had at once: part A also had a demand-start `afd.sys`, and its log matches that one (H3); no run separates the two for part A), `afd.sys` (the WSK provider) is boot-start (without it WSK does not exist for 90 s), and `AttachWaitMs` is 90 s because the image opened 29 to 37 s after boot start when the kernel waited for the driver and about 12 s after boot start when nothing waited (the network came up shortly before; the cause of the difference is **not determined**; the least working wait was not tried). A reinitialization routine and a held LUN scan were measured as alternatives and are no better. **Not shown:** real hardware, BIOS, crash dump and hibernation, Secure Boot, a production-signed driver, a debugger (the exit criterion's log is the driver's serial log: WinDbg is an owner decision), the least working wait, other NIC models and Windows builds, a login (the lock screen is the end of the test).

Part C (the same lab, **2026-12-15**; design section 29) **closes Phase 4 in QEMU.** *The debugger:* Microsoft's `kd` (downloaded into a throwaway debugger guest only, over a serial line) shows **the loader's view of the boot disk** (ARC boot device `multi(0)disk(0)rdisk(0)partition(3)`, the GPT GUID that is inside the image) and **the kernel marking the boot partition (`nt!IopMarkBootPartition`, called from `nt!PnpBootDeviceWait`, 39 s after boot start) after `winrbd` had opened the image at 37 s**, with `!drvobj` / `!devnode` showing the driver's adapter and its `disk` node started, and the driver's own trace in the same transcript; the booted Windows reports `Disk 0 ... boot True, system True` with the same GUID. *The attach wait* is an upper bound that ends the moment the image is open (measured: 6 ms), and **its least working value was measured: about 7.5 s (6.5 s fails, 7.5 s passed in four boots of four)** (`AttachWaitMs` 0 and a smaller value than that fail with `INACCESSIBLE_BOOT_DEVICE`, 10 s and 20 s pass; the documented default is 30 s). *Why the image opens only 37 s after boot start* (28.5 F5): with the system disk behind the network the network is usable at **36 to 38 s whatever the wait** (10, 20, 90 s), and with a local system disk it is usable 4.6 to 7.1 s after the driver releases the PnP worker; the kernel debugger shows no unstarted device node and the PnP worker blocked in the driver's wait, so the component that holds the network until then is **not identified** (the kernel's boot-device wait is the suspect, *inferred*). *The bind fallback* (after three failed connects the wildcard bind, logged once) is in the driver with a host test, and an image whose Windows address differs from the table's **boots**; **but the rule gives the table's address up within 4 s of every boot** (the interface has no address for 30 s or more), which is the owner's to look at. *The key default* is the handoff table, the registry value the fallback (design 8.4). *The lab* cannot fill its RAM disk any more (discard end to end, a 72 GiB cap, an import guard: a full run 5.3 to 1.4 GiB of OSD files). The iPXE read-ahead stall of part A was **not reproduced** at the default setting. **With the 17 cold boots of parts B and C (no gateway: the five of part B end at a kept lock-screen frame; the twelve of part C end at ssh answering and `Get-Disk` saying boot and system, and no lock-screen frame is kept for them) and the debugger excerpt, the exit criteria are met in QEMU, with one caveat that is the owner's call: the criterion says login and nobody logged in at the console. Phase 4 is done in QEMU on that reading; the physical-machine half (milestone 6) is postponed by the owner.** **Not shown:** a login (a running system with ssh answering is the end of the test), hardware, BIOS, crash dump and hibernation, Secure Boot, a production-signed driver, other NIC models and Windows builds, a late debugger stop (a breakpoint at the lock screen), the component behind the 37 s.

| # | Milestone | State |
|---|---|---|
| 1 | Plain case: `bootmgr` / `winload` from an `rbd://` disk | **done for UEFI** (2026-12-15): OVMF + iPXE, no local disk, the stop code `INACCESSIBLE_BOOT_DEVICE` after 98 s and 2,848 object operations, `devpath=vendor`; the stock ESP has no `\EFI\BOOT\BOOTX64.EFI`, a copy of `bootmgfw.efi` was added. BIOS (SeaBIOS, MBR, Windows 10 10240 zh-CN, INT 13h through the 32-bit `ipxe.pxe`): **done**, the same stop code after 61 s and 969 operations |
| 2 | How a boot-start driver reads the handoff table; what Windows requires of a boot-critical storage adapter | **adapter: done in QEMU** (design 27.3): no `CriticalDeviceDatabase` exists in this Windows build; `Start=0` plus the device node in the offline `Enum` was enough; the minimal set is not bisected. **Handoff table: done for UEFI** (2026-12-15, design 28.2): `AuxKlibGetSystemFirmwareTable('ACPI', 'rBFT')` from the boot-start `HwFindAdapter` reads the 231 to 232 byte table, key included. BIOS `xbftab`: not run |
| 3 | Boot-start NIC and TCP/IP, or a minimal network path | **decided (27.4) and shown to boot a system disk (28.4 to 28.6)**: the OS stack, NIC miniport `Start=0`, static address in the image (no gateway), plus a **late load group** for `winrbd`, **`afd.sys` boot-start** and `AttachWaitMs` (an upper bound; part C: the least working value is about 7.5 s in the lab and the default proposed in part C was 30 s, design 29.4, and **the product default is 60 s since the owner's decision of 2026-12-16, design 30.2**; part B ran with 90 s). A minimal network path of our own is not needed for the boot; crash dump is undecided and not tested (Phase 5) |
| 4 | Driver takes NIC identity and address from the handoff table, connects, opens the image, becomes the system disk | **done in QEMU** (design 28.5 to 28.7): the driver binds to the table's address, opens the image 36.8 to 38.9 s after boot start and `Disk 0` is the boot and system disk with the image's GPT GUID, no second disk. Part A's obstacle was the load order (28.5 F1). Part C: the bind is given up after three failed connects (29.5), **counted only from 45 s after the adapter's start since 2026-12-16 (30.2: the table's address is kept in every boot where it is right, the fallback fires 3 failures after the grace when the image's address differs, and that boot still works and logs in)**; the attach wait can be as short as about 7.5 s (29.4) |
| 5 | Offline injection (DISM) | **scripted for the lab** (`harness/lab/p4/guest/inject.ps1`): DISM puts the package in the store, copies `winrbd.sys` and makes `Services\winrbd` with `Start=3`; the device node and `Start=0` are written by the script; an injection from a Windows with the same image as its own disk changes the image's partition GUIDs (found the hard way) |
| 6 | Full boot to desktop in QEMU / KVM, then on one physical machine | QEMU: **to a running system from RBD over the network, 17 cold boots in parts B and C** (28.7, 29: ssh answers and `Get-Disk` says boot and system, a lock-screen frame is kept for the five of part B), **and four boots in Phase 5 part A that end with a login at the console, with the lock screen and the desktop in kept frames** (30.3); physical machine: **not done, postponed by the owner** (what it needs: design 28.9) |

**Deliverables.** Working boot path, `docs/` procedure for preparing an image, handoff table spec v1 final.

**Exit criteria.** Cold boot to login, repeated, with no gateway in the path; a short log from WinDbg showing the driver took over the disk from the firmware view. **State after part C:** 17 cold boots to a running system (parts B and C, no gateway; the lock screen is in a kept frame for the five of part B, for the twelve of part C ssh answers and `Get-Disk` says boot and system; no login at the console, so whether this closes the criterion is the owner's call) and a `kd` excerpt that shows `winrbd` took over the disk the loader booted from (design 29.3, with the driver's own trace): **met in QEMU: Phase 4 is done in QEMU, and the physical-machine half is postponed by the owner.** Not shown (after part C): a login at the console, hardware. **Update, Phase 5 part A step 1 (2026-12-16, design 30.3): the login is now shown. Four more cold boots of the network system disk (no gateway, no local disk) ended with a login at the console of the throwaway guest: the lock screen and then the desktop are in kept screen frames (QEMU `send-key` into the sign-in screen, the password read from a file of the lab box and never logged), `quser` says the account is `Active` on the console with an `explorer.exe` in session 1, and `Get-Disk` says `WINRBD RBD DISK`, boot and system. The criterion "cold boot to login, repeated, with no gateway in the path; a short debugger log" is therefore met as written, in QEMU; the physical-machine half of milestone 6 is still the owner's postponed item.**

**Open questions / risks.**
- Is WSK available to a boot-start storage driver at the point it needs it? **Answered (design 27.4, 28.5, 28.6): yes, 0.1 s after `DriverEntry` when `afd.sys` is boot-start and `winrbd` loads after the network stack; not at all within 90 s when `afd.sys` is demand-start (H3); not before the driver's own start returns in the default load order (H4).** **F5 (why the image opens only 29 to 37 s after boot start) is measured to a regularity (design 29.4): with the system disk behind the network the network is usable at 36 to 38 s whatever the wait, the system gives up waiting for the boot device about 28 to 30 s after the adapter's start returns, and the least working `AttachWaitMs` is about 7.5 s; what holds the network until 37 s is not identified (part C).** **Phase 5 part A step 1 narrows it (design 30.4): see the Phase 5 status.** Open: whether other NIC models, builds and a real switch change the figures.
- (Older note) Old WNBD only used WSK after full boot, so there was no evidence either way in the repo before part A.
- Does a virtual miniport work as the boot disk adapter, and does Windows insist on a crash-dump / hibernate capable path? **The first half is answered: it works (27.3). The second half is not tested.**
- Key handling in the handoff table (see the design doc): the cephx key is readable by the OS administrator.
- Secure Boot is off in this phase; later work depends on signing options.

### Phase 5: hardening

**Goal.** Make it survivable: no deadlocks in the paging path, working crash dumps, graceful behavior when the cluster changes.

**Work items.**
- **Paging-path safety.** Everything the I/O path touches is preallocated and non-paged; no allocation, no waiting on something that itself may need paging. WSK / tcpip may allocate on their own; design around it (dedicated threads, reserves, bounded queues) and test under memory pressure.
- **Crash dump and hibernation.** Dump-mode I/O is polled and runs with no normal OS services. Decide the approach (own minimal polled network path vs a dump stack provided by the NIC driver), implement, and test with forced bugchecks and hibernate / resume.
- **OSD / map changes and reconnects.** Resend in-flight ops on map change, connection reset, mon failover, ticket expiry; idempotent retries; measured recovery time.
- **Fault injection.** Packet loss, delay, reordering, OSD kill, mon kill, full map churn (add / remove OSDs, change CRUSH), and cephx ticket rollover during I/O.
- **Driver Verifier** (all standard checks plus low resources simulation), static analysis, fuzzing the kernel build of the decoders.
- **Documentation** for deploying on a test network, with the signing policy repeated.

**Status.** **Part A, step 1 (2026-12-16; design section 30; the evidence is `harness/lab/p5/results/`) closed Phase 4's leftovers and measured the network floor in parts (the cause of the 30 s is partly read from code and inferred; see below).** *The bind rule* of Phase 4 part C now counts failures on the table's bound address only from **45 s after the adapter's start** (the interface has no address for about 30 s of every boot): the table's address is kept in every boot where it is right, and an image whose address differs gives it up three failures after the grace and **still boots and logs in** (host test: 3,960,965 checks, 0 failed; four boots). *The attach wait*: the product default of `AttachWaitMs` is **60 s** (code for a boot disk named by the table, documents, scripts). *The login*: four cold boots of the network system disk end with a **login at the console** (design 30.3; Phase 4's exit criterion is met as written, in QEMU). *The 36 to 38 s*: **measured: the protocol binding of a NIC starts 30.0 s after its miniport is attached** (7 traced boots; the debugger shows the time-out work item `ndis!ndisInitModeTimeoutWorkItem` running the bind engine at 33.2 s; a 30,000 ms constant is read in the disassembly of `ndis.sys`, not seen running; the local-disk boot of the same image binds 3.6 s after the attach), then **3.2 to 3.5 s of duplicate address detection** of the static address (switched off by `ArpRetryCount` = 0 from the second boot of an image on). **With the NDIS filter drivers that are not boot-start made boot-start in the image the network is usable at 7 to 9 s after boot start** (a single change, `Psched` `Start` = 0, is enough: three boots at 7.6 to 9.5 s; *inferred, not shown:* why (a cycle between the filter driver, the boot device and the network) and what ends the wait in a local-disk boot; one NIC model, one Windows build, no login repeated on those images). Not started after step 1: paging-path safety, reconnects, fault injection, Driver Verifier (part A, later steps); crash dump, hibernation and the soak (part B); the physical PXE machine stays postponed. **Open decisions of the owner** are listed in design 30.5 (the filter drivers in the image recipe, the DAD). **Step 2 (2026-12-16, design 30.9 to 30.15; the evidence is `harness/lab/p5/results/run-20261216-p5b-*`) did the paging path, the cluster changes and Driver Verifier.** *H1:* the audit of everything on the I/O path is a table with file:line (30.9.1): nothing allocates after attach, nothing waits on the I/O path, no lock is held across a WSK call; **two defects of the engine thread were fixed** (it called CNG, code that may be paged out, for every cephx handshake: now a non-paged ring of random bytes filled by a thread of its own; and it ran at priority 8: now `LOW_REALTIME_PRIORITY`), and one fact is written down (629 bytes of `aux_klib` stubs are pageable, called at attach only). Measured: **the network system disk with the pagefile on it ran 35 minutes under memory pressure** (3 GiB of memory, 5.2 GiB committed, page-ins up to 26,947 a second, the pagefile 1 GiB in use) with 15 busy threads: **0 errors, 0 mismatches, no hang, no bugcheck**, 1,035,498 requests, no pool exhausted. *H2:* 67 minutes of the verified workload on the system disk while an OSD was killed (stall 0 to 0.1 s), the monitor restarted (1.3 s) and killed (11.6 s: no effect on I/O), OSDs marked out and in, a PG moved, CRUSH reweighted, an OSD removed (4 to 141 new map epochs each, no stall event, at most 3.4 s per operation) and, in a separate run, made again under load (78 map epochs: the slowest operation 5.2 s and 4 s in which none finished) and the lab network impaired with `tc netem` (3 % loss: one 3.2 s stall; outages of 10 and 20 s: the disk answers again 2 to 4 s after the link is back): **294,574 operations, 0 errors, 0 mismatches**; with 60 s ticket lifetimes the driver replaced its monitor session every 45.3 s for 10 minutes without an effect on I/O (that these are the ticket renewals is inferred: no `tickets renewed` event was logged); the lab has one monitor, so there is no monitor failover to show. *H3:* the boot driver under Driver Verifier (standard set plus Low Resources Simulation plus Storport Verification) for a boot and 35 minutes of the H1 load: **no bugcheck, no violation**; the driver's 180 allocations are all at attach, so the low-resources simulation had nothing to fail. **A finding of H1, pre-existing and not understood (30.11): a clean shutdown or restart after a disk workload does not finish** (the boot NIC's network is gone 45 s into the shutdown with the last requests in flight; idle shutdowns pass in 21 s; the step-1 driver does the same); a second one (30.12.2): three refused connects to a dead monitor make the driver give up the table's address. Open decisions of the owner: design 30.14. The Phase 1 exit run was started again and ended after 8 minutes (the lab VM ran out of memory and killed a comparison tool): no verdict, lab VM stopped (30.15). A review after the step made an empty random-byte ring fall back to CNG instead of failing the client, raised the refill thread's priority and left the per-event log lines in lab builds only (30.9.2). Not started: crash dump, hibernation and the soak (part B); static analysis and fuzzing of the kernel decoders.

**Exit criteria.** A soak test (VM running a mixed workload while the cluster is disturbed) runs for an agreed duration without data loss or bugcheck; crash dump from a forced bugcheck is written and readable; hibernate / resume works or is documented as unsupported.

**Open questions / risks.**
- Whether crash dump and hibernation can be supported at all on a network system disk with this design; the answer may be "documented limitation".
- Signing: development uses test-signing; anyone deploying beyond a test network must obtain Microsoft attestation signing for their own build. This project ships no production-signed binaries.

### Test environment

- **Hypervisor:** QEMU / KVM with OVMF (UEFI), Secure Boot off, and with SeaBIOS (legacy BIOS); virtio or e1000e NIC depending on what the boot-start NIC driver story needs.
- **Windows:** test-signing enabled (`bcdedit /set testsigning on`); a debuggee VM with WinDbg attached over serial, or KDNET over a **separate** NIC (so debugging traffic does not share the NIC under test).
- **Ceph:** a small test cluster, for example single host deployed with cephadm, 3 OSDs on files or loop devices, with a replicated pool for RBD. Enough to test CRUSH and map changes; a second multi-host cluster later for failure testing. Dedicated cephx entity with caps limited to the test pool.
- **Oracle:** a Linux machine with krbd mapping the same images; `ceph osd map`, `crushtool --test`, `rbd info` for ground truth.
- **PXE side:** dnsmasq or similar providing DHCP and TFTP / HTTP for the iPXE binary and scripts.
- **Physical machine:** one spare UEFI PC on the same test LAN for Phase 4 and 5, with a serial or KDNET debug path.
- Never point experiments at a cluster that holds data you care about.

---

<a name="zh"></a>

## 中文

### 基本原则

- 一份可移植 C 核心,三种承载方式:Linux 测试台、iPXE、Windows 内核。协议层的 bug 在测试台里修,那里调试成本最低。
- Linux krbd 是标准答案:同一个镜像,经我们的核心读出的字节必须与经 krbd 读出的字节一致。
- 对 Ceph 和 Windows 内部实现不做任何假设。每一条结论要么对照源码 / 真实集群 / Microsoft 文档核实过,要么列为未决问题。
- 第一个目标是**固定的某一个 Ceph 版本**和**一个狭窄的镜像配置**,放宽留到以后。

v1 镜像配置(拟定,Phase 0 确认):RBD format 2、默认条带(stripe_count 1,stripe_unit 等于对象大小)、副本数据池、无父镜像(非克隆)、关闭 journaling、关闭 object-map 与 fast-diff。exclusive-lock 的处理仍是未决问题(见 Phase 1)。

### 起点:固定版本的参考源码里有什么

核对对象是 `third_party/` 下的子模块(iPXE `9261ebe38`,WNBD `20e029d04`,标签 0.7.0)。

iPXE:

- `src/core/sanboot.c` 是建立在块设备接口之上的通用 SAN 层;EFI 后端 `src/interface/efi/efi_block.c` 把 SAN 设备以 EFI_BLOCK_IO 发布出来,再让固件的文件系统驱动去绑定它。
- 新增 URI 方案要注册一个 `struct uri_opener`(`iscsi`、`aoe`、`usb` 都是这样)。目前没有 `rbd` 或 `ceph` 方案。
- ACPI 机制(`struct acpi_descriptor`、`struct acpi_model`、`acpi_install`)是通用的。`src/net/aoe.c`(aBFT)是最小的完整例子,`src/drivers/block/ibft.c` 是较大的例子。在 EFI 下表通过固件的 ACPI 表协议安装,iPXE 会改写表头的 OEM ID 和 OEM table ID,所以我们的表只能靠 4 字符签名或表体字段来识别。如果固件没有 ACPI 表协议,`efi_block_describe` 会返回"不支持",该设备的整个 `sanhook` / `sanboot` 都会失败,而不只是少一张表。每次描述都会卸载并重新安装所有表,所以这张表必须每次都能幂等地重建。
- SAN 层一次只发一条命令(超时 15 秒;默认重试 10 次,可用 `san-retries` 设置修改),跨 OSD 的并行只能在一条命令内部做。`malloc()` 堆是固定的 4 MiB(`src/core/malloc.c` 里的 `HEAP_SIZE`),但大块内存可以用 `umalloc()`,它在 EFI 下由 `AllocatePages` 支撑(`src/interface/efi/efi_umalloc.c`),所以堆上限只约束 `malloc()`。没有线程,一切都在主循环里跑。
- 已有 AES(CBC、GCM)、SHA-1/2、HMAC、HKDF 和 DRBG;**没有 CRC-32C**(只有 `src/crypto/crc32.c` 里的 IEEE CRC-32),所以要在核心里新写一份,例如查表法或 slicing-by-8。
- `ExitBootServices` 之后,iPXE 的块设备和网络不可用。

WNBD:

- `wnbd.sys` 是 storport 虚拟 miniport。磁盘由用户态 IOCTL 在运行时创建;I/O 通过 fetch / respond 两类 IOCTL 转给用户态进程。驱动里目前没有网络代码。
- 按现状它不能启动系统卷:适配器是 root 枚举的,每块盘都依赖用户态进程,也没有转储模式或休眠处理。INF 里声明了 `SERVICE_BOOT_START`,但仅凭这一点能否得到启动关键适配器,尚未核实。
- WNBD 的历史里有一个走 WSK 的内核态 NBD 客户端,每块盘有请求线程和应答线程,没有重连逻辑。驱动在提交 `59da53f`("driver: drop NBD implementation")中删掉了它;最后一个还带着它的树是 `59da53f^`。它用的是 ksocket_wsk 库(MIT,Petr Benes)。可作结构参考。
- 当前驱动把块大小硬性限制为 512 字节。构建环境为 VS2019 / WDK 10.0.20348,仅 x64。

### Phase 0:协议研究与规格笔记

**目标。** 在写核心之前,对固定的某个 Ceph 版本,弄清线上到底传哪些字节。

**交付物。**
- `docs/spec/` 笔记(用自己的话写,注明出处):msgr2 的 banner、帧、握手与 tag;cephx 的交互与加密细节;mon 订阅与 map 下发;OSDMap 与 Incremental 编码(只取需要的子集);CRUSH 的 map 编码、哈希与 straw2;MOSDOp / MOSDOpReply 编码与操作码;RBD format-2 头部读取方式(cls_rbd 方法或 omap 键)与数据对象命名。
- 确定下来并写明的受支持 Ceph 版本和 v1 镜像配置。
- 从真实测试集群抓取的报文(已清除密钥),作为测试向量。

**退出标准。** 核心需要的每个线上结构,笔记里都有来源引用,并已用测试集群的抓包或 `ceph` / `rbd` / `crushtool` 输出核对过。

**未决问题 / 风险。**
- 固定哪个 Ceph 版本(Quincy / Reef / Squid 或更新)?编码是带版本的。
- msgr2 版本:[msgr2 文档](https://docs.ceph.com/en/latest/dev/msgr2/)说 `CEPH_MSGR2_FEATURE_REVISION_1` 让 2.0 和 2.1 的对端可以通信;固定的那个版本对客户端期望哪一种,仍需在测试集群上确认。
- crc 模式与 secure 模式:[msgr2 配置文档](https://docs.ceph.com/en/latest/rados/configuration/msgr2/)里 `ms_client_mode`、`ms_service_mode`、`ms_cluster_mode` 的默认值是 "crc secure",所以只支持 crc 时默认设置应该能通过,但对只允许 secure 的集群会失败;在测试集群上用 `ceph config help ms_service_mode` 确认。secure 模式需要 AES-128-GCM;msgr2 文档给出了 nonce 的构造(由 connection secret 提供初始值),但没有给出密钥派生。
- 公开文档里没有的:数字 tag 值、完整的 `ceph_msg_header2` 布局、secure 模式的密钥派生、cephx 的加密算法 / IV / 摘要细节([cephx 文档](https://docs.ceph.com/en/latest/dev/cephx_protocol/)只有高层描述),以及 RBD 头部中 size / features / snap context 对应的方法名([rbd-layering 文档](https://docs.ceph.com/en/latest/dev/rbd-layering/)讲了 `rbd_header.$id`、`rbd_id.$name`、`rbd_directory` 和部分 `cls_rbd` 方法,但没有这些)。文档里有的:32 字节的帧前导、CRC-32C 参数(多项式 0x1EDC6F41、初始值)、`ceph v2\n` banner 和 nonce 布局。
- 在把 Ceph 用户态文件当作参考之前,需要确认它们各自的许可。

### Phase 1:可移植 C 核心与 Linux 测试台

**目标。** 一个 C 库,由 Linux 程序驱动,能打开 RBD 镜像并读写,结果与 krbd 逐字节一致。

**里程碑。**
1. 定义适配层接口(套接字、内存、时间、随机数、加密、日志);给出 Linux 实现。
2. 经 msgr2 连上 mon(banner、hello、帧、CRC-32C)。
3. cephx 认证;取得 mon 与 OSD 服务的 ticket;到期前续期。
4. 订阅并接收 OSDMap;解码所需子集;跟随增量,缺增量时重新拉取完整 map。
5. CRUSH 映射:对象名 -> PG -> OSD 列表。**对大量合成的对象名,结果与 `ceph osd map` 一致**,覆盖多个存储池,包括 upmap / pg_temp 的情况。
6. OSD 会话与对象读写,带 tid 跟踪,map 变化或连接重置时重发。
7. RBD format-2 打开:镜像名解析为 id,读取 size / order / object prefix / features / snap context;对不支持的配置给出清晰报错。
8. 镜像级读写,稀疏语义正确(缺失对象读出为零)。
9. 在同一镜像上与 krbd 逐字节比对,使用随机与规律模式的 I/O,包含不对齐和跨对象请求。
10. 对每个解码器(帧、OSDMap、CRUSH、应答)做单元测试和模糊测试。内存受限模式:固定预算、不无限分配,因为 iPXE 只有 4 MiB 堆,Windows 则需要预分配的内存池。
11. 可选阶段:在 crc 模式之外加入 secure 模式(AES-GCM)。

**当前状态。** 线路与认证这一半已完成并加固;map 与定位这一半(里程碑 4、5)同样已完成并加固;对象读写这一半(里程碑 6 至 8)已完成并加固,并在实验集群上验证过(含 OSD 被杀与读写进行中的 map 变化);与 krbd 的比对(里程碑 9)和 secure 模式(里程碑 11)已完成,并已在实验集群上验证:对内核映射设备在 crc 与 secure 两种模式下零字节差异(见下表第 9、11 行);第一阶段本身尚未收尾,因为退出标准中的一条(杀掉 OSD 与 mon 的长时间运行)还没有出结果(见下)。细节与证据见 [`core/README.md`](../core/README.md) 和 [`harness/README.md`](../harness/README.md)。

| # | 里程碑 | 状态 |
|---|---|---|
| 1 | 适配层接口与 Linux 实现 | 完成:核心以数据形式接收内存与时间,只回调宿主的 `random` 和 `log`;Linux 宿主在 `harness/host/` |
| 2 | 经 msgr2 连接 mon | 完成:banner、hello、帧、CRC-32C,crc 模式,revision 1;已与公开抓包和实验集群核对 |
| 3 | cephx、ticket、续期 | 完成:两种密钥(`aes`、`aes256k`)、mon 与 OSD 的 ticket、authorizer、会话内续期 |
| 4 | OSDMap | 已完成,需调用 `wr_config_enable_maps()`:引擎自己把 mon 发来的 `MOSDMap` 解码成只含所跟踪存储池的紧凑 map,按增量跟随集群,缺口或坏图后重取完整 map,mon 会话中断时继续使用已持有的 map;不调用该函数时仍按原样交出原始 `MMonMap` / `MOSDMap` 字节。已用实验集群自己的 map、增量和 `ceph osd dump` 核对,并做了实机验证:客户端用两种密钥类型登录真实 mon 并接收 map |
| 5 | CRUSH、对象到 PG 到 OSD | 已完成,同一开关:副本池、基于 straw2 / straw / list / uniform 桶的 `firstn` 规则、`choose_args`、upmap、upmap primary、`pg_temp`、`primary_temp`、主 OSD 亲和度、reweight、out、拆分与合并进行中、带与不带 HASHPSPOOL 的池。在实验集群上与 Ceph 自己的工具(`ceph osd map`、`osdmaptool`、`crushtool`)比对:共 132,358 次比较(53 个保存的集群状态、82 次 `crushtool` 运行),0 处差异。tree 桶、`indep` 与 MSR 规则、纠删码池、缓存层、stretch 池会以每个池的状态码明确拒绝 |
| 6 | OSD 会话、对象读写、重发 | 已完成,需调用 `wr_config_enable_osd()`:OSD 连接是引擎连接表里的普通槽位,各有自己的 cephx 握手上下文;MOSDOp v9 / v8、MOSDOpReply、MOSDBackoff、带 tid 的操作表、连接丢失或 map 变化后用同一 tid 重发、超时后重置会话、取消时已发出的写留下"僵尸副本"。已对模拟 OSD(`osd.*`、`client.osd.*`)和真实实验集群(两种密钥类型)验证,包括 OSD 停止或被杀后重启、OSD 标记 out 再 in、读写进行中用 `pg-upmap` 移动 primary:与模型及 `rbd export` 的结果逐字节无差异 |
| 7 | RBD format 2 打开 | 已完成:名称到 id、一条消息读完 header 调用、size / order / prefix / features / 快照上下文、带稳定状态码的拒绝(默认特性作为写入者、克隆、花式条带、配置档放不下的快照上下文)、写入者定期刷新 header。实机:写入者配置档能打开,被拒绝的镜像以各自状态码拒绝,数据池镜像由宿主指定池名后可打开 |
| 8 | 镜像块读写 | 已完成:READ、WRITE、FLUSH、DISCARD、WRITE_ZEROES,重叠请求按提交顺序执行(栅栏),请求超时与取消,完成项由宿主拉取。模拟环境中与平面模型逐字节一致(`rbd.*`、`client.osd.*`),实验集群上与官方工具一致(`harness/lab/live-rbd.sh`、`harness/tools/osd_fault_lab.sh`) |
| 9 | 与 krbd 比对 | 已完成:比对引擎与 `wr-krbdcmp` 工具(经核心与内核映射设备对同一镜像做随机、固定图样、非对齐和跨对象读写,检查点扫描,与 `rbd export` 的三方摘要,把每处差异归因到设备或核心)及其实验室脚本,有针对模拟集群的单元测试和脚本的干跑。**已在实验集群(Ceph v20.2.5)上验证:零字节差异。** 每轮 8 个镜像,order 12、16、22、25(对象 4 KiB、64 KiB、4 MiB、32 MiB),大小不是对象大小的整数倍;核心在一半用例中用 `client.winrbd`(aes256k),另一半用 `client.winrbd-aes`(legacy),krbd 始终用 legacy 密钥的用户。每个用例:边界情形(对象边界、最后一个不满的对象、越界拒绝),然后在三个方向上(核心写 krbd 读、krbd 写核心读、交错)做随机的非对齐与跨对象的读、写、discard、write-zeroes、flush,整镜像扫描在核心、krbd 与模型之间比较,最后把官方 `rbd export` 与核心比较。crc 轮(krbd `prefer-crc`,4 个镜像并行):8 个用例全部通过,40,641 次操作,核心写 20.0 GiB、krbd 写 15.7 GiB,双方各读约 46.5 GiB,16 次整镜像扫描(每次约 18.2 GiB),0 处差异。对整个镜像做的独立三方 SHA-256(内核设备 O_DIRECT、`rbd export`、核心读取)在做过的三个用例中全部一致(crc、order 25、614,400,000 字节;secure、order 16、79,643,648 字节;secure 加 legacy 密钥、order 22、409,601,024 字节)。crc 轮的脚本有一次退出码为 1,尽管所有用例都通过:在 4 个镜像并行时实验室虚拟机的磁盘让 BlueStore 停顿了 5 至 10 秒,krbd 在四个设备上记录了 `encountered watch error: -107`,各设备重新建立了 watch,之后的每次比较都一致;脚本把任何新的内核消息都算作失败,而两个镜像并行的 secure 轮没有任何内核消息。不属于本行:杀掉 OSD 与 mon 的情况下的同样比对(见下退出标准) |
| 10 | 单元测试、模糊测试、内存受限 | 已有的每个模块均完成:单元测试、公开抓包回放、已提交的实验集群向量、针对 msgr2 帧解码器、cephx 应答解码器、mon 消息解码器、CRUSH 解码器与规则解释器、完整 map 与增量解码器、map 存储和整个引擎的 libFuzzer 目标(每个提交的种子都由 ctest 回放;第二部分的目标各用 ASan + UBSan 跑了 16 分钟,共 1860 万次执行,无崩溃)、开启 map 与否的每个配置档的精确内存预算、对每条调用链的深度与栈检查;里程碑 6 至 8 的解码器与引擎已并入:OSD 应答与 backoff 解码器、RBD class 调用、OSD 会话表、请求引擎、打开状态机以及带镜像的整个客户端(7 个目标,各用 ASan + UBSan 跑了 16 分钟,共 3.9 亿次执行,核心无崩溃;第二轮各跑 11 分钟,发现 OSD 会话表中的一处缺陷:失败 OSD 的冷却槽被复用,导致已宕的 OSD 在每一轮都被重新连接;已修复并补了两个测试和一个回归种子,修复后的代码再跑未发现问题)、gcc 与 clang 在 Debug、Release、MinSizeRel 及带 sanitizer 下的干净副本构建与测试(修复前十种构建全部通过;修复后普通 Debug 构建与一次 Mac 构建通过,其余待重跑)、套件的 i386 运行、静态分析以及许可证与拷贝检查、每个第三部分入口(含经 msgr2 上层函数表的回复路径)的调用深度与栈预算,以及开启 OSD 客户端后的精确内存数据(iPXE 档 arena 257 KiB、预算 264 KiB,bulk 2.5 MiB)。里程碑 11(secure 模式)的解码器已并入:GCM 操作脚本、secure 发送与接收编解码、整条 secure 连接以及 secure 策略下的整个客户端(5 个目标,CI 中各跑 30 秒冒烟,每个种子由 ctest 回放),在 Valgrind 下和通过目标代码扫描做的恒定时间检查,每条 secure 链的调用深度与栈预算,以及 Ubuntu 26.04(gcc 15.2、clang 21.1.8)与 24.04 并行的构建矩阵;以及长时间 fuzz:全部 27 个目标各跑满 8 CPU 小时(libFuzzer、ASan 加 UBSan,100 核机器上的 clang 14;`fuzz_smoke` 1 CPU 小时),无崩溃、超时、内存耗尽或泄漏,所以没有需要修复的东西;仅有的产物是 `fuzz_mapstore` 的六个 `slow-unit` 文件,判定为预期行为,另有 308 个很小的增加覆盖率的输入加入了 `harness/fuzz/seeds/`(四个大部分时间花在恒定时间密码代码里的 secure 目标,一小时全插桩、一小时让 AES、GHASH、GCM 文件不带 sanitizer 与覆盖率插桩编译,后者快 5 至 9 倍;`fuzz_gcm` 全插桩跑满 8 小时)。第四部分最后一轮还把 1,024 字节栈帧规则恢复原状:clang 21 带 sanitizer 时 map 一半的两个函数曾测得 1,048 字节,为此放宽过的上限已在拆分这两个函数后撤销 |
| 11 | secure 模式 | 已完成:核心中的 msgr2 secure 模式(AES-128-GCM),含恒定时间的 AES、GHASH、GCM(可移植 C,另有可选的 AES-NI 宿主钩子,或 Windows 内核的 BCrypt)、连接密钥、严格按 secure 模式笔记处理的 nonce、五种模式策略(默认仍是 `WR_MODE_CRC_ONLY`)、在 AUTH_DONE 处切换、计数器与日志记录;已对模拟对端在每种策略与允许模式组合下、对从真实 v20.2.5 mon 与 OSD 捕获的核心自身会话(两种密钥类型,以及只允许一种模式的守护进程的应答)、以及在工具中测试。**已在实验集群上验证:** `secure-live.sh --keys both` 202 项检查通过、0 项失败,五种策略(`crc`、`crc-first`、`secure-first`、`secure`、`stock`)各自的最终模式与官方客户端的最终模式相同,集群的 messenger 模式选项已还原且状态与事先的快照一致;以及第 9 行的 krbd 比对在 secure 模式下(krbd `ms_mode=secure`,核心 `--mode secure --require-mode secure`,2 个镜像并行):8 个用例全部通过,83,917 次操作,核心写 12.0 GiB、krbd 写 11.4 GiB,双方各读约 30.2 GiB,26 次整镜像扫描(每次约 21.4 GiB),`conns_crc=0`、`sec_failures=0`,内核日志无异常,0 处差异 |

**交付物。** `core/`、`harness/`,以及在测试集群上建测试镜像并跑比对的测试脚本。

**退出标准。** 测试台读写的镜像与经 krbd 写入 / 读出的内容零字节差异,长时间随机运行;运行中杀掉并重启一个 OSD 和一个 mon,不丢数据、不挂死;解码器在约定时长的模糊测试中无崩溃。

**退出标准目前的状态。** *与 krbd 零字节差异:* 已在 crc 与 secure 两种模式下验证(第 9、11 行:16 个用例共 124,558 次操作,0 处差异,三方摘要一致),规模如该两行所述。设计文档(`docs/design/core-architecture.md` 第 40.1 节)对"长时间"运行的默认值是五轮、每轮至少 2 小时、每个镜像至少 500,000 次操作,这些运行没有达到,所以这个规模是否算"长时间"由维护者判定;更长的一次是下面的退出运行。*运行中杀掉并重启 OSD 与 mon:* 已验证 OSD 在读写进行中被杀、以官方工具为第二读者(第三部分:23 个故障周期,0 字节差异,两种密钥类型)以及 mon 会话(map 变化时连接被杀);**尚未验证** 的是在 krbd 比对中杀掉 OSD 与 mon 守护进程、两种模式各一遍,这正是退出运行(`harness/lab/exit-run.sh`,设计文档第 40 节)要做的:它已在实验室开始,尚未出结果。*解码器在 fuzz 中无崩溃:* 已验证,27 个目标各 8 CPU 小时,无发现(第 10 行)。因此第一阶段**尚未收尾**:退出运行出结果、且维护者认可上述规模之后才算收尾。

**未决问题 / 风险。**
- exclusive-lock:在 object-map、fast-diff、journaling 都关闭时,非 librbd 的写入方能否无视它?还是必须取锁(cls_lock 加 watch / notify 处理)?只读使用不需要解决这个问题,读写需要。写入必须携带镜像的 snap context,否则快照的写时复制会被破坏。
- 头部对象上的 watch / notify(调整大小、快照事件):v1 是否通过"挂载期间镜像大小视为不变"来跳过?
- 大集群上 OSDMap + CRUSH 的内存预算(对 iPXE 影响最大):map 这一半已按生成的集群做了预算与实测(紧凑 map 每个 OSD 50 至 80 字节,mon 的原始消息每个 OSD 0.43 至 0.49 KiB;iPXE 档支持至 2,048 个 OSD,内核档 8,192,测试台 32,768,更大的 iPXE 集群需要更大的 `mon_msg_cap`);iPXE 上的实际数字留到 Phase 2 测量。
- 纠删码数据池和克隆镜像:不在 v1 范围内。

### Phase 2:iPXE `rbd://` SAN 驱动

**目标。** 在 iPXE 里执行 `sanboot rbd://...`,不经任何网关,直接从 RBD 启动 Linux 或 WinPE 镜像;UEFI(QEMU + OVMF)和传统 BIOS(QEMU + SeaBIOS)都要支持,既能经 PXE,也能从本地启动介质启动。

**里程碑。**
1. 把核心编进 iPXE,新增一个 SAN 协议选项(配置宏、对象依赖、URI opener),照 iSCSI / AoE 的模式做。
2. 块接口:读、写、容量;每个分块拆成对象大小的子请求,在一条 SAN 命令内部并行发出。
3. 为该设备生成 EFI 设备路径;通过现有 EFI SAN 后端提供 EFI_BLOCK_IO。
4. `sanhook` 之后 OVMF 能看到该镜像;固件能读 GPT 和 ESP。
5. `sanboot` 启动 Linux 镜像,再启动 WinPE 镜像。
6. 交接 ACPI 表(见 `docs/design/handoff-table.md`)已安装,并能在 Linux 客户机里看到(`/sys/firmware/acpi/tables`)和导出。
7. 启动期健壮性:路径故障后重新打开,重新打开时复用已缓存的 map,mon 或 OSD 不可用时行为合理。
8. 传统 BIOS:同一个设备经 iPXE 的通用 SAN 层(`arch/x86/interface/pcbios/int13.c`)以 INT 13h 磁盘提供。在 QEMU + SeaBIOS 下:`sanhook` 之后 BIOS 能看到该镜像,`sanboot` 能启动 MBR 分区的 Linux 镜像和 WinPE 镜像,交接表也能像 UEFI 下一样安装并可见。
9. 不经 PXE 的启动介质:`ipxe.usb`(用 `dd` 写进 U 盘,BIOS 用)、`ipxe.iso`,以及放在 U 盘 `EFI/BOOT/BOOTX64.EFI` 的 `ipxe.efi`(UEFI 用),都内嵌执行 `sanboot rbd://...` 的启动脚本(`EMBED=`)。cephx 密钥可以直接放在介质里:用户像保管其他凭据一样保管介质,丢失后用 `ceph auth rm` 注销;每个镜像用一个单独的 cephx 用户,注销时只影响这一个。

**当前状态。** 驱动已写成、复核过并实际跑过:每个里程碑都在 QEMU 里对真实的 Ceph v20.2.5 端到端工作(构建机上的专用实验集群虚拟机,自己的二层网络,没有网关)。没有在真机上跑过。证据在 `harness/lab/p2/results/`(每一行一个目录:命令行、二进制的哈希、客户机控制台、结论);设计、说明、复核和未决问题在 `docs/design/ipxe-driver.md`(复核是其第 18 节),测得的数字在 `docs/design/ipxe-driver-measurements.md`。

| # | 里程碑 | 状态 |
|---|---|---|
| 1 | 把核心放进 iPXE,加一个新的 SAN 协议选项 | 完成:`SANBOOT_PROTO_RBD`、`rbd` URI 打开器、对 iPXE 的四个小补丁(钩子与错误文件号、BIOS 表区、自检接线、BIOS 对象),`ipxe/tools/build.sh` 把粘合层与核心平铺导入固定版本的副本。用 iPXE 自己的 `-Werror` 构建、没有任何警告:`bin-x86_64-efi/ipxe.efi`、`bin/`(64 位 BIOS)与 `bin-i386-pcbios/`(32 位 BIOS)的 `undionly.kpxe`、`ipxe.pxe`、`ipxe.usb`、`ipxe.iso`;iPXE 对真实构建的许可检查结果为 GPL-2.0-or-later;安全启动构建按设计被拒绝,每个驱动目标文件都是 `FILE_SECBOOT ( FORBIDDEN )`;粘合层在 64 位程序里有 72,520 个自检(32 位程序多 75 个;都分普通与 UBSan 两种) |
| 2 | 块接口 | 完成:直接用 iPXE 的块接口(不经 SCSI 层),512 字节块,每条 SAN 命令至多 4 MiB,在核心里切成对象操作并行执行,为启动加载器的 64 KiB 读准备的预读缓存,同步取消,不拷贝 |
| 3 | EFI 设备路径 | 完成:网络路径加一个 vendor 节点(默认),按需用 SATA 节点或 URI 节点;固件的 shell 里能看到各种形态的节点 |
| 4 | `sanhook` 对 OVMF 可见 | 完成:U0 行,`map -r` 列出设备及其分区,`ls` 读得到 ESP |
| 5 | `sanboot` 先 Linux 后 WinPE | Linux 完成(U1 至 U3、B1 至 B3 行:GRUB、内核与 initramfs 经驱动读出,随后内核客户端接管根文件系统);WinPE 见"退出标准目前的状态" |
| 6 | 安装交接表且可见 | 完成:UEFI 下 `/sys/firmware/acpi/tables/rBFT`,BIOS 下低端内存扫描,客户机检查的 40 个字段与设计全部一致;`docs/design/handoff-table.md` 已是 v1;编解码器做过 8 CPU 小时的模糊测试(6.45 亿次执行,无发现),URL 解析器同样(7 亿次)。Windows 自己看到的情形没有测 |
| 7 | 启动期健壮性 | 完成:被杀后重启的 mon 或 OSD、暂停的客户机、断开的链路、停住的 OSD、消失数分钟的集群(`harness/lab/p2/results/robust` 各行);重开能找到缓存的会话;集群 30 秒不应答时路径被关闭并由 SAN 层重开。接收窗口限制为每连接 64 KiB(复核发现 R-1);应答丢 2% 与 8% 的情形也跑过,没有启动因此失败 |
| 8 | 传统 BIOS | 完成:同一设备作为 INT 13h 驱动器;`sanhook` 可见(`/sys/firmware/edd`),`sanboot` 能启动 MBR 的 Linux 镜像,表能被扫描找到;栈、表区和传输上限都测过;32 位镜像(`bin-i386-pcbios/`)让核心跑在自己的 16 KiB 栈上 |
| 9 | 不经 PXE 的启动介质 | 完成:`ipxe.usb`(BIOS)、`ipxe.iso`(BIOS 与 UEFI)、放在 U 盘镜像 `EFI/BOOT/BOOTX64.EFI` 的 `ipxe.efi`;脚本内嵌或由服务提供 |

**交付物。** `ipxe/` 补丁 / 驱动文件、固定在子模块版本上的构建说明、QEMU 运行脚本、从草案升为 v1 的交接表规格。

**退出标准。** 在 QEMU + OVMF(Secure Boot 关闭)和 QEMU + SeaBIOS 下,虚拟机都能通过 `rbd://` 启动 Linux 和 WinPE 镜像,经 PXE 和从 iPXE U 盘镜像各通过一次;交接表在客户机里可见且与设计一致。

**退出标准目前的状态。** *OVMF 与 SeaBIOS 下的 Linux,经 PXE 和 U 盘(以及光盘):* 已验证,U1、U2、U3、B1、B2、B3 行,用的是最终的二进制。*交接表在客户机里可见且与设计一致:* 已验证,两种固件下 40 个字段全部一致。*WinPE:* **已在业主提供的镜像上验证**(业主用 Windows ADK 制作,放在仓库之外):UEFI 经 PXE 和从 U 盘镜像、BIOS 经 PXE 和从 U 盘镜像,每种两到三次,没有失败;每次都经驱动启动到 `startnet.cmd` 跑完 `wpeinit` 并向串口写出 `WINRBD-WINPE-OK`(61 到 95 秒),`sata` 与 `uri` 两种设备路径形态也能启动。这证明启动管理器和 WinPE 自己的启动能从驱动提供的磁盘进行;它不证明 Windows 之后怎样使用这块盘(WinPE 里没有 `rbd` 驱动:第 3 阶段)。 *未验证:* 真机、安全启动(按设计拒绝)、Windows 自己看到的交接表(本阶段的 WinPE 没有 `rbd` 驱动)、丢包时间超过 30 秒看门狗容忍度的网络、2 TiB 以上的镜像。

**未决问题 / 风险。**
- 直接实现块操作(ATA / HTTP-block 风格)还是走 SCSI 层(iSCSI / usbblk 风格):**已决定:直接实现**(`docs/design/ipxe-driver.md`,D1);两种固件下都能工作。
- 什么形状的 EFI 设备路径,原版 `bootmgr` / `winload` 才会接受该设备?**部分已回答:** 默认形态(网络路径加一个 vendor 自定义的消息节点)能让业主 WinPE 镜像里的原版启动管理器经驱动加载 `boot.wim`;`sata` 与 `uri` 形态在业主当前的镜像上也能启动(第一轮矩阵里的 `sata` 行卡在更早的镜像上,是哪一个变化改变了结果,没有证明); 已安装的 Windows 系统上的 `winload`(WinPE 从启动管理器加载的内存盘运行)**尚未验证**。
- 选一个不与任何已注册 ACPI 签名冲突的表签名;Windows 是否容忍 iPXE 强制写入的 OEM 字段。**部分已回答:** 在固定版本的 iPXE 树和 ACPICA 的名单里都没有冲突;WinPE 在 UEFI 和 BIOS 下都能带着 iPXE 强制写入的 OEM 字段启动;Windows 启动期驱动能否这么早读取陌生签名的表,以及 Microsoft 自己的名单,**尚未验证**。
- SAN 层一次一条命令,加载内核和启动期驱动时的启动吞吐如何。**已测量:** UEFI 下经 PXE,Linux 客户机约一分钟到登录提示(固件读 27 MiB);BIOS 下 GRUB 每次最多读 64 个扇区,98% 的读紧接着上一次;最初的测量发现预读让 1 MiB 与 4 MiB 的命令慢 5 到 7 倍,收尾复核把原因追到驱动通告的接收窗口(核心的全部余量,几 MiB,iPXE 的 TCP 与堆吸收不了):把窗口限制为每连接 64 KiB 之后,默认预读对 127 扇区 / 1 MiB / 4 MiB 命令分别是 16.4 / 18.4 / 18.5 MiB/s,不开预读是 8.8 / 18.3 / 25.7,所以默认值保留;iPXE 的 TCP 每个往返只发一个包,所以往返长时写很慢(启动以读为主)。数字见 `docs/design/ipxe-driver-measurements.md`。
- 4 MiB 的 `malloc()` 堆与 map 体积的矛盾。**已测量:** 挂接镜像后 iPXE 的堆峰值是 4 MiB 里的 248 到 601 kB;核心的内存块(4.78 MiB:arena + bulk + 预读缓存 + 核心栈)来自 `umalloc()`,12 MiB 内存的 BIOS 客户机能打开镜像,10 MiB 的会拒绝并说明要多少字节。复核发现 iPXE 的 TCP 会在驱动通告的窗口内、在这块堆里排队乱序数据,所以窗口被限制为每连接 64 KiB(发现 R-1);在丢 2% 与 8% 应答的情况下没有复现堆耗尽。
- 传统 BIOS:大缓冲区来自 4 GiB 以下的扩展内存,而不是 EFI 页;经通用 SAN 层的 INT 13h 寻址与单次传输上限,以及 BIOS 下的 Windows(MBR,`bootmgr` / `winload.exe`)启动时怎样经 INT 13h 读盘。**WinPE 方面已回答:** 业主的 MBR WinPE 镜像经 INT 13h(没有 `edd_describe`)在 32 位镜像上从 PXE 和从 U 盘镜像都能启动(W3、W4 行,各两次)。 `bin/` 下的目标是 64 位 BIOS 镜像;32 位的(`bin-i386-pcbios/`,4 KiB 栈,核心跑在自己的 16 KiB 栈上)才是大多数 BIOS 机器需要的,两种都已构建并启动过。
- iPXE 上游有自己的贡献政策:向它提交任何东西之前,必须完整遵守其 `CONTRIBUTING.md`(每份提交都要有对其负责、审阅过并理解的作者)。新的 iPXE 文件还需要决定 `FILE_LICENCE` 和 `FILE_SECBOOT`;没有标成 `FILE_SECBOOT ( PERMITTED )` 的文件不允许进入 UEFI 安全启动签名的 iPXE 构建,按 `compiler.h`,第三方贡献要通过获批的安全审查才能标成 permitted。**不变:** 驱动留在树外,每个文件都是 `FORBIDDEN`,不向上游提交任何东西。
- iPXE 构建里的许可:核心文件标 `MIT`,粘合文件标 `GPL2_OR_LATER_OR_UBDL`,再拿真实构建跑一次 iPXE 的许可检查(`make bin/<target>.licence`)确认。**已做:** 检查结果为 GPL version 2 or later(二进制链接了 CRUSH 表,LGPL-2.1-only),所以含驱动的二进制只能按 GPL 发布,不能按 UBDL;README.md 已如实说明。

### Phase 3:Windows 内核驱动,作数据盘

**目标。** Windows 虚拟机通过我们的驱动把 RBD 镜像挂成普通(非启动)数据盘,正确性与用户态参考客户端一致,性能处于同一量级。

**里程碑。**
1. 分叉 `wnbd.sys`;去掉用户态请求通道,以及启动盘用不到的创建 / 移除机制;保留 storport 注册、SCSI 模拟、abort / reset 处理。
2. 为核心做 WSK 传输适配层(连接、收发、超时);预分配缓冲区;专用工作线程。
3. 通过配置(注册表参数或一个小型控制工具)挂载,经核心打开镜像,从镜像头部报告大小和标识。
4. 支持 512 和 4096 字节逻辑块(WNBD 目前只接受 512,根因尚未研究)。
5. 正确性:`diskspd` / `fio` 校验运行、NTFS 卷加 `chkdsk`、flush 语义、unmap。
6. 在同一集群、同一虚拟机上与 Ceph 的 Windows 客户端(`rbd-wnbd`)做性能对比。
7. 数据盘路径通过 Driver Verifier 和静态分析。

**当前状态。** A 部分(里程碑 1 到 3)已完成并经实机验证:驱动 `windows/driver/winrbd.sys` 在测试签名的 WinPE 客户机(QEMU/KVM,业主 WinPE 镜像的副本)里加载,连上真实的 Ceph v20.2.5(第二阶段的实验集群),经核心打开 RBD 镜像,Windows 显示出大小与标识都正确的磁盘。B 部分(里程碑 4 到 7)**已于 2026-12-04 在 Windows 11 客户机里运行**(`harness/lab/p3b/results/run-20261204-live/`,设计文档 26.11):512 与 4096 字节的磁盘、`diskspd` 负载下的校验 I/O、NTFS 加 `chkdsk`、重启与重新挂载、背压下作为顺序屏障的 flush、写负载中被杀掉的客户机、UNMAP 与 re-trim、约一小时的 Driver Verifier 且无 bugcheck、失败场景(错误的密钥会明说;礼貌关闭以 FIN 而不是 RST 结束;对端被丢包时不会隔离槽位),以及与 `rbd-wnbd` 的对比。**没有发现驱动本身的缺陷;没有证明的是:Verifier 运行的长度(约一小时,不是数小时)、Static Driver Verifier、Debug 构建在 Verifier 下、真机,以及 Windows 11 和 WinPE 以外的 Windows。**A 部分的证据在 `harness/lab/p3/results/`(每次运行一个目录:结果表、客户机 COM1 日志、实验构建的驱动自身日志、截图;最后一次完整运行是 `run-20261130-debug-mbr`,11 项全过)和 `docs/design/windows-driver.md`(设计;第 24 节是实机测试,第 25 节是最终复核与构建矩阵,第 26 节是 B 部分)。

| # | 里程碑 | 状态 |
|---|---|---|
| 1 | 分叉 `wnbd.sys` | 完成:保留 storport virtual miniport 注册和 SCSI 模拟(已重写,设计文档里的 W1 到 W9 缺陷没有继承)、abort / reset / stop / restart、固定的单个 LUN;用户态请求通道、设备列表、IOCTL 和持久选项都已去掉。派生自 WNBD 的文件保持 LGPL-2.1-only 并保留 WNBD 的声明(`wrb_driver.c`、`wrb_adapter.*`、`wrb_sense.*`、`wrb_srb_helper.h`、`winrbd.inf`、`winrbd.rc`),其余都是新文件,LGPL-2.1-or-later;`third_party/wnbd` 未改动 |
| 2 | WSK 传输适配层 | 完成:一个引擎线程拥有核心和适配层;每个连接预分配 IRP、MDL 和暂存缓冲区;完成例程只记录结果;超时是核心的加上适配层的两个期限;I/O 路径上的内存全部非分页、挂载时一次分配(每次 I/O 不再分配);没有用到启动期驱动不可用的内核 API(带 IRQL 与 Microsoft 页面的表见设计第 11 节)。实机验证:跨对象边界的读写;写循环中停掉三个 OSD 里的两个 24 秒,没有 I/O 错误;卸载后第一次会话的连接在约一秒内被复位 |
| 3 | 按配置挂载,大小与标识来自镜像头部 | 完成:驱动启动时自己读取注册表键(`Parameters`:monitor、用户、pool、镜像与选项;cephx 密钥为 `Parameters\Secret\Key`),填入第四阶段交接表也要填的同一个结构,校验一次,经核心打开镜像;不依赖任何用户态服务。`INQUIRY` 厂商 `WINRBD`,序列号 = 镜像 id,大小与 512 字节扇区同 `rbd info` 一致(T5)。错误的 pool、monitor、密钥或块大小得到"适配器已启动、没有磁盘"(T10)。密钥注册表键的 ACL(SYSTEM 与 Administrators)是待业主决定的事项,WinPE 里没有演练 |
| 4 | 512 与 4096 字节块 | **完成并经实机验证**(2026-12-04):两种磁盘分别报告 512 / 512 与 4096 / 4096 字节扇区;跨对象边界的裸区间在 Windows、核心、krbd 与 `rbd export` 上 SHA-256 一致;4096 下 NTFS 的扇区与簇都是 4096 字节、分区对齐、`chkdsk` 退出码 0;没有崩溃(WNBD 的 4K 崩溃在这里没有对应物)。设计 26.11 |
| 5 | 正确性:`diskspd` / `fio` 校验、NTFS 加 `chkdsk`、flush、unmap | **完成并经实机验证,有限制**:`diskspd` 负载旁的 `rbdsmoke` 校验区间(客户机里没有 `fio`;`diskspd` 没有校验模式),每种块大小 12 个区间四方一致;NTFS 上 192 MiB 文件及其副本,`chkdsk` 与 `chkdsk /f` 退出码 0,在 ACPI 重启和重新挂载后仍完好;**作为屏障的 flush**:32 个 1 MiB 的写同时在途(默认池有 8 个大槽),其后的 `SYNCHRONIZE CACHE` 在 4 次运行中 4 次最后完成;被杀掉的客户机在杀掉前已报告完成的写(64 个里的 13 个和 14 个)全部在集群上;UNMAP:部分对象和整对象读回全零,2 GiB 的描述符被拒绝(上限 1 GiB),一次满上限的命令用了 75 ms;`Optimize-Volume -ReTrim` 让镜像占用从 492 MiB 降到 112 MiB,保留的文件完好。未证明:只有一个槽的池下的屏障(默认池已足以造成积压,但没有计数器显示走过了积压路径)、`fio` |
| 6 | 对比 `rbd-wnbd` 的性能 | **已测量**:`rbd-wnbd` 19.1.0 能在 20.2.5 集群上映射镜像(`aes` 密钥;不能读 `aes256k` 密钥);A / B 交错运行,3 次重复(有争议的情形 5 次),宿主机负载 6 到 60:4 KiB 随机读(QD 1 和 QD 32)与 QD 32 的 4 KiB 随机写 `winrbd` 领先,QD 1 的 4 KiB 写(每次写约少 2 ms)与 64 KiB 顺序读 `rbd-wnbd` 领先,其余情形区分不出(差值在离散范围内)。实验集群是一台 4 vCPU 的虚拟机:数字只有相对意义,不代表真机。设计 26.11 |
| 7 | Driver Verifier 与静态分析 | **部分,经实机验证**:驱动代码分析(Release 与 Debug 的 `DriverMustFixRules`,Release 的 `DriverRecommendedRules`)在 `/W4 /WX` 下零告警;**Driver Verifier**(标准集加随机低资源、port / miniport 接口和附加 DDI 检查)下约一小时的校验 I/O 与全部失败场景:无 bugcheck、无损坏、无泄漏;注入分配失败时挂载干净地失败。Static Driver Verifier 未运行(业主决定 O9:发布前再做);Debug 构建没有在 Verifier 下运行 |

**交付物。** `windows/` 驱动与 INF、构建说明(VS 与 WDK 版本对照 Microsoft 文档确认)、测试签名说明。

**退出标准。** 开启 Driver Verifier,连续数小时校验模式 I/O,无损坏、无 bugcheck;吞吐与延迟与参考客户端并列报告。

**退出标准目前的状态。** *开启 Driver Verifier,连续数小时校验模式 I/O,无损坏、无 bugcheck:* **部分证明**:Driver Verifier 下约一小时的校验 I/O(裸盘上两轮、每轮四个配置、每个 300 秒,加 NTFS、flush、unmap 与失败场景、一次被杀掉的客户机),无损坏、无 bugcheck;**不是数小时**。*与参考客户端并列的吞吐与延迟:* **已报告**,附离散范围和宿主机负载(设计 26.11,`harness/lab/p3b/results/run-20261204-live/e7-summary.txt`);两种情形的差值大于离散范围,其余不是。*交付物:* 驱动与 INF(`windows/driver/`)、在构建机上确认过的构建说明(`windows/build/README.md`;`.github/workflows/windows-driver.yml` 里的 CI 任务还没有在托管 runner 上跑过)、测试签名说明(`windows/README.md`;测试签名只在一次性客户机里做过,证书在客户机内生成、密钥随即删除;项目不签任何东西)。

**未决问题 / 风险。**
- 工具链:WNBD 用 VS2019 和 WDK 10.0.20348;需确认现在该用哪个 VS / WDK,以及 ARM64 是否重要。**已决定并已构建:** Visual Studio 2022 Build Tools 17.13(MSVC 14.43,`v143`)加上来自 NuGet 的 WDK / SDK 10.0.26100.6584,只做 x64(`windows/build/README.md`,含软件包哈希);业主提出之前不做 ARM64。
- 每个 I/O 的上下文:storport 的 SRB 扩展,还是自己预分配的池。**已决定:** 自己的池;SRB 扩展里只放指针和代数,因为 storport 要求在 reset 里完成 SRB 时,核心里的请求无法被立刻撕出来(设计 D3)。
- storport 虚拟 miniport 究竟能不能充当启动盘适配器(见 Phase 4),应该尽早测,哪怕在这一阶段,以免走进死路。**部分已回答:** 根枚举的虚拟 miniport 能在 WinPE 里加载并提供数据盘;它能否作为**启动**适配器(关键设备数据库、无需用户态安装步骤的 `Enum\Root`)**尚未验证**,是第四阶段的第一个实验(设计 13.3)。
- 许可:派生自 WNBD 的文件保持 LGPL-2.1-only;如果复用旧 WSK 封装的代码,要保留 MIT 声明。**已做:** 派生自 WNBD 的文件都是 LGPL-2.1-only,保留 WNBD 声明并说明改动;没有复制旧 WSK 封装的代码。
- cephx 密钥放哪里(注册表值,所在键的 ACL 只给 SYSTEM 与 Administrators):**待业主决定**(设计 8.4)。它只能防住非管理员。

### Phase 4:启动期系统盘

**目标。** Windows 安装在 RBD 镜像上,经 iPXE 启动,没有 iSCSI、没有网关;Windows 驱动接管同一个镜像。

**里程碑。**
1. 先证明最基本的情况:把 Windows 装到一个磁盘镜像上,让磁盘对 iPXE 和固件可见,确认 `bootmgr` / `winload` 能从它启动(这一步只读就够了)。
2. 搞清楚启动期 storport 驱动如何在启动早期读取我们的交接表(本计划中关于 Windows 启动期驱动和启动过程的说法,在依赖它们之前都要对照 Microsoft Learn 核实),以及 Windows 对启动关键存储适配器有哪些要求(硬件 ID 枚举、启动关键设备数据库、驱动服务组与加载顺序)。
3. 启动期网卡与 TCP/IP:让网卡驱动和 tcpip 先于存储驱动需要网络的时刻加载,或者决定在驱动里自带一条最小网络路径。选定并写下来。
4. 驱动从交接表取得网卡标识和地址,连接,打开镜像,以正确的磁盘签名 / 标识成为系统盘,让启动卷能被找到。
5. 离线把启动期驱动和所需服务注册表项注入镜像(DISM);写成文档并脚本化。
6. 先在 QEMU / KVM 里完整启动到桌面,再在一台物理机上用 PXE 做同样的事。

**当前状态。** A 部分(里程碑 1 到 3 以及启动适配器问题)**已于 2026-12-15 运行**,在一次性的 QEMU 客户机里,对着第二阶段的实验集群(`harness/lab/p4/`,证据在 `harness/lab/p4/results/`,设计文档 `docs/design/windows-driver.md` 第 27 节)。RBD 上一个原版 Windows 11 IoT LTSC 2024 镜像,经 iPXE `sanboot rbd://` 启动,`bootmgr`、`winload` 和内核都能起来,然后按预期停在 `INACCESSIBLE_BOOT_DEVICE`。`winrbd.sys` 用 DISM 加上服务与设备节点的注册表项,**离线**注入为**启动期**驱动:`winload` 加载了它,它的根枚举设备节点由离线注册表生成,Windows 把它后面的磁盘当作**启动盘和系统盘**(`IsBoot`、`IsSystem`,49 秒到锁屏)——前提是那块盘是映射进客户机的镜像本地副本(QEMU `ivshmem`),没有网络。启动期网络已测量(启动期驱动在 `DriverEntry` 后 2.6 秒拿到 WSK;`tcpip` 与 `NDIS` 是启动期的,网卡 miniport 不是;静态地址不需要用户态服务,DHCP 是用户态服务,所以地址必须是静态的或来自固件),选型已写下:**用操作系统自带的网络栈,把网卡 miniport 提升为启动期**。**经网络的磁盘没有做到**:iPXE 作固件段时内核能加载驱动,但在 `HwFindAdapter` 里等 90 秒时 WSK 没有就绪("等待卡住了网络的启动"是推断,不是测量),不等待则 `INACCESSIBLE_BOOT_DEVICE` 先出现;此外 iPXE 在默认预读下对注入后的镜像曾卡住(原因未定)。**没有证明的(A 部分之后):**启动期驱动读取交接表、崩溃转储与休眠、正式签名的驱动、真实硬件、封好的真实 Windows 模板(没有取)。

B 部分(同一实验室,**2026-12-15**;设计文档第 28 节;镜像准备流程见 `docs/boot-image-preparation.md`)**在 QEMU / UEFI 里、没有本地盘、没有网关,把 Windows 11 系统盘经 `winrbd.sys` 从 RBD 经网络启动到了锁屏,连续冷启动五次(三次干净关机,一次被断电结束,一次在断电之后)。**启动期驱动读取 iPXE 的 `rBFT` 表(`HwFindAdapter` 里用 AuxKlib;`handoff=key` 时密钥在表里),网卡 miniport 为启动期且静态地址写在镜像里,驱动绑定到表中的地址。需要三项措施,其中两项各有一次失败的运行证明不可缺:`winrbd.sys` 在网络栈之后加载(`ServiceGroupOrder\List` 末尾的服务组:默认顺序下适配器的 PnP 启动先于网卡,`HwFindAdapter` 里久等会卡住网卡——A 部分的那次运行同时有两个缺陷,这是其一;另一个是 `afd.sys` 按需启动,A 部分的日志与它吻合(H3);没有运行把两者分开)、`afd.sys`(WSK 提供者)为启动期(不然 90 秒里 WSK 根本不存在)、`AttachWaitMs` 取 90 秒,因为内核等驱动时镜像在启动后 29 到 37 秒才打开,不等时约 12 秒(网络在此前不久才可用;差别的原因**没有查明**;最短可行的等待时间没有试)。重新初始化例程和挂起 LUN 扫描作为替代方案测过,都没有更好。**没有证明的:**真实硬件、BIOS、崩溃转储与休眠、Secure Boot、正式签名的驱动、调试器(退出标准要的日志用驱动的串口日志代替:WinDbg 由业主决定)、最短可行的等待时间、其他网卡型号与 Windows 版本、登录(锁屏就是测试的终点)。

C 部分(同一实验室,**2026-12-15**;设计文档第 29 节)**在 QEMU 里完成了第四阶段。** *调试器:* 微软的 `kd`(只下载进一次性的调试器客户机里,经串口连接)显示出**加载器眼中的启动盘**(ARC 启动设备 `multi(0)disk(0)rdisk(0)partition(3)`,即镜像里的那个 GPT GUID),以及**内核在 `winrbd` 于 37 秒打开镜像之后标记启动分区**(`nt!IopMarkBootPartition`,由 `nt!PnpBootDeviceWait` 调用,启动后 39 秒);`!drvobj` / `!devnode` 显示驱动的适配器和它的 `disk` 节点已启动,驱动自己的跟踪在同一份记录里;启动后的 Windows 报告 `Disk 0 ... boot True, system True`,GUID 相同。*挂载等待* 是一个上限,镜像一打开就结束(实测 6 毫秒),**它的最小可行值已实测:约 7.5 秒(6.5 秒失败,7.5 秒四次启动四次通过)**(`AttachWaitMs` 为 0 以及更小的值都以 `INACCESSIBLE_BOOT_DEVICE` 失败,10 秒和 20 秒通过;文档化的默认值是 30 秒)。*为什么镜像要启动后 37 秒才打开*(28.5 F5):系统盘在网络后面时,网络在 **36 到 38 秒**才可用,**与等待多长无关**(10、20、90 秒);本地系统盘时,网络在驱动放开 PnP 工作线程之后 4.6 到 7.1 秒可用;内核调试器显示没有未启动的设备节点,PnP 工作线程卡在驱动的等待里,所以**没有找到**是哪个组件把网络拖到那时(怀疑内核的启动设备等待,*推断*)。*绑定回退*(连续三次连接失败后改用通配地址绑定,只记一次日志)已在驱动里,有主机测试,镜像里 Windows 地址与表里不同的镜像也**能启动**;**但这条规则在每次启动的 4 秒内就放弃了表里的地址**(接口 30 秒以上都没有这个地址),这是需要业主看的。*密钥默认值*是交接表,注册表值是后备(设计 8.4)。*实验室* 不会再塞满内存盘(端到端的 discard、72 GiB 上限、导入前检查:一次完整运行,OSD 文件从 5.3 降到 1.4 GiB)。第四阶段 A 部分的 iPXE 预读卡死在默认设置下**没有复现**。**B、C 两部分共 17 次冷启动(无网关:B 部分的五次留有锁屏截图;C 部分的十二次到 ssh 应答、`Get-Disk` 报告启动盘和系统盘为止,没有保留锁屏截图)加上调试器摘录,退出标准在 QEMU 里达到,但有一点由业主定:标准写的是登录,而控制台上没有人登录。按这个读法第四阶段在 QEMU 里完成;物理机那一半(里程碑 6)由业主推迟。** **未展示:** 登录(系统运行、ssh 应答就是测试的终点)、硬件、BIOS、崩溃转储与休眠、Secure Boot、生产签名的驱动、其他网卡型号与 Windows 版本、较晚的调试器停点(锁屏时的断点)、37 秒背后的组件。

| # | 里程碑 | 状态 |
|---|---|---|
| 1 | 先证明最基本的情况:`bootmgr` / `winload` 能从 `rbd://` 磁盘启动 | **UEFI 已完成**(2026-12-15):OVMF + iPXE,没有本地盘,98 秒后停机码 `INACCESSIBLE_BOOT_DEVICE`,共 2,848 次对象操作,`devpath=vendor`;原版 ESP 里没有 `\EFI\BOOT\BOOTX64.EFI`,加了一份 `bootmgfw.efi` 的副本。BIOS(SeaBIOS、MBR、Windows 10 10240 简体中文版,经 32 位 `ipxe.pxe` 的 INT 13h):**已完成**,61 秒后同一个停机码,969 次操作 |
| 2 | 启动期驱动如何读取交接表;Windows 对启动关键存储适配器的要求 | **适配器:在 QEMU 里完成**(设计 27.3):这个 Windows 版本里没有 `CriticalDeviceDatabase`;`Start=0` 加离线 `Enum` 里的设备节点就够了,最小集合没有二分。**交接表:UEFI 已完成**(2026-12-15,设计 28.2):启动期 `HwFindAdapter` 里用 `AuxKlibGetSystemFirmwareTable('ACPI', 'rBFT')` 读到 231 到 232 字节的表,密钥在内。BIOS `xbftab`:没有运行 |
| 3 | 启动期网卡与 TCP/IP,或自带最小网络路径 | **已选定(27.4),并已证明能启动系统盘(28.4 到 28.6)**:用操作系统的栈,网卡 miniport `Start=0`,静态地址写在镜像里(无网关),外加 `winrbd` 的**靠后加载组**、**`afd.sys` 启动期**和 `AttachWaitMs`(它是上限;C 部分:实验室里最小可行值约 7.5 秒,C 部分提议的默认值是 30 秒,见设计 29.4,**业主 2026-12-16 决定产品默认值为 60 秒,见设计 30.2**;B 部分用的是 90 秒)。启动本身不需要自带网络路径;崩溃转储尚未决定、也没有测(第五阶段) |
| 4 | 驱动从交接表取得网卡标识与地址,连接,打开镜像,成为系统盘 | **在 QEMU 里完成**(设计 28.5 到 28.7):驱动绑定到表中的地址,启动后 36.8 到 38.9 秒打开镜像,`Disk 0` 是启动盘兼系统盘,GPT GUID 就是镜像里的那个,没有第二块盘。A 部分的障碍是加载顺序(28.5 F1)。C 部分:连续三次连接失败后放弃表里的地址(29.5),**自 2026-12-16 起只从适配器启动后 45 秒开始计数(30.2:表里的地址正确时每次启动都保留它;镜像里的地址不同时,在宽限期之后第三次失败时回退,那次启动照样能启动并登录)**;挂载等待可以短到约 7.5 秒(29.4) |
| 5 | 离线注入(DISM) | **实验室里已脚本化**(`harness/lab/p4/guest/inject.ps1`):DISM 把包放进驱动库、复制 `winrbd.sys`、生成 `Start=3` 的 `Services\winrbd`;设备节点与 `Start=0` 由脚本写入;在一台以同一镜像为自己系统盘的 Windows 里做注入,会改掉镜像的分区 GUID(吃过亏) |
| 6 | 先在 QEMU / KVM 里完整启动到桌面,再在一台物理机上用 PXE | QEMU:**经网络从 RBD 启动到系统运行,B、C 两部分共冷启动 17 次**(28.7、29:ssh 应答、`Get-Disk` 报告启动盘和系统盘,B 部分的五次留有锁屏截图),**以及第五阶段 A 部分以控制台登录结束的四次启动,锁屏和桌面都留有截图**(30.3);物理机:**没做,由业主推迟**(需要什么见设计 28.9) |

**交付物。** 能工作的启动路径、镜像准备流程的 `docs/` 文档、定稿的 v1 交接表规格。

**退出标准。** 冷启动到登录界面,可重复,路径中没有网关;一份简短的 WinDbg 日志,显示驱动从固件视角接管了磁盘。**C 部分之后的状态:**17 次冷启动到系统运行(B、C 两部分,无网关;B 部分的五次留有锁屏截图,C 部分的十二次是 ssh 应答、`Get-Disk` 报告启动盘和系统盘;控制台上没有登录,所以是否算达到标准由业主定),加上一份 `kd` 摘录,显示 `winrbd` 接管了加载器启动用的那块盘(设计 29.3,含驱动自己的跟踪):**QEMU 里达到:第四阶段在 QEMU 里完成,物理机那一半由业主推迟。**未展示(C 部分之后):控制台上的登录、硬件。**更新,第五阶段 A 部分第一步(2026-12-16,设计 30.3):登录现在已经展示。**网络系统盘(无网关、无本地盘)又冷启动四次,每次都以在一次性客户机的控制台上登录结束:锁屏和随后的桌面都留有屏幕截图(QEMU `send-key` 把密钥敲进登录界面,密码从实验机上的一个文件读取,从不写进日志),`quser` 显示该账号在控制台为 `Active`、会话 1 里有 `explorer.exe`,`Get-Disk` 显示 `WINRBD RBD DISK`、启动盘兼系统盘。因此标准"冷启动到登录,可重复,路径中没有网关;一份简短的调试器日志"在 QEMU 里**按字面达到**;里程碑 6 的物理机那一半仍然是业主推迟的事项。**

**未决问题 / 风险。**
- 启动期存储驱动在需要的那一刻,WSK 是否可用?**已回答(设计 27.4、28.5、28.6):`afd.sys` 为启动期且 `winrbd` 在网络栈之后加载时,可用,`DriverEntry` 后 0.1 秒;`afd.sys` 为按需启动时 90 秒内完全没有(H3);默认加载顺序下,驱动自己的启动返回之前没有(H4)。**F5(为什么镜像要启动后 29 到 37 秒才打开)已测到规律(设计 29.4):系统盘在网络后面时,网络在 36 到 38 秒才可用,与等待多长无关;系统在适配器的启动返回后约 28 到 30 秒放弃等待启动设备;最小可行的 `AttachWaitMs` 约 7.5 秒;是什么把网络拖到 37 秒没有查明(C 部分)。**第五阶段 A 部分第一步缩小了范围(设计 30.4):见第五阶段的状态。**未决:换网卡型号、版本和真实交换机后这些数字会不会变。旧版 WNBD 只在系统完全启动后才用 WSK,A 部分之前仓库里没有证据。
- 虚拟 miniport 能否作启动盘适配器?Windows 是否硬性要求具备崩溃转储 / 休眠能力的路径?**前半已回答:能(27.3);后半没有测。**
- 交接表中的密钥处理(见设计文档):cephx 密钥操作系统管理员可读。
- 这一阶段 Secure Boot 关闭;后续工作取决于签名方案。

### Phase 5:加固

**目标。** 让它经得起折腾:分页路径无死锁、崩溃转储可用、集群变化时行为得体。

**工作项。**
- **分页路径安全。** I/O 路径上用到的一切都预分配、非分页;不分配,不等待那些自己可能也需要分页的东西。WSK / tcpip 可能自行分配内存,需要绕开(专用线程、预留、有界队列),并在内存压力下测试。
- **崩溃转储与休眠。** 转储模式的 I/O 是轮询式的,没有常规操作系统服务。决定方案(自带最小轮询网络路径,还是借网卡驱动提供的转储栈),实现并用强制 bugcheck 和休眠 / 恢复来测试。
- **OSD / map 变化与重连。** map 变化、连接重置、mon 故障转移、ticket 过期时重发在途请求;幂等重试;测量恢复时间。
- **故障注入。** 丢包、延迟、乱序、杀 OSD、杀 mon、map 大幅变动(增删 OSD、改 CRUSH)、I/O 期间 cephx ticket 轮换。
- **Driver Verifier**(全部标准检查加低资源模拟)、静态分析、对内核版解码器做模糊测试。
- 面向测试网络的**部署文档**,并重申签名策略。

**当前状态。** **A 部分第一步(2026-12-16;设计文档第 30 节;证据在 `harness/lab/p5/results/`)收掉了第四阶段的遗留项,并把网络下限的各部分分别测了出来(30 秒的原因一部分是读代码得到的、一部分是推断,见下)。** *绑定规则*:第四阶段 C 部分的规则现在只从**适配器启动后 45 秒**开始统计表中绑定地址上的失败(每次启动里接口有约 30 秒没有这个地址):表里的地址正确时每次启动都保留它;镜像里的地址不同时,在宽限期之后第三次失败时放弃它,**并且照样启动、登录**(主机测试:3,960,965 项检查,0 失败;四次启动)。*挂载等待*:`AttachWaitMs` 的产品默认值是 **60 秒**(代码里对表指明的启动盘、文档、脚本)。*登录*:网络系统盘的四次冷启动都以**控制台上的登录**结束(设计 30.3;第四阶段的退出标准在 QEMU 里按字面达到)。*那 36 到 38 秒*:**实测:网卡的协议绑定在其 miniport 挂接之后 30.0 秒才开始**(7 次跟踪的启动;调试器显示超时工作项 `ndis!ndisInitModeTimeoutWorkItem` 在 33.2 秒运行绑定引擎;`ndis.sys` 的反汇编里读到一个 30,000 毫秒的常量,没有看到它运行;同一镜像从本地盘启动时挂接后 3.6 秒就绑定),然后是静态地址的 **3.2 到 3.5 秒重复地址检测**(把 `ArpRetryCount` 设为 0 可关掉,从镜像的第二次启动起生效)。**镜像里把不是启动期的 NDIS 过滤驱动改成启动期之后,网络在启动后 7 到 9 秒就可用**(只改一项,把 `Psched` 的 `Start` 设为 0 就足够:三次启动,7.6 到 9.5 秒;*推断、未展示:*原因(过滤驱动、启动设备和网络之间的循环)以及本地盘启动时是什么结束了等待;只试了一种网卡型号、一个 Windows 版本,这些镜像上没有重复登录)。第一步之后未开始:分页路径安全、重连、故障注入、Driver Verifier(A 部分之后的步骤);崩溃转储、休眠和浸泡(B 部分);物理 PXE 机器仍然推迟。**业主待决定的事项**列在设计 30.5(镜像配方里的过滤驱动、重复地址检测)。**第二步(2026-12-16,设计文档 30.9 至 30.15;证据在 `harness/lab/p5/results/run-20261216-p5b-*`)完成了分页路径、集群变化和 Driver Verifier。** *H1:* I/O 路径上的一切都审计过了,结果是带 file:line 的表格(30.9.1):挂接之后不再分配内存,I/O 路径上不等待,不在持锁时调用 WSK;**修了引擎线程的两处缺陷**(它为每次 cephx 握手调用 CNG(可能被换出的代码):现在用一个非分页的随机字节环,由专门的线程补充;它以优先级 8 运行:现在是 `LOW_REALTIME_PRIORITY`),并记下一个事实(629 字节的 `aux_klib` 存根可分页,只在挂接时调用)。实测:**页面文件就在网络系统盘上,在内存压力下跑了 35 分钟**(3 GiB 内存,提交 5.2 GiB,换入最高每秒 26,947 页,页面文件用了约 1 GiB),15 个忙线程:**0 个错误、0 个数据不一致,无挂死、无 bugcheck**,共 1,035,498 个请求,没有任何池被用尽。*H2:* 系统盘上带校验的负载连续跑 67 分钟,期间依次:杀 OSD(停顿 0 到 0.1 秒)、重启 mon(1.3 秒)、杀 mon(11.6 秒,不影响 I/O)、OSD out / in、移动一个 PG、重设 CRUSH 权重、删除一个 OSD(每次 4 到 141 个新 map epoch,无停顿事件,每次操作最多 3.4 秒;另一次单独的运行里在负载下把它重建:78 个 map epoch,最慢的操作 5.2 秒,有 4 秒没有任何操作完成)、用 `tc netem` 干扰实验室网络(3% 丢包:一次 3.2 秒停顿;10 秒和 20 秒中断:链路恢复后 2 到 4 秒磁盘重新应答):**294,574 次操作,0 个错误,0 个不一致**;ticket 寿命设为 60 秒时,驱动每 45.3 秒更换一次 mon 会话,持续 10 分钟,对 I/O 无影响(这就是 ticket 续期是推断:没有记录到 `tickets renewed` 事件);实验室只有一个 mon,所以没有 mon 故障转移可展示。*H3:* 启动驱动在 Driver Verifier(标准集加低资源模拟加 Storport 校验)下完成一次启动加 35 分钟的 H1 负载:**无 bugcheck、无违规**;驱动的 180 次分配都在挂接时,所以低资源模拟没有东西可让它失败。**H1 的一个发现,早已存在且原因未明(30.11):在一轮磁盘负载之后,正常关机或重启无法完成**(关机约 45 秒时启动网卡的网络消失,而最后几个请求还在途中;空闲时关机 21 秒内完成;第一步的驱动表现相同);另一个发现(30.12.2):对已死的 mon 连续三次连接被拒,驱动就放弃表里的地址。业主待决定事项:设计 30.14。第一阶段的退出测试重新启动后 8 分钟就结束了(实验室虚拟机内存耗尽,比较工具被杀):没有结论,实验室虚拟机已停止(30.15)。第二步之后的复查把随机字节环为空时的处理改成回退到 CNG 而不是让客户端失败,把补充线程的优先级提到与引擎线程相同,并把逐事件的日志行只留在实验室构建里(30.9.2)。未开始:崩溃转储、休眠和浸泡(B 部分);对内核版解码器的静态分析和模糊测试。

**退出标准。** 一次浸泡测试(虚拟机跑混合负载,同时扰动集群)在约定时长内无数据丢失、无 bugcheck;强制 bugcheck 能写出可读的崩溃转储;休眠 / 恢复可用,或明确记为不支持。

**未决问题 / 风险。**
- 按这个设计,网络系统盘上能否支持崩溃转储和休眠,答案可能是"文档注明的限制"。
- 签名:开发使用测试签名;想在测试网络之外部署的人,需要为自己编译的版本自行取得 Microsoft attestation 签名。本项目不发布任何正式签名的二进制文件。

### 测试环境

- **虚拟化:** QEMU / KVM 加 OVMF(UEFI,Secure Boot 关闭)以及 SeaBIOS(传统 BIOS);网卡用 virtio 还是 e1000e,取决于启动期网卡驱动这条线需要什么。
- **Windows:** 开启测试签名(`bcdedit /set testsigning on`);被调试虚拟机通过串口接 WinDbg,或在**另一块**网卡上用 KDNET(调试流量不要和被测网卡混用)。
- **Ceph:** 小型测试集群,例如用 cephadm 部署的单机集群,3 个 OSD 放在文件或 loop 设备上,建一个副本存储池给 RBD。足够测试 CRUSH 和 map 变化;之后再用一个多机集群做故障测试。使用专用的 cephx 实体,权限限定在测试存储池。
- **标准答案:** 一台 Linux 机器用 krbd 映射同样的镜像;用 `ceph osd map`、`crushtool --test`、`rbd info` 作对照。
- **PXE 侧:** dnsmasq 或类似工具,提供 DHCP 以及 iPXE 二进制和脚本的 TFTP / HTTP。
- **物理机:** 同一测试局域网里一台闲置的 UEFI 电脑,用于 Phase 4 和 5,带串口或 KDNET 调试通道。
- 绝不要在存有重要数据的集群上做实验。
