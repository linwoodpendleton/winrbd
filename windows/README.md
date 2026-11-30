# windows/

The Windows storport virtual-miniport driver `winrbd.sys`, forked from WNBD's `wnbd.sys`, with the portable core (`core/`) compiled into it and an in-kernel RBD client over WSK. Phase 3 makes it a **data disk** (a configured image appears as a disk); Phase 4 makes it a **boot-start system disk**. Everything on the I/O path is non-paged and preallocated, networking is WSK only, nothing depends on a user-mode service: the design is boot-start from the first line.

**State: Phase 3 part A works in a throwaway guest.** The driver loads in a test-signed WinPE guest (QEMU/KVM, a copy of the owner's WinPE image), reads its own registry configuration, connects to a real Ceph cluster, opens an RBD image through the core and Windows sees a disk of the right size and identity (`INQUIRY` vendor `WINRBD`, serial = the image id, 512-byte sectors). Raw reads and writes across object boundaries give the same SHA-256 on Windows, through the core and through `rbd export` / krbd; an NTFS volume formats, takes a 64 MiB file and passes `chkdsk`; detach and reattach keep the volume; two of three OSDs stopped for 24 s under a write loop cost a stall and no I/O error; a wrong pool, monitor, key or block size gives an adapter that started and no disk. Evidence: `harness/lab/p3/results/` (the last complete run, Debug, SeaBIOS + MBR, is 11 of 11) and `docs/design/windows-driver.md` section 24. The driver builds for x64, Release and Debug, at `/W4 /WX`, and Code Analysis for Drivers (must-fix and recommended rule sets) reports nothing.

**Not done, and not claimed (Phase 3 part B, needs a full Windows guest):** 4096-byte blocks, `diskspd` / `fio` verify runs, flush and unmap, performance against `rbd-wnbd`, Driver Verifier and Static Driver Verifier, hours-long runs. It has never run on a physical machine and never in a Windows other than WinPE. Boot-start, crash dump and hibernation are Phase 4 and later.

Read `docs/design/windows-driver.md` first: decisions, the file-by-file fork of WNBD, the driver architecture, the WSK shim, configuration and the key, the kernel API table with IRQL and boot-start availability, the test plan, the reviews and the risks.

| Path | What |
|---|---|
| `driver/` | the driver: `winrbd.vcxproj`, `winrbd.inf`, `winrbd.rc`, `src/` (`wrb_*.c`, `wrb_*.h`; `src/km/` is the kernel profile of the core: the `stdint.h` shadow and the core's host configuration header), `tests/` (the host test of the WSK shim's pure part) |
| `build/` | how to build without a system-wide WDK (`README.md`, the three MSBuild property sheets, the WNBD retargeting patch), `restore-wdk.ps1` (the three NuGet packages, checked against pinned SHA-256 values), `build-driver.cmd` (build a copy of the repository: Release, Debug, Code Analysis), `check-driver-sources.sh` (the mechanical rules: no pageable code, no allocation outside attach time, no secret in a log call, ...) |
| `tools/` | `winrbd-config.ps1` (writes the registry configuration and the key with its ACL) and `rbdsmoke` (the user-mode smoke-test tool); `tools/README.md` |

## Build

On a Windows machine with Visual Studio 2022 Build Tools (17.13 was used), from a **copy** of the repository (never build inside the git checkout); details, the toolchain and what each step proved are in `build/README.md`:

```
build\restore-wdk.ps1   -Out D:\wb\packages                                   rem once: WDK / SDK 10.0.26100.6584 from NuGet, hashes checked
build\build-driver.cmd  Release D:\wb\winrbd D:\wb\packages\                  rem unsigned winrbd.sys, winrbd.inf, winrbd.cat under windows\driver\out\Release
build\build-driver.cmd  Release D:\wb\winrbd D:\wb\packages\ analyze          rem the same with Code Analysis (must-fix rules, warnings are errors)
```

`WRB_VSDEVCMD` names `VsDevCmd.bat` when it is not in the default place. The log lines of a **lab-only** build can be read from a serial port: `msbuild /p:WrbLabSerial=true` (see `build/README.md`); never ship it. On Linux, `harness/` builds the driver's pure files against a small stand-in for the kernel headers and runs their tests (`ctest -L win`); `.github/workflows/windows-driver.yml` builds and analyses the driver on a hosted Windows runner.

## Test-sign and run (throwaway guests only)

The repository and its builds are **unsigned**: no company key, no production certificate, and the project ships no signed binary (top-level `README.md`, "Signing policy"). To try the driver, use a throwaway Windows guest in which test signing is allowed. Never do this on a machine whose contents matter, and never on a physical machine: the driver is a kernel driver that has not been run under Driver Verifier.

1. **A throwaway certificate** for this one run, made where the driver is signed (the lab uses a Linux machine): `openssl req -x509 -newkey rsa:3072 -sha256 -nodes -subj "/CN=winrbd lab test" -days 7 -addext extendedKeyUsage=codeSigning -keyout test.key -out test.crt`. Sign `winrbd.sys` and `winrbd.cat` with it (the lab uses `osslsigncode sign -h sha256`), then **delete the private key**. Never use a certificate you would not hand to the public for test signing.
2. **Test signing in the guest**: `bcdedit /set testsigning on` and a restart, Secure Boot off; put `test.crt` into the guest's `Root` and `TrustedPublisher` certificate stores. (In the WinPE runs of the lab the test-signing element `0x16000049` was set in the BCD stores of the image copy, offline.)
3. **Install the adapter**: the INF has a root-enumerated hardware id, so a device node must be created: `devcon install winrbd.inf root\winrbd` (`devcon.exe` is the WDK's and is not in this repository; this is what worked in WinPE). On a full Windows the same command is expected to work and has **not** been tried. The service is demand start: the driver reads its own registry key when Storport starts it and needs no user-mode service.
4. **Configure** (an elevated prompt, Windows PowerShell 5.1; the driver reads the values when it starts, so restart the adapter or the machine afterwards):
   ```
   tools\winrbd-config.ps1 Set -Monitors 10.77.0.10 -User winrbd -Pool rbd -Image disk1 -KeyFile C:\secure\client.winrbd.keyring
   tools\winrbd-config.ps1 Show
   ```
   The values are `HKLM\SYSTEM\CurrentControlSet\Services\winrbd\Parameters` (monitors as literal addresses, user, pool, image, optional block size, transfer size and timeouts; design section 8.2). **The cephx key** is the value `Parameters\Secret\Key`; the script creates that key with an ACL for SYSTEM and Administrators only. This is a design decision the owner has not yet confirmed (design 8.4, O1): an administrator, a holder of the backup privilege, a copy of the `SYSTEM` hive and a memory dump can all read it. The key is never on a command line and never logged. The ACL half of the script has not been run (WinPE has no PowerShell); the lab test wrote the same value with an offline registry tool.
5. **Check**: `rbdsmoke find` / `rbdsmoke info` (`tools/rbdsmoke`) find the disk by its `INQUIRY` vendor `WINRBD` and print its size, geometry and serial; `diskmgmt.msc` shows a new disk, which may be offline (SAN policy).
6. **Nothing shows up?** An adapter that started (`problem = 0`) and **no disk** is how every configuration error looks (wrong pool, unreachable monitor, wrong key, bad block size): by design the LUN is absent until the image is open. Read the log lines with a kernel debugger, or with the lab-serial build above; they name the core's status (`WR_E_POOL_NOT_FOUND`, `WR_E_MON_UNREACHABLE`, ...) and never a value. A cephx refusal of the key currently reads `WR_E_M2_BAD_METHOD`.

The whole sequence, scripted against a copy of a WinPE image and a lab cluster, is `harness/lab/p3/` (its README says what each step shows and what it deletes).

Licences: new original files are LGPL-2.1-or-later. WNBD says "Licensed under LGPL-2.1" without "or later" (`wnbd.rc`: LGPL-2.1-only), so every file derived from WNBD (`wrb_driver.c`, `wrb_adapter.*`, `wrb_sense.*`, `wrb_srb_helper.h`, `winrbd.inf`, `winrbd.rc`) is LGPL-2.1-only, keeps WNBD's copyright notice and says what was changed. The core stays MIT. See `LICENSE`. Binaries are never signed in this repository; the project ships no production-signed binary.

---

Windows storport virtual miniport 驱动 `winrbd.sys`,从 WNBD 的 `wnbd.sys` 分叉,内含可移植核心(`core/`)和基于 WSK 的内核内 RBD 客户端。Phase 3 先做**数据盘**(配置好的镜像作为一块磁盘出现),Phase 4 再做**启动期系统盘**。I/O 路径上的一切都在非分页内存中预先分配,网络只走 WSK,不依赖任何用户态服务:设计从第一行起就按启动期驱动来写。

**现状:Phase 3 A 部分已在一次性客户机里跑通。** 驱动在测试签名的 WinPE 客户机(QEMU/KVM,业主 WinPE 镜像的副本)里加载,自己读取注册表配置,连上真实的 Ceph 集群,经核心打开 RBD 镜像,Windows 看到大小与标识都对的磁盘(`INQUIRY` 厂商 `WINRBD`,序列号 = 镜像 id,512 字节扇区)。跨对象边界的裸读写,在 Windows、核心、`rbd export` / krbd 三处得到相同的 SHA-256;NTFS 卷能格式化、写入 64 MiB 文件并通过 `chkdsk`;卸载再挂载后卷完好;写循环中停掉三个 OSD 里的两个 24 秒,只造成停顿,没有 I/O 错误;错误的 pool、monitor、密钥或块大小得到"适配器已启动、没有磁盘"。证据在 `harness/lab/p3/results/`(最后一次完整运行:Debug、SeaBIOS + MBR,11 项全过)和 `docs/design/windows-driver.md` 第 24 节。驱动可为 x64 编译(Release 与 Debug,`/W4 /WX`),驱动代码分析(must-fix 与 recommended 两套规则)零告警。

**没做,也不声称做了(Phase 3 B 部分,需要完整的 Windows 客户机):** 4096 字节块、`diskspd` / `fio` 校验运行、flush 与 unmap、对比 `rbd-wnbd` 的性能、Driver Verifier 与 Static Driver Verifier、数小时的长跑。没有在真机上跑过,也没有在 WinPE 之外的 Windows 里跑过。启动期、崩溃转储与休眠属于 Phase 4 及以后。

测试签名与运行(只在一次性客户机里):本仓库和构建产物都**不签名**,没有公司密钥,项目不发布签名二进制。试用驱动时,用允许测试签名的一次性 Windows 客户机,为这一次运行单独生成证书并在签名后删除私钥;在客户机里 `bcdedit /set testsigning on`、关闭 Secure Boot、把证书放进 `Root` 与 `TrustedPublisher`;用 `devcon install winrbd.inf root\winrbd` 创建适配器(WinPE 里验证过,完整 Windows 里没试过);用 `tools\winrbd-config.ps1 Set ...` 写入配置与密钥(密钥放在 `Parameters\Secret\Key`,ACL 只给 SYSTEM 与 Administrators:这是有待业主确认的设计决定)。"适配器已启动但没有磁盘"就是所有配置错误的样子。完整的命令与说明见上面英文部分和 `harness/lab/p3/`。

许可:全新原创文件为 LGPL-2.1-or-later;派生自 WNBD 的文件(`wrb_driver.c`、`wrb_adapter.*`、`wrb_sense.*`、`wrb_srb_helper.h`、`winrbd.inf`、`winrbd.rc`)按 LGPL-2.1-only 处理,保留 WNBD 的版权声明;核心仍为 MIT。本仓库不含任何签名二进制。
