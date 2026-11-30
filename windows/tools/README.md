# windows/tools/

Two small tools around the winrbd data disk. Neither is part of the driver, neither is needed for it to work: the driver reads its own configuration by itself when it starts ([`docs/design/windows-driver.md`](../../docs/design/windows-driver.md), sections 8 and 14.2).

| Path | What |
|---|---|
| `winrbd-config.ps1` | writes, shows and clears the registry configuration of the driver, and stores the cephx key under a key that only SYSTEM and Administrators can open; `test/winrbd-config.tests.ps1` tests its pure functions |
| `rbdsmoke/` | `rbdsmoke.exe`: a user-mode smoke-test tool (finds the disk by its INQUIRY vendor, prints size, geometry and identity, reads and writes seeded patterns with SHA-256, compares files); `rbdsmoke.c`, `rbdsmoke.vcxproj`, `test/` |

Both are LGPL-2.1-or-later (new original files; nothing here is derived from WNBD). Neither handles the key except `winrbd-config.ps1`, which is the only place that ever sees it.

---

## winrbd-config.ps1

For a machine that already has the driver package installed (the package creates `HKLM\SYSTEM\CurrentControlSet\Services\winrbd`). Windows PowerShell 5.1 (the only one it was parsed with; PowerShell 7 is not tried), from an **elevated** prompt. It only writes the registry; the driver reads the values the next time it starts (restart the adapter, or the machine).

```
winrbd-config.ps1 Set   -Monitors 10.77.0.10 -User winrbd -Pool rbd -Image disk1 -KeyFile C:\secure\client.winrbd.keyring
winrbd-config.ps1 Set   -PromptKey                      # (re)store the key only; the input is hidden
winrbd-config.ps1 Set   -Enable 0                       # park the configuration: the adapter attaches nothing
winrbd-config.ps1 Show                                  # every value, and the state and ACL of Secret; never the key
winrbd-config.ps1 Show  -Fingerprint                    # plus the first 32 bits of SHA-256 of the key text
winrbd-config.ps1 Clear                                 # remove the key (asks first)
winrbd-config.ps1 Clear -All -Force                     # remove the whole Parameters key
```

`Get-Help .\winrbd-config.ps1 -Detailed` lists every value. They are the ones of design section 8.2: `Monitors`, `User`, `Pool`, `Image`, `ImageId`, `DataPool`, `Enable`, `ReadOnly`, `MsgrMode`, `BlockSize`, `MaxTransfer`, `OpenTimeoutMs`, `IoTimeoutMs`, `AttachWaitMs`. `Set` writes only the values you name. The checks it makes (literal monitor addresses, printable ASCII without `/` or `@` in a pool or image name, the length limits of the driver: 127 characters for a pool, image or data pool, 63 for an image id and for a user id after an optional `client.`, `BlockSize` 512 or 4096, `MaxTransfer` a multiple of it between 64 KiB and 4 MiB, both timeouts non-zero) are a convenience; the driver validates the same rules again and is the authority. After a `Set` it says whether the configuration is complete (monitors, user, pool, image and a key) and warns by name when something is missing, and when the stored `MaxTransfer` is not a multiple of the stored `BlockSize` (the driver refuses that pair, whichever of the two was written last).

### The key

| Rule | How |
|---|---|
| never on a command line | there is **no** `-Key` parameter: a value there ends up in the console history, in process listings and in PowerShell script-block logs. Use `-KeyFile` or `-PromptKey` |
| `-KeyFile` | a cephx keyring (exactly one `key = <base64>` line; more than one is refused, so the wrong key is not picked by accident) or a file that holds only the base64 text (ASCII, UTF-8 with or without a BOM, or UTF-16 as Windows PowerShell 5.1 writes it for `>`). The path is resolved against PowerShell's current location, the file that is checked is the file that is read, and a file over 64 KiB is refused before it is read. A warning if Everyone, Authenticated Users or Users can read the file. If the argument is not a file but looks like a key (someone typed the key where the path goes: `-Key` is a unique abbreviation of `-KeyFile`), the error says the key is now in the console history and must be rotated; it does not repeat the text |
| `-PromptKey` | hidden input (`Read-Host -AsSecureString`); accepts the base64 text or a `key = ...` line |
| checked before any write | the same rules as the core's `wr_key_parse_base64`: valid base64, type 1 or 2, the length fields agree, secret at least 16 (aes) or 32 (aes256k) and at most 64 bytes. A key the driver would refuse is refused here, not at the next boot |
| stored | `Parameters\Secret`, value `Key`, REG_SZ, the base64 text |
| never printed | not by `Set`, `Show` or `Clear`, not in a message, not in an error. `Show` does not even read the value unless `-Fingerprint` is given |

### The ACL

`Parameters\Secret` has the security descriptor `D:PAI(A;;KA;;;SY)(A;;KA;;;BA)`: protected (nothing inherited), SYSTEM and Administrators, full control, nobody else.

* The key is **created with the descriptor attached** (`RegistryKey.CreateSubKey(..., RegistrySecurity)`, one `RegCreateKeyEx` call with security attributes): there is no moment at which the key exists with the ACL it would inherit.
* An existing `Secret` key is re-protected **before** the key is written. If it had a looser ACL, the script says so and tells you to treat any key that was stored there as exposed.
* The ACL is **read back and checked** (protected, exactly two entries, SYSTEM and Administrators, allow, full control, nothing inherited) before the key is written. If the check fails nothing is written.
* SIDs, not names: it works on a localised Windows.

What this protects, honestly (design 8.4, a decision for the owner): from a non-administrator, yes. From an administrator, from a holder of `SeBackupPrivilege` or `SeRestorePrivilege` (Backup Operators: the registry ACL does not apply to them), from kernel code, from a copy of the `SYSTEM` hive and from a memory dump: no. .NET strings cannot be wiped, so the key text stays in the PowerShell process until it exits: run the script in a `powershell.exe` of its own and close it afterwards. `Clear` overwrites the value before deleting it, which is best effort only (the hive can keep the old bytes in free space): if a key was ever stored on a machine and that matters, rotate it on the cluster.

### State of the testing

The script was **parsed** with the Windows PowerShell 5.1 parser and read line by line for the handling of the key. Its pure functions (key text extraction, the key checks, the parameter checks, the fingerprint) have a test, `test/winrbd-config.tests.ps1` (48 checks, no registry, no elevation; run on the build host with Windows PowerShell 5.1, and shown to fail when the limits are loosened). The registry half has **not been run**: the build host never writes to its registry, and WinPE has no PowerShell (the lab test of the driver wrote the same values into the registry of its WinPE copy with an offline tool instead, so the driver's side of the registry layout is shown, the script's side and the ACL are not). The first run is in a throwaway Windows guest with the driver package installed; what to look at there: `Set` with a keyring, `Show` (the ACL line must read as designed), `Show` from a non-elevated prompt (it must say it cannot open `Secret`), `Clear`.

Options for an offline hive and for tests: `-ServiceKeyPath` takes another key below `HKLM` (for example `WINRBD_OFF\ControlSet001\Services\winrbd` after a `reg load`).

---

## rbdsmoke

A console program, C, no dependency but `kernel32.dll` and `cfgmgr32.dll` and the static C runtime, so it runs in WinPE. It never touches the registry and never sees the key.

### Build

On the Windows build host (Visual Studio 2022 Build Tools, any Windows SDK; no WDK), from a Developer Command Prompt in a **copy** of the repository:

```
cd windows\tools\rbdsmoke
msbuild rbdsmoke.vcxproj /nologo /v:minimal /p:Configuration=Release /p:Platform=x64
msbuild rbdsmoke.vcxproj /nologo /v:minimal /p:Configuration=Debug   /p:Platform=x64
msbuild rbdsmoke.vcxproj /nologo /v:minimal /p:Configuration=Release /p:Platform=x64 /p:RunCodeAnalysis=true /p:CodeAnalysisRuleSet=NativeRecommendedRules.ruleset
```

`/W4 /WX`, `/sdl`, `/GS`, control-flow guard, C17. Output `out\<Configuration>\rbdsmoke.exe`, unsigned (the project signs nothing). The project's Windows SDK defaults to 10.0.26100.0; pass `/p:WindowsTargetPlatformVersion=` for another installed one.

### Commands

```
rbdsmoke find      [--wait S] [--rescan] [--disk N]
rbdsmoke info      [--disk N] [--expect-size B] [--expect-sector B] [--expect-serial S]
rbdsmoke scsi      [--disk N] [--expect ready|notready|any] [--expect-size B] [--expect-sector B] [--expect-serial S]
rbdsmoke online    [--disk N]
rbdsmoke hash      [--disk N] --ranges OFF:LEN[,OFF:LEN...] [--io B]
rbdsmoke verify    [--disk N] --ranges ... --seed S [--io B]
rbdsmoke fill      [--disk N] --ranges ... --seed S [--io B]
rbdsmoke filegen   --file F --size B --seed S
rbdsmoke filecheck --file F --seed S [--size B] [--cached]
rbdsmoke cmp       FILE_A FILE_B [--cached]
rbdsmoke sha256    FILE [--cached]
rbdsmoke selftest
```

Common options: `--step NAME` (the name in the output lines, default the command), `--log PATH` (also append every line to PATH: a file, or `COM1`), `--vendor V`. Numbers: decimal or `0x` hex, suffixes `K M G T` (binary), `+` and `-` between terms, so a request that straddles an object boundary is `--ranges 4M-512:2M+1K`.

| Command | What it does | Step of design 14.2 |
|---|---|---|
| `find` | scans `\\.\PhysicalDrive0..63` for a disk whose INQUIRY vendor is `WINRBD` (from the storage descriptor, or a SCSI INQUIRY when the descriptor has none); `--wait S` retries for S seconds; `--rescan` re-enumerates the `root\winrbd` adapter node first. When there is none it prints the adapter node (started or its problem code) and every SCSI port's LUN list, so "the driver is not installed", "the adapter is there but no LUN appeared" and "a LUN with another vendor" look different | T4, T5, T10 |
| `info` | opens the disk and prints `IOCTL_DISK_GET_LENGTH_INFO`, `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`, `IOCTL_STORAGE_QUERY_PROPERTY` (device, adapter, access alignment, device identifiers), the disk attributes (offline, read-only) and the partition layout. `--expect-*` turns size, sector size and serial (the image id) into the verdict | T5 |
| `scsi` | SCSI pass-through to the disk: TEST UNIT READY (status and sense), standard INQUIRY, VPD 0x80 and 0x83, READ CAPACITY(16). `--expect notready` passes only when TEST UNIT READY is not good: this is how a failed engine is shown | T5, T10 |
| `online` | clears the offline and read-only attributes (what `diskpart`'s `online disk` and `attributes disk clear readonly` do), so a raw write works. Writes: see "Using it on a disk" for which disk it may pick | T6 |
| `hash` | reads the ranges and prints the SHA-256 of each | T6 |
| `verify` | reads the ranges, prints the SHA-256 and compares every byte with the seeded pattern; names the first offset that differs | T6 |
| `fill` | writes the seeded pattern to the ranges (write-through, unbuffered), flushes, reads them back and prints the SHA-256 of what was written and of what came back; both must be equal and equal to the pattern | T6 |
| `filegen`, `filecheck` | write a file of seeded bytes (flushed), and check a file against the pattern (reads unbuffered unless `--cached`); the whole-file compare of T7. An empty file matches every pattern, so `filecheck` fails on one unless `--size 0` says it is expected | T7 |
| `cmp`, `sha256` | compare two files byte for byte, hash a file | T7, T8 |
| `selftest` | SHA-256 vectors, the pattern, the number and range parsers; no disk needed | any |

Requests: `--io B` is the size of each read or write request (default 1 MiB, at most 64 MiB, a multiple of the sector size); `--io 0` sends each range as **one** request, which is how a request that spans two or three objects is made. Every offset and length must be a multiple of the disk's sector size and inside the disk; a range that is not is refused before anything is sent.

### Output

One line per fact: `WRB-SMOKE <step> INFO|PASS|FAIL <text>`, on standard output and, with `--log`, appended to the file or the serial port (CR LF). A step ends in exactly one `PASS` or `FAIL` line (the detail of an I/O error comes as an `INFO` line before the `FAIL` that sums it up); `INFO` lines carry data (`sha256=`, `size=`, `serial=`, `sense=2/04/03`, `ms=`). A wrong command line (exit code 2 before anything ran) is explained on standard error only. The exit code is 0 for PASS, 1 for FAIL, 2 for wrong arguments. A run script reads the serial log and decides; the start of `startnet.cmd` needs only `rbdsmoke.exe <command> --step T5 --log COM1` and `echo WRB-RC T5 %errorlevel% > COM1`.

### The pattern

So that a Linux script can produce the bytes of a range, the pattern is defined here and nowhere else. Byte `p` of the stream with seed `S` is byte `p mod 8`, little-endian, of word number `p div 8`, where

```
word(i) = splitmix64_mix(S + (i + 1) * 0x9E3779B97F4A7C15)          # all arithmetic modulo 2^64
mix(z)  = z ^= z >> 30; z *= 0xBF58476D1CE4E5B9; z ^= z >> 27; z *= 0x94D049BB133111EB; z ^ (z >> 31)
```

(`word(i)` is the i-th output of the SplitMix64 generator started at `S`.) The stream position is the **absolute disk offset** for `verify` and `fill`, and the file offset for `filegen` and `filecheck`; so a range can be produced without producing what comes before it. In Python:

```python
import hashlib, struct
M = (1 << 64) - 1
def word(seed, i):
    z = (seed + (i + 1) * 0x9E3779B97F4A7C15) & M
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M
    return z ^ (z >> 31)
def pattern(seed, off, n):
    raw = b"".join(struct.pack("<Q", word(seed, i)) for i in range(off >> 3, ((off + n - 1) >> 3) + 1))
    return raw[off & 7:(off & 7) + n]
hashlib.sha256(pattern(77, 4 * 2**20 - 512, 2 * 2**20 + 512)).hexdigest()
```

`test/run.sh` checks the C code against exactly this.

### Using it on a disk

* **Find the disk by vendor, not by number.** `find` and every disk command look for the INQUIRY vendor `WINRBD` (override with `--vendor`) and never choose a disk by anything else. `--vendor "*"` accepts any vendor but **only together with `--disk N`** (every disk command refuses it otherwise, exit code 2): it exists to test the tool on a lab disk; do not point it at a disk whose contents matter, `fill` overwrites the ranges.
* **A command that writes (`fill`, `online`) never picks "the first match" unless that is safe**: with a vendor other than `WINRBD` (`--vendor QEMU`, say, where the first match could be the system disk) or when two disks match, it needs `--disk N` and says so (exit code 2). The read-only commands may still pick the first match.
* **Writes need an online, writable disk with no mounted volume over the range.** A disk that Windows has seen as new may be offline in WinPE (SAN policy): `rbdsmoke online`, or `diskpart` with `online disk` and `attributes disk clear readonly`. A raw write into the extent of a mounted volume is refused by Windows (error 5): use a range outside any volume, or a disk without a partition table.
* **Sector 0 can change by itself** the first time Windows brings a new disk online (it may write a disk signature). Hash or verify sector 0 only after a `fill` of it.
* `filecheck`, `cmp` and `sha256` read **unbuffered** by default, so the data comes from the volume and not from the file system cache (not a guarantee against every cache on the path; it is what a user-mode program can ask for). `--cached` reads through the cache.
* The tool never writes anywhere but the ranges you name and the files you name.

### Tests

* `test/run.sh` (Linux; gcc 11.4 and gcc 15.2, clang 21.1.8, each plain and with ASan + UBSan, `-Wall -Wextra -Werror -Wconversion`): the portable half of `rbdsmoke.c`. SHA-256 against the FIPS vectors including one million `a`, the pattern against the SplitMix64 reference values and against the Python implementation above for five ranges, the number and range parsers on good and bad input. `rbdsmoke selftest` runs the same checks inside Windows.
* **A WinPE guest against a QEMU SATA disk** (`test/winpe_sata.cmd`, the evidence is `test/winpe_sata_run.txt`, the COM1 log of the run, repeated after the review fixes: 45 commands, each with the expected verdict and exit code): every command, the negative cases and their exit codes (including the refusal to write without `--disk`, `--vendor *` without `--disk`, and the empty file), with `--vendor "*" --disk 1` pointing the tool at a 64 MiB scratch disk that is not a winrbd disk. How it was made: copy a WinPE image, `wimlib-imagex update boot.wim 1` adds `rbdsmoke.exe`, `winpe_sata.cmd` and a `startnet.cmd` that calls it once COM1 exists (`wpeutil shutdown` at the end), QEMU boots it with `-machine q35 -device ide-hd,drive=boot,bus=ide.0 -device ide-hd,drive=scr,bus=ide.1,serial=SMOKE0001 -serial file:serial.log`. The six ranges that were written (two seeds, one of them 2.5 MiB in a single request across an object boundary) were then read from the raw scratch image on Linux: the SHA-256 that Windows printed equals the one of the image and the one of the Python pattern, so the writes went to the right bytes and `hash` / `verify` read the right ones (checked again on the second run: all 16 printed ranges equal the raw image and the pattern).

Against a winrbd disk: the whole of the lab smoke test (`harness/lab/p3`, design section 24) drives this tool in a WinPE guest: `find`, `info`, `scsi`, `online`, `fill`, `verify`, `hash`, `filegen`, `filecheck`, `cmp` and `sha256` on a disk of a real Ceph image (the last complete run is 11 of 11). What has **not** been run: a 4096-byte-sector disk and any Windows other than the owner's WinPE.
