# SPDX-License-Identifier: MIT
# prep-image.ps1 - make the throwaway Windows 11 guest's disk ready to become a boot image on RBD (Phase 4 part A):
#   * Fast Startup and hibernation off (a hibernated system disk is a trap: the image is read by firmware before the OS decides to resume);
#   * the recovery partition removed and C: shrunk so that the whole disk fits in $DiskGiB GiB (the image is imported into RBD and, for the
#     boot-adapter experiment, mapped into the guest as one PCI memory region, which must be a power of two);
#   * \EFI\BOOT\BOOTX64.EFI on the ESP, a copy of \EFI\Microsoft\Boot\bootmgfw.efi: iPXE's EFI SAN boot starts the removable-media path of the
#     file system it finds on the SAN disk, and an installed Windows does not have that file (design 27.2);
#   * a clean shutdown is the caller's job (w11.sh stop).
# Prints "P4-LAB prep INFO|PASS|FAIL text". Run it only in the throwaway guest, elevated.
param([int]$DiskGiB = 32)
$ErrorActionPreference = 'Stop'
function Say($s) { "P4-LAB prep INFO $s" }
try {
    powercfg /h off | Out-Null
    reg add 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power' /v HiberbootEnabled /t REG_DWORD /d 0 /f | Out-Null
    Say 'hibernation and Fast Startup are off'
    reagentc /disable 2>&1 | ForEach-Object { Say "reagentc: $_" }
    $rec = Get-Partition -DiskNumber 0 | Where-Object { $_.Type -eq 'Recovery' }
    foreach ($p in $rec) { Remove-Partition -DiskNumber 0 -PartitionNumber $p.PartitionNumber -Confirm:$false; Say "removed recovery partition $($p.PartitionNumber)" }
    $c = Get-Partition -DriveLetter C
    $espEnd = 1MB + 300MB + 16MB   # ESP and MSR as the unattended install made them (checked below by the sizes of partitions 1 and 2)
    $p1 = (Get-Partition -DiskNumber 0 -PartitionNumber 1).Size; $p2 = (Get-Partition -DiskNumber 0 -PartitionNumber 2).Size
    $want = [int64]$DiskGiB * 1GB - $c.Offset - 4MB            # leave 4 MiB at the end for the backup GPT
    $want = [int64]([math]::Floor($want / 1MB)) * 1MB
    $sup = Get-PartitionSupportedSize -DriveLetter C
    Say ("C: offset {0}, size {1}, supported {2} .. {3}, wanted {4}; ESP {5}, MSR {6}" -f $c.Offset, $c.Size, $sup.SizeMin, $sup.SizeMax, $want, $p1, $p2)
    if ($want -lt $sup.SizeMin) { throw "C: cannot shrink to $want" }
    Resize-Partition -DriveLetter C -Size $want
    Say ("C: is now {0} bytes; the last byte used on the disk is {1}" -f (Get-Partition -DriveLetter C).Size, ((Get-Partition -DriveLetter C).Offset + (Get-Partition -DriveLetter C).Size))
    # the ESP: mount it, copy the loader to the removable-media path
    mountvol S: /S
    New-Item -Force -ItemType Directory S:\EFI\BOOT | Out-Null
    Copy-Item S:\EFI\Microsoft\Boot\bootmgfw.efi S:\EFI\BOOT\BOOTX64.EFI -Force
    Get-ChildItem S:\EFI, S:\EFI\BOOT, S:\EFI\Microsoft\Boot -File | ForEach-Object { Say ("esp: {0} {1}" -f $_.FullName, $_.Length) }
    Say ("sha256 bootmgfw.efi {0}" -f (Get-FileHash S:\EFI\Microsoft\Boot\bootmgfw.efi).Hash)
    Say ("sha256 BOOTX64.EFI  {0}" -f (Get-FileHash S:\EFI\BOOT\BOOTX64.EFI).Hash)
    bcdedit /store S:\EFI\Microsoft\Boot\BCD /enum all 2>&1 | ForEach-Object { Say "bcd: $_" }
    mountvol S: /D
    "P4-LAB prep PASS image layout ready"
} catch { "P4-LAB prep FAIL $($_.Exception.Message)"; exit 1 }
