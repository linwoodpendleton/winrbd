# SPDX-License-Identifier: MIT
# e4raw.ps1 - E4 on the raw disk (no file system on it: the commands overwrite and discard ranges): SYNCHRONIZE CACHE, the flush barrier under
# back-pressure, and UNMAP (a partial and a whole-object discard, the cap of one command, its time).
#   e4raw.ps1 [-Disk N] [-Cap]      -Cap also sends UNMAP descriptors above and at the cap (needs a disk of more than 1 GiB for the "above" case)
param([int]$Disk = -1, [switch]$Cap, [int]$Writes = 32, [string]$Tools = 'C:\lab\p3b\bin')
$ErrorActionPreference = 'Continue'
$rs = "$Tools\rbdsmoke.exe"
$bad = 0
function Say($s) { "P3B-LAB e4 INFO $s" }
function Winrbd { Get-Disk | Where-Object { $_.FriendlyName -like 'WINRBD*' -or $_.Model -like 'WINRBD*' } | Select-Object -First 1 }
function Run($step, [string[]]$a) { $o = & $rs @a --step $step 2>&1; $rc = $LASTEXITCODE; $o | ForEach-Object { "$_" }; if ($rc -ne 0) { $script:bad++; "P3B-LAB $step FAIL rbdsmoke exit $rc" }; $script:last = $o }
$d = Winrbd; if (-not $d) { 'P3B-LAB e4 FAIL no WINRBD disk'; exit 1 }
if ($Disk -lt 0) { $Disk = $d.Number }
$bs = [uint64]$d.LogicalSectorSize
Run 'e4-online' @('online', '--disk', $Disk)
Say "disk $Disk, $($d.Size) bytes, $bs-byte sectors"
& "$PSScriptRoot\scsi.ps1" sync -Disk $Disk; if ($LASTEXITCODE -ne 0) { $bad++ }
& "$PSScriptRoot\scsi.ps1" sync -Disk $Disk -Sixteen; if ($LASTEXITCODE -ne 0) { $bad++ }
# the flush barrier: $Writes write-through writes of 1 MiB in flight (more than the 8 large bounce slots), then SYNCHRONIZE CACHE
& "$PSScriptRoot\scsi.ps1" barrier -Disk $Disk -OffsetMB 600 -Writes $Writes -SizeKB 1024
if ($LASTEXITCODE -ne 0) { $bad++ }
# UNMAP of part of a written range: A (kept), B (discarded, starts and ends inside an object), C (kept)
$MB = [uint64]1MB
Run 'e4-fill-A' @('fill', '--disk', $Disk, '--ranges', '512M:1M', '--seed', 77, '--io', '1M')
Run 'e4-fill-B' @('fill', '--disk', $Disk, '--ranges', '513M:14M', '--seed', 78, '--io', '1M')
Run 'e4-fill-C' @('fill', '--disk', $Disk, '--ranges', '527M:1M', '--seed', 79, '--io', '1M')
$t = Get-Date
& "$PSScriptRoot\scsi.ps1" unmap -Disk $Disk -Lba (513 * $MB / $bs) -Count (14 * $MB / $bs); if ($LASTEXITCODE -ne 0) { $bad++ }
Say ("unmap of 14 MiB (a partial object, two whole objects, a partial object) took {0:N0} ms including the tool" -f ((Get-Date) - $t).TotalMilliseconds)
Run 'e4-verify-A' @('verify', '--disk', $Disk, '--ranges', '512M:1M', '--seed', 77, '--io', '1M')
Run 'e4-verify-C' @('verify', '--disk', $Disk, '--ranges', '527M:1M', '--seed', 79, '--io', '1M')
Run 'e4-hash-B' @('hash', '--disk', $Disk, '--ranges', '513M:14M', '--io', '1M')
$zero = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash((New-Object byte[] (14 * 1MB)))).Replace('-', '').ToLower()
if (($script:last -join ' ') -match $zero) { 'P3B-LAB e4 INFO the discarded 14 MiB read back as zeros (the SHA-256 of 14 MiB of zeros)' } else { 'P3B-LAB e4 FAIL the discarded range did not read back as zeros'; $bad++ }
if ($Cap) {
    $capBytes = [uint64]1GB
    if ([uint64]$d.Size -gt $capBytes) {
        # above the cap: the page says 1 GiB; the decoder must refuse more with ILLEGAL REQUEST 26h/00h
        & "$PSScriptRoot\scsi.ps1" unmap -Disk $Disk -Lba 0 -Count ((2 * $capBytes) / $bs)
    }
    # a full-size capped command on a part of the disk that holds data (2 GiB up: the ranges above are left for the Linux side to read afterwards): fill 256 MiB first, then discard 1 GiB, timed
    Run 'e4-fill-cap' @('fill', '--disk', $Disk, '--ranges', '2G:256M', '--seed', 80, '--io', '1M')
    $t = Get-Date
    & "$PSScriptRoot\scsi.ps1" unmap -Disk $Disk -Lba (2 * $capBytes / $bs) -Count ($capBytes / $bs); if ($LASTEXITCODE -ne 0) { $bad++ }
    Say ("one capped UNMAP (1 GiB, 256 MiB of it written) took {0:N1} s including the tool" -f ((Get-Date) - $t).TotalSeconds)
}
if ($bad -eq 0) { 'P3B-LAB e4 PASS' } else { "P3B-LAB e4 FAIL $bad step(s)"; exit 1 }
