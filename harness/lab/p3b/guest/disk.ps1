# SPDX-License-Identifier: MIT
# disk.ps1 - what Windows says about the winrbd disk, and the volume on it. One mode per call; every result is a "P3B-LAB <step> ..." line.
#   disk.ps1 info                     Get-Disk / Get-PhysicalDisk of the WINRBD disk: size, logical and physical sector size, partition style
#   disk.ps1 format [-Letter R] [-Unit 4096] [-SizeMB 0]   online, clear read-only, GPT, one primary partition (all the disk, or SizeMB), NTFS quick, drive letter,
#                                     then fsutil fsinfo sectorinfo / ntfsinfo and the partition offset (alignment)
#   disk.ps1 chkdsk -Letter R         chkdsk R: (read only) and its exit code; chkdsk R: /f with -Fix
#   disk.ps1 online                   set the disk online and writable (SAN policy leaves a new disk offline)
param(
    [Parameter(Mandatory, Position = 0)][ValidateSet('info', 'format', 'chkdsk', 'online')][string]$Mode,
    [string]$Letter = 'R', [int]$Unit = 0, [int]$SizeMB = 0, [switch]$Fix
)
$ErrorActionPreference = 'Continue'
function Say($step, $s) { "P3B-LAB $step INFO $s" }
function Winrbd { Get-Disk | Where-Object { $_.FriendlyName -like 'WINRBD*' -or $_.Model -like 'WINRBD*' -or $_.Manufacturer -like 'WINRBD*' } | Select-Object -First 1 }
$d = Winrbd
if (-not $d) { "P3B-LAB $Mode FAIL no WINRBD disk"; exit 1 }
switch ($Mode) {
    'info' {
        Say info ("disk {0} '{1}' size {2} bytes, logical sector {3}, physical sector {4}, partition style {5}, offline={6}, readonly={7}, bus {8}, serial {9}" -f `
            $d.Number, $d.FriendlyName, $d.Size, $d.LogicalSectorSize, $d.PhysicalSectorSize, $d.PartitionStyle, $d.IsOffline, $d.IsReadOnly, $d.BusType, $d.SerialNumber)
        $p = Get-PhysicalDisk | Where-Object { $_.DeviceId -eq $d.Number }
        if ($p) { Say info ("physical: media {0}, logical {1}, physical {2}, spindle {3}, health {4}" -f $p.MediaType, $p.LogicalSectorSize, $p.PhysicalSectorSize, $p.SpindleSpeed, $p.HealthStatus) }
        Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue | ForEach-Object { Say info ("partition {0} offset {1} (x{2} sector) size {3} letter {4}" -f $_.PartitionNumber, $_.Offset, ($_.Offset % [int]$d.LogicalSectorSize -eq 0), $_.Size, $_.DriveLetter) }
        'P3B-LAB info PASS'
    }
    'online' {
        if ($d.IsOffline) { Set-Disk -Number $d.Number -IsOffline $false }
        if ($d.IsReadOnly) { Set-Disk -Number $d.Number -IsReadOnly $false }
        $d = Winrbd; "P3B-LAB online PASS offline=$($d.IsOffline) readonly=$($d.IsReadOnly)"
    }
    'format' {
        if ($d.IsOffline) { Set-Disk -Number $d.Number -IsOffline $false }
        if ($d.IsReadOnly) { Set-Disk -Number $d.Number -IsReadOnly $false }
        if ($d.PartitionStyle -ne 'RAW') { Clear-Disk -Number $d.Number -RemoveData -RemoveOEM -Confirm:$false }
        Initialize-Disk -Number $d.Number -PartitionStyle GPT
        $args2 = @{ DiskNumber = $d.Number; DriveLetter = $Letter }
        if ($SizeMB -gt 0) { $args2.Size = [uint64]$SizeMB * 1MB } else { $args2.UseMaximumSize = $true }
        $part = New-Partition @args2
        $fa = @{ DriveLetter = $Letter; FileSystem = 'NTFS'; NewFileSystemLabel = 'p3b'; Confirm = $false; Force = $true }
        if ($Unit -gt 0) { $fa.AllocationUnitSize = $Unit }
        Format-Volume @fa | Out-Null
        Say format ("partition offset {0} (multiple of 1 MiB: {1}), size {2}" -f $part.Offset, ($part.Offset % 1MB -eq 0), $part.Size)
        fsutil fsinfo sectorinfo "${Letter}:" | ForEach-Object { Say sectorinfo $_ }
        fsutil fsinfo ntfsinfo "${Letter}:" | Select-String 'Bytes Per Sector|Bytes Per Physical Sector|Bytes Per Cluster|Bytes Per FileRecord' | ForEach-Object { Say ntfsinfo $_.Line.Trim() }
        'P3B-LAB format PASS'
    }
    'chkdsk' {
        $a = @("${Letter}:"); if ($Fix) { $a += '/f' }
        $out = chkdsk @a 2>&1 | Out-String
        $rc = $LASTEXITCODE
        ($out -split "`r?`n" | Where-Object { $_ -match 'found no problems|errors|corrupt|Windows has' } | Select-Object -First 6) | ForEach-Object { Say chkdsk $_.Trim() }
        if ($rc -eq 0) { "P3B-LAB chkdsk PASS exit 0" } else { "P3B-LAB chkdsk FAIL exit $rc"; exit 1 }
    }
}
