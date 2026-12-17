# SPDX-License-Identifier: MIT
# s-etw-start.ps1 - Phase 5 part C (design 31.1): an ETW session whose file is on a LOCAL scratch disk (QEMU AHCI disk with the serial P5SCRATCH, m2-run.sh --scratch), so that the
# trace goes on being written when the network system disk is gone: the shutdown of a network system disk is what it records. The disk is initialised and formatted here (MBR, one
# NTFS volume, letter E:). Providers (GUIDs read from `logman query providers` of THIS guest): Kernel-Power, Kernel-PnP, NDIS and TCPIP (interface state only: keyword bit 0x10); NDIS and TCPIP at level 4, the others at 5. (A first try with StorPort and Kernel-IO as well wrote 780 MB in one shutdown and could not be decoded in reasonable time.) The session flushes every second.
#   s-etw-start.ps1 [-Name P5Shut] [-File E:\shut.etl] [-Serial P5SCRATCH]
# Prints "P5-LAB s-etw INFO|PASS|FAIL text". Run only in the throwaway guest, elevated.
param([string]$Name = 'P5Shut', [string]$File = 'E:\shut.etl', [string]$Serial = 'P5SCRATCH')
$ErrorActionPreference = 'Stop'
function Say($s) { "P5-LAB s-etw $s" }
try {
    $d = @(Get-Disk | Where-Object { $_.SerialNumber -like "*$Serial*" })
    if ($d.Count -ne 1) { throw "no single disk with the serial $Serial (found $($d.Count))" }
    $n = $d[0].Number
    if ($d[0].IsOffline) { Set-Disk -Number $n -IsOffline $false }
    if ($d[0].IsReadOnly) { Set-Disk -Number $n -IsReadOnly $false }
    if ($d[0].PartitionStyle -eq 'RAW') { Initialize-Disk -Number $n -PartitionStyle MBR }
    $letter = $File.Substring(0, 1)
    New-Partition -DiskNumber $n -UseMaximumSize -DriveLetter $letter | Out-Null
    Format-Volume -DriveLetter $letter -FileSystem NTFS -NewFileSystemLabel P5SCR -Confirm:$false | Out-Null
    Say "scratch disk $n is ${letter}:"
    $q = (logman query providers) -join "`n"
    $first = $true
    foreach ($p in @('Microsoft-Windows-Kernel-Power', 'Microsoft-Windows-Kernel-PnP', 'Microsoft-Windows-NDIS', 'Microsoft-Windows-TCPIP')) {
        $m = [regex]::Match($q, '(?m)^' + [regex]::Escape($p) + '\s+\{([0-9A-Fa-f-]{36})\}')
        if (-not $m.Success) { Say "no provider $p in this guest (left out)"; continue }
        $kw = if ($p -eq 'Microsoft-Windows-TCPIP') { '0x10' } else { '0x7FFFFFFFFFFFFFFF' }
        $lv = if ($p -in 'Microsoft-Windows-NDIS', 'Microsoft-Windows-TCPIP') { '4' } else { '5' }
        $g = "{$($m.Groups[1].Value)}"
        # logman takes one -p per command: the session is made with the first provider and the others are added with `update`
        if ($first) { $o = & logman create trace $Name -ets -o $File -ft 1 -bs 512 -nb 16 128 -ct perf -p $g $kw $lv 2>&1 }
        else { $o = & logman update trace $Name -ets -p $g $kw $lv 2>&1 }
        $o | ForEach-Object { Say "logman: $_" }
        if ($LASTEXITCODE -ne 0) { throw "logman failed for $p" }
        $first = $false
        Say "provider $p $g keywords $kw level $lv"
    }
    Say ("started at {0:o}" -f [DateTime]::UtcNow)
    "P5-LAB s-etw PASS"
} catch { "P5-LAB s-etw FAIL $($_.Exception.Message)"; exit 1 }
