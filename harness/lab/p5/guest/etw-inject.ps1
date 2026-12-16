# SPDX-License-Identifier: MIT
# etw-inject.ps1 - Phase 5 part A (design 30.4): put an ETW AutoLogger session into the OFFLINE image (a second disk of this throwaway guest), so that the boot of
# the image records the events of the network stack and of the PnP manager with their own time stamps. The providers are enabled by the AutoLogger at its start
# early in the boot; the buffers are written to the file once the system volume is there (a session that starts before the disk exists keeps its buffers in memory).
#   etw-inject.ps1 [-Name P5Boot] [-File C:\lab\p5\boot.etl] [-TargetDisk 1] [-Remove]
# Providers (GUIDs read from `logman query providers` of THIS guest and printed): Microsoft-Windows-TCPIP, Microsoft-Windows-NDIS, Microsoft-Windows-Kernel-PnP,
# Microsoft-Windows-NetworkProfile. NDIS, the PnP manager and the network profile: level 5, all keywords. TCPIP: level -NetLevel and only the keyword bits -NetKeywords (default 0xA030:
# 0x10 interface / address state, 0x20 neighbour, 0x2000 and 0x8000 address / route state): with level 5 and ALL keywords the first try wrote 1.4 million events in 179 s and filled the
# 200 MB of MaxFileSize (design 30.4), most of them the data path of the system disk's own TCP connections. Clock: the performance counter (ClockType 1).
# Prints "P4-LAB etw-inject INFO|PASS|FAIL text". Run only in the throwaway guest, elevated.
param([string]$Name = 'P5Boot', [string]$File = 'C:\lab\p5\boot.etl', [int]$TargetDisk = 1, [switch]$Remove, [int]$NetLevel = 5, [long]$NetKeywords = 0xA030)
$ErrorActionPreference = 'Stop'
function Say($s) { "P4-LAB etw-inject INFO $s" }
function Reg { $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; try { & reg.exe @args 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $old } }
try {
    $names = 'Microsoft-Windows-TCPIP', 'Microsoft-Windows-NDIS', 'Microsoft-Windows-Kernel-PnP', 'Microsoft-Windows-NetworkProfile'
    $guids = @{}
    $q = (logman query providers) -join "`n"
    foreach ($n in $names) {
        $m = [regex]::Match($q, '(?m)^' + [regex]::Escape($n) + '\s+\{([0-9A-Fa-f-]{36})\}')
        if (-not $m.Success) { throw "no provider $n in this guest" }
        $guids[$n] = '{' + $m.Groups[1].Value.ToUpper() + '}'
        Say ("provider {0} {1}" -f $n, $guids[$n])
    }
    if (Test-Path 'T:\') { mountvol T: /D }
    if ((Get-Disk -Number $TargetDisk).IsOffline) { Set-Disk -Number $TargetDisk -IsOffline $false }
    $os = Get-Partition -DiskNumber $TargetDisk | Where-Object { $_.Type -eq 'Basic' } | Sort-Object Size -Descending | Select-Object -First 1
    Set-Partition -DiskNumber $TargetDisk -PartitionNumber $os.PartitionNumber -NewDriveLetter T
    $o = Reg load HKLM\P4SYS T:\Windows\System32\config\SYSTEM; if ($LASTEXITCODE -ne 0) { throw "reg load: $o" }
    $base = "P4SYS\ControlSet001\Control\WMI\Autologger\$Name"
    $root = [Microsoft.Win32.Registry]::LocalMachine
    if ($Remove) {
        Reg delete "HKLM\$base" /f | Out-Null; Say "removed $Name"
    } else {
        New-Item -Force -ItemType Directory (Join-Path 'T:\' (Split-Path -NoQualifier (Split-Path $File))) | Out-Null
        $k = $root.CreateSubKey($base)
        $k.SetValue('Start', 1, 'DWord'); $k.SetValue('Guid', '{5A7F5A11-5A00-4A00-9000-0000000A5A01}', 'String')
        $k.SetValue('FileName', $File, 'String'); $k.SetValue('ClockType', 1, 'DWord')
        $k.SetValue('BufferSize', 256, 'DWord'); $k.SetValue('MinimumBuffers', 32, 'DWord'); $k.SetValue('MaximumBuffers', 128, 'DWord')
        $k.SetValue('MaxFileSize', 60, 'DWord'); $k.SetValue('FlushTimer', 2, 'DWord')
        $k.Close()
        foreach ($n in $names) {
            $pk = $root.CreateSubKey("$base\$($guids[$n])")
            $lvl = if ($n -eq 'Microsoft-Windows-TCPIP') { $NetLevel } else { 5 }
            $pk.SetValue('Enabled', 1, 'DWord'); $pk.SetValue('EnableLevel', $lvl, 'DWord'); $kw = if ($n -eq 'Microsoft-Windows-TCPIP') { $NetKeywords } else { [long]0x7FFFFFFFFFFFFFFF }
            $pk.SetValue('MatchAnyKeyword', $kw, 'QWord')
            $pk.Close()
        }
        Say ("autologger {0}: {1} providers, file {2}" -f $Name, $names.Count, $File)
    }
    $done = $false
    for ($i = 0; $i -lt 15 -and -not $done; $i++) { [gc]::Collect(); [gc]::WaitForPendingFinalizers(); $o = Reg unload HKLM\P4SYS; if ($LASTEXITCODE -eq 0) { $done = $true } else { Start-Sleep 1 } }
    if (-not $done) { throw "reg unload: $o" }
    Write-VolumeCache -DriveLetter T -ErrorAction SilentlyContinue
    mountvol T: /D; Set-Disk -Number $TargetDisk -IsOffline $true
    "P4-LAB etw-inject PASS"
} catch { "P4-LAB etw-inject FAIL $($_.Exception.Message)"; try { [gc]::Collect(); Reg unload HKLM\P4SYS | Out-Null } catch {}; exit 1 }
