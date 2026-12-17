# SPDX-License-Identifier: MIT
# s-etw-read.ps1 - Phase 5 part C (design 31.1): read the trace file of s-etw-start.ps1 from the scratch disk of a guest that was stopped (it is the SECOND disk of the throwaway tool guest) and print one
# line per event with the UTC time of the day in milliseconds (the clock of the driver's "diag" lines), the provider, the id and the first characters of the message. Read-only.
#   s-etw-read.ps1 [-Serial P5SCRATCH] [-Tail 400] [-MaxEvents 400000]
# Prints "P5-LAB s-etw-read ev <utc ms of day> <hh:mm:ss.fff> <provider> <id> L<level> | <message>".
param([string]$Serial = 'P5SCRATCH', [string]$Name = 'shut.etl', [int]$MaxEvents = 400000, [string]$Out = 'C:\lab\p5\shut-events.txt')
$ErrorActionPreference = 'Continue'
function Say($s) { "P5-LAB s-etw-read $s" }
$d = @(Get-Disk | Where-Object { $_.SerialNumber -like "*$Serial*" -or $_.Number -ne 0 } | Where-Object { $_.Number -ne 0 })
if ($d.Count -lt 1) { Say 'no second disk'; exit 1 }
$n = $d[0].Number
if ($d[0].IsOffline) { Set-Disk -Number $n -IsOffline $false }
if ($d[0].IsReadOnly) { Set-Disk -Number $n -IsReadOnly $false }
$p = Get-Partition -DiskNumber $n | Where-Object { $_.Type -eq 'IFS' -or $_.Type -eq 'Basic' } | Select-Object -First 1
if (-not $p.DriveLetter) { Set-Partition -DiskNumber $n -PartitionNumber $p.PartitionNumber -NewDriveLetter R }
$letter = (Get-Partition -DiskNumber $n -PartitionNumber $p.PartitionNumber).DriveLetter
$etl = "${letter}:\$Name"
if (-not (Test-Path $etl)) { Say "no $etl"; Get-ChildItem "${letter}:\" -ErrorAction SilentlyContinue | ForEach-Object { Say "file $($_.FullName) $($_.Length)" }; exit 1 }
Say ("file {0} {1} bytes" -f $etl, (Get-Item $etl).Length)
Copy-Item $etl C:\lab\p5\shut-copy.etl -Force
$ev = @(Get-WinEvent -Path C:\lab\p5\shut-copy.etl -Oldest -MaxEvents $MaxEvents -ErrorAction SilentlyContinue)
Say ("events read: {0}, first {1:o}, last {2:o}" -f $ev.Count, $ev[0].TimeCreated.ToUniversalTime(), $ev[-1].TimeCreated.ToUniversalTime())
$lines = foreach ($e in $ev) {
    $u = $e.TimeCreated.ToUniversalTime()
    $ms = [int64]$u.TimeOfDay.TotalMilliseconds
    $m = ($e.Message -replace '\s+', ' ')
    if ($m.Length -gt 200) { $m = $m.Substring(0, 200) }
    "P5-LAB s-etw-read ev {0} {1:HH:mm:ss.fff} {2} {3} L{4} | {5}" -f $ms, $u, ($e.ProviderName -replace 'Microsoft-Windows-', ''), $e.Id, $e.Level, $m
}
$lines | Set-Content -Encoding ASCII $Out
Say "wrote $Out ($($lines.Count) lines)"
