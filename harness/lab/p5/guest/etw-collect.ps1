# SPDX-License-Identifier: MIT
# etw-collect.ps1 - Phase 5 part A (design 30.4): what the AutoLogger session of etw-inject.ps1 recorded in THIS boot, as one text line per event with a time that can be put next to
# the driver's own log. Read-only apart from stopping the session (which flushes it). "P4-LAB etw ..." lines:
#   ev <seconds from the first event> <wall clock hh:mm:ss.fff> <provider-short> <id> L<level> | <first 140 chars of the message>
# The wall clock is what the analysis puts next to collect.ps1's "kernel-general 12 (OS started)" line to get seconds since the kernel started, the clock of the driver's log.
param([string]$Etl = 'C:\lab\p5\boot.etl', [string]$Name = 'P5Boot', [int]$MaxEvents = 9000)
$ErrorActionPreference = 'Continue'
function Say($s) { "P4-LAB etw $s" }
(logman stop $Name -ets 2>&1) | ForEach-Object { Say "logman stop: $_" }
Start-Sleep 2
if (-not (Test-Path $Etl)) { Say "no $Etl"; Get-ChildItem C:\lab\p5, C:\Windows\System32\LogFiles\WMI -ErrorAction SilentlyContinue | ForEach-Object { Say "file $($_.FullName) $($_.Length)" }; exit 1 }
Say ("file {0} {1} bytes" -f $Etl, (Get-Item $Etl).Length)
$ev = @(Get-WinEvent -Path $Etl -Oldest -MaxEvents $MaxEvents -ErrorAction SilentlyContinue)   # the first MaxEvents events: a trace of a whole boot is read in minutes, a 200 MB one is not
Say ("events read: {0} (limit {3}), first {1:HH:mm:ss.fff}, last {2:HH:mm:ss.fff}" -f $ev.Count, $ev[0].TimeCreated, $ev[-1].TimeCreated, $MaxEvents)
$prov = $ev | Group-Object ProviderName | ForEach-Object { "{0}={1}" -f $_.Name, $_.Count }
Say ("providers: " + ($prov -join '; '))
# times are seconds from the FIRST event of the trace (the session starts about 1.2 s after the boot started; the analysis puts the driver's log next to them with the first
# winrbd connect that TCPIP traced: the driver's "connect 1 finished" line and the first TCPIP 1021 event are the same instant)
$t0 = $ev[0].TimeCreated
foreach ($e in $ev) {
    $m = ($e.Message -replace '\s+', ' ')
    if ($m.Length -gt 140) { $m = $m.Substring(0, 140) }
    Say ("ev {0,9:N3} {1:HH:mm:ss.fff} {2} {3} L{4} | {5}" -f (($e.TimeCreated - $t0).TotalSeconds), $e.TimeCreated, ($e.ProviderName -replace 'Microsoft-Windows-', ''), $e.Id, $e.Level, $m)
}
# the trace of this boot is read: delete it, so that the next boot's session starts a clean file (a second cold boot of the same image)
Remove-Item $Etl -Force -ErrorAction SilentlyContinue
