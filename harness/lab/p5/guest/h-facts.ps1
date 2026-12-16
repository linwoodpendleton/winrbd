# SPDX-License-Identifier: MIT
# h-facts.ps1 - Phase 5 part A step 2: read-only facts of the guest under test that the paging-path and Driver Verifier runs put next to the driver's log: the memory,
# the pagefile (where it is and how much of it is used), the disk the system boots from, the verified drivers, the counters that tell paging I/O.
param([string]$Label = '')
function Say($s) { "P5-LAB facts $Label $s" }
$os = Get-CimInstance Win32_OperatingSystem
Say ("OS {0} {1}, physical {2} MiB, free physical {3} MiB, virtual (commit limit) {4} MiB, free virtual {5} MiB" -f $os.Caption, $os.BuildNumber, [int]($os.TotalVisibleMemorySize / 1024), [int]($os.FreePhysicalMemory / 1024), [int]($os.TotalVirtualMemorySize / 1024), [int]($os.FreeVirtualMemory / 1024))
Get-CimInstance Win32_ComputerSystem | ForEach-Object { Say ("AutomaticManagedPagefile {0}, processors {1}" -f $_.AutomaticManagedPagefile, $_.NumberOfLogicalProcessors) }
Get-CimInstance Win32_PageFileSetting | ForEach-Object { Say ("PageFileSetting {0} initial {1} MiB maximum {2} MiB" -f $_.Name, $_.InitialSize, $_.MaximumSize) }
Get-CimInstance Win32_PageFileUsage | ForEach-Object { Say ("PageFileUsage {0} size {1} MiB, in use {2} MiB, peak {3} MiB" -f $_.Name, $_.AllocatedBaseSize, $_.CurrentUsage, $_.PeakUsage) }
Get-Disk | ForEach-Object { Say ("Disk {0} '{1}' {2} bytes, boot {3}, system {4}, bus {5}" -f $_.Number, $_.FriendlyName, $_.Size, $_.IsBoot, $_.IsSystem, $_.BusType) }
Get-Volume -DriveLetter C | ForEach-Object { Say ("C: {0} bytes, free {1} bytes" -f $_.Size, $_.SizeRemaining) }
$mm = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
Say ("registry: PagingFiles {0}; VerifyDriverLevel {1}; VerifyDrivers {2}" -f ($mm.PagingFiles -join ' | '), $mm.VerifyDriverLevel, $mm.VerifyDrivers)
$v = & verifier.exe /querysettings 2>&1 | Out-String
foreach ($l in ($v -split "`r?`n" | Where-Object { $_.Trim() })) { Say "verifier /querysettings: $l" }
$q = & verifier.exe /query 2>&1 | Out-String
foreach ($l in ($q -split "`r?`n" | Where-Object { $_.Trim() })) { Say "verifier /query: $l" }
$d = Get-CimInstance Win32_SystemDriver -Filter "Name='winrbd'"
if ($d) { Say ("driver winrbd: state {0}, start mode {1}, path {2}" -f $d.State, $d.StartMode, $d.PathName) }
Say ("uptime {0:N0} s" -f ((Get-Date) - $os.LastBootUpTime).TotalSeconds)
foreach ($c in '\Memory\Pages Input/sec', '\Memory\Pages Output/sec', '\Memory\Page Reads/sec', '\Memory\Page Writes/sec', '\Paging File(_Total)\% Usage', '\Paging File(_Total)\% Usage Peak') {
    try { $s = (Get-Counter $c -ErrorAction Stop).CounterSamples[0]; Say ("counter {0} = {1:N2}" -f $c, $s.CookedValue) } catch { Say "counter $c unavailable" }
}
