# SPDX-License-Identifier: MIT
# collect.ps1 - read-only: what the booted guest says about winrbd (service, device node, disk, boot log, events). "P4-LAB collect INFO text" lines.
$ErrorActionPreference = 'Continue'
function Say($s) { "P4-LAB collect INFO $s" }
Say ("uptime since boot: {0:N0} s" -f ((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalSeconds)
Say ("boot options: " + ((bcdedit /enum '{current}' | Select-String 'testsigning|bootlog|device|osdevice' | % { $_.Line.Trim() -replace '\s+', ' ' }) -join ' | '))
$k = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\winrbd' -ErrorAction SilentlyContinue
if ($k) { Say ("service winrbd: Start={0} Type={1} Group={2} ErrorControl={3}" -f $k.Start, $k.Type, $k.Group, $k.ErrorControl) } else { Say 'service winrbd: not present' }
Get-CimInstance Win32_SystemDriver -Filter "Name='winrbd'" | % { Say ("driver winrbd: State={0} Started={1} StartMode={2} Status={3}" -f $_.State, $_.Started, $_.StartMode, $_.Status) }
Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'ROOT\SCSIADAPTER*' -or $_.FriendlyName -like '*winrbd*' } | % { Say ("pnp {0}: {1}, status {2}, problem {3}" -f $_.InstanceId, $_.FriendlyName, $_.Status, $_.Problem) }
Get-NetAdapter -Physical -ErrorAction SilentlyContinue | % { Say ("nic {0}: {1}, {2}, driver {3}" -f $_.Name, $_.InterfaceDescription, $_.Status, $_.DriverFileName) }
Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | % { Say ("ip {0}: {1}/{2}, origin {3}, state {4}" -f $_.InterfaceAlias, $_.IPAddress, $_.PrefixLength, $_.PrefixOrigin, $_.AddressState) }
Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue | % { Say ("ipif {0}: dhcp {1}" -f $_.InterfaceAlias, $_.Dhcp) }
Get-Disk | % { Say ("disk {0}: {1}, {2} bytes, bus {3}, boot {4}, system {5}, serial {6}, guid {7}" -f $_.Number, $_.FriendlyName, $_.Size, $_.BusType, $_.IsBoot, $_.IsSystem, $_.SerialNumber, $_.Guid) }
Get-Volume | ? DriveLetter | % { Say ("volume {0}: {1} {2} bytes" -f $_.DriveLetter, $_.FileSystem, $_.Size) }
$bt = 'C:\Windows\ntbtlog.txt'
if (Test-Path $bt) {
    Say ("ntbtlog.txt: {0} lines" -f @(Get-Content $bt).Count)
    Get-Content $bt | Select-String -Pattern 'winrbd|netio|tcpip|ndis|storport|e1i68|afd' | Select-Object -First 30 | % { Say "ntbtlog: $($_.Line)" }
}
Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = (Get-Date).AddMinutes(-30) } -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'winrbd|WINRBD' } | Select-Object -First 15 | % { Say ("event {0} {1}: {2}" -f $_.Id, $_.ProviderName, (($_.Message -split "`n")[0])) }
Get-WinEvent -LogName 'Microsoft-Windows-Kernel-Boot/Operational' -MaxEvents 30 -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'driver|winrbd' } | Select-Object -First 8 | % { Say ("kernel-boot {0}: {1}" -f $_.Id, (($_.Message -split "`n")[0])) }
Say ("CodeIntegrity: " + ((Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 40 -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'winrbd' } | Select-Object -First 4 | % { "$($_.Id) $(($_.Message -split "`n")[0])" }) -join ' | '))
# Phase 4 part B: the ORDER in which the PnP manager started the devices of this boot (design 28.5). Kernel-PnP writes a start event (410) for every device with
# the time of the start, even for the ones of the boot phase (they are logged when the event log service is up). Absolute times with milliseconds, in the
# order of the log, and the time Windows says the system started, so that the driver's own log (ms since boot) can be put next to it.
$boot = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 12 } -MaxEvents 1 -ErrorAction SilentlyContinue
if ($boot) { Say ("kernel-general 12 (OS started) at {0:HH:mm:ss.fff}" -f $boot.TimeCreated) }
$ev = Get-WinEvent -LogName 'Microsoft-Windows-Kernel-PnP/Configuration' -ErrorAction SilentlyContinue | Where-Object { $_.Id -in 400, 410, 411, 420 } | Sort-Object TimeCreated
$n = 0
foreach ($e in $ev) {
    $inst = $e.Properties[0].Value
    if ($inst -match 'ROOT\\SCSIADAPTER|PCI\\VEN_8086|PCI\\VEN_1AF4|SCSI\\|ROOT\\ACPI_HAL|ACPI\\PNP0A|STORAGE\\|ROOT\\SYSTEM|ROOT\\NET|DISK\\|ROOT\\NDIS|SWD\\') {
        Say ("pnp-order {0:HH:mm:ss.fff} id {1} {2}" -f $e.TimeCreated, $e.Id, $inst); $n++
    }
}
Say ("pnp-order: {0} of {1} events listed" -f $n, @($ev).Count)
Get-WinEvent -LogName 'Microsoft-Windows-Kernel-PnP/Configuration' -ErrorAction SilentlyContinue | Where-Object { $_.Id -in 411, 420 } | Select-Object -First 6 | ForEach-Object { Say ("pnp-fail {0:HH:mm:ss.fff} id {1}: {2}" -f $_.TimeCreated, $_.Id, (($_.Message -split "`n")[0])) }
if (Test-Path $bt) { Say ("ntbtlog full: " + ((Get-Content $bt | Select-String -Pattern 'BOOTLOG_LOADED' | ForEach-Object { ($_.Line -split '\\')[-1] }) -join ' ')) }
