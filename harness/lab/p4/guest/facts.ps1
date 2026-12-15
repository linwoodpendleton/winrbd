# SPDX-License-Identifier: MIT
# facts.ps1 - read-only: what the Windows guest looks like for the Phase 4 questions (disks, ESP, BCD, the start type of the storage and
# network stack, whether the CriticalDeviceDatabase exists, the NIC driver). Prints "P4-LAB facts INFO text" lines.
$ErrorActionPreference = 'Continue'
function Say($s) { "P4-LAB facts INFO $s" }
Say ("os: " + (Get-CimInstance Win32_OperatingSystem | % { "$($_.Caption) $($_.Version) build $($_.BuildNumber)" }))
Get-Disk | % { Say ("disk {0}: {1} bytes, {2}, guid {3}, bus {4}" -f $_.Number, $_.Size, $_.PartitionStyle, $_.Guid, $_.BusType) }
Get-Partition | % { Say ("partition {0}: {1} bytes, type {2}, letter [{3}], guid {4}" -f $_.PartitionNumber, $_.Size, $_.Type, $_.DriveLetter, $_.Guid) }
Say ("CriticalDeviceDatabase key present: " + (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\CriticalDeviceDatabase'))
foreach ($s in 'Tcpip','NDIS','NetIO','Afd','Tdx','Wfp','WFPLWFS','msiscsi','storport','partmgr','disk','volmgr','volume','ksecdd','cng','CLFS','storahci','stornvme','vioscsi','viostor','e1000e','e1i68x64','E1G6032E','netvsc','vmbus','storvsc','mup','fvevol','volsnap') {
    $k = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$s" -ErrorAction SilentlyContinue
    if ($k) { Say ("service {0,-10} Start={1} Type={2} Group={3} ErrorControl={4} Image={5}" -f $s, $k.Start, $k.Type, $k.Group, $k.ErrorControl, $k.ImagePath) } else { Say ("service {0,-10} (no such key)" -f $s) }
}
Get-NetAdapter -Physical -ErrorAction SilentlyContinue | % { Say ("nic {0}: {1}, driver {2} {3}, pnp {4}" -f $_.Name, $_.InterfaceDescription, $_.DriverFileName, $_.DriverVersion, $_.PnPDeviceID) }
Get-CimInstance Win32_SystemDriver | ? { $_.StartMode -eq 'Boot' } | sort Name | % { Say ("boot-start driver {0} ({1})" -f $_.Name, $_.PathName) }
Say ("hiberfil: " + (Test-Path C:\hiberfil.sys -ErrorAction SilentlyContinue)); Say ("pagefile: " + ((Get-CimInstance Win32_PageFileUsage | % { "$($_.Name) alloc $($_.AllocatedBaseSize) MB" }) -join '; '))
Say ("testsigning: " + (bcdedit /enum '{current}' | Select-String 'testsigning'))
bcdedit /enum all 2>&1 | % { Say "bcd: $_" }
