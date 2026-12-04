# SPDX-License-Identifier: MIT
# facts.ps1 - what the guest looks like before a part B run: build, test signing, network, tools, free space. Read only.
$ErrorActionPreference = 'Continue'
$v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"os        build $($v.CurrentBuild).$($v.UBR) edition $($v.EditionID) display $($v.DisplayVersion)"
$bcd = (bcdedit /enum '{current}') -join "`n"
"bcd       " + (($bcd -split "`n" | Select-String 'testsigning|nointegritychecks|debug') -join ' | ')
"secboot   " + $(try { Confirm-SecureBootUEFI } catch { 'off or not UEFI-capable: ' + $_.Exception.Message })
Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { "ipv4      $($_.IPAddress)/$($_.PrefixLength) on $($_.InterfaceAlias)" }
$r = Test-NetConnection '10.77.0.10' -Port 3300 -WarningAction SilentlyContinue
"tcp       10.77.0.10:3300 reachable=$($r.TcpTestSucceeded) source=$($r.SourceAddress.IPAddress)"
"pnputil   add-device " + $(if ((pnputil /? 2>&1 | Out-String) -match '/add-device') { 'available' } else { 'NOT available' })
$rb = 'C:\Program Files\Ceph\bin\rbd.exe'
if (Test-Path $rb) { "ceph      " + ((& $rb --version 2>&1 | Out-String).Trim()) }
foreach ($s in 'sshd', 'ceph-rbd', 'winrbd', 'wnbd') {
    $x = Get-Service $s -ErrorAction SilentlyContinue
    "service   $s " + $(if ($x) { $x.Status } else { 'not installed' })
}
foreach ($f in 'C:\tools\diskspd\amd64\diskspd.exe', 'C:\Program Files\Ceph\bin\rbd-wnbd.exe', 'C:\Program Files\Ceph\bin\rbd.exe', 'C:\Windows\System32\verifier.exe') {
    "file      $f " + $(if (Test-Path $f) { (Get-Item $f).VersionInfo.FileVersion } else { 'MISSING' })
}
"disk      C: free $([math]::Round((Get-PSDrive C).Free / 1GB, 1)) GiB"
"memory    $([math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)) GiB, $((Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors) logical CPUs"
"crash     CrashDumpEnabled=" + (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl').CrashDumpEnabled
"time      " + (Get-Date -Format o)
