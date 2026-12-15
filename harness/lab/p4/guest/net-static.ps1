# SPDX-License-Identifier: MIT
# net-static.ps1 - give a NIC of the offline image a STATIC IPv4 address in the offline SYSTEM hive (Tcpip\Parameters\Interfaces\{guid}: EnableDHCP 0, IPAddress,
# SubnetMask), so that tcpip.sys can configure the interface without the user-mode DHCP client. The NIC is the one with the given MAC in THIS guest (the tool
# guest has the same NICs as the image's base: the interface GUID is the same on both).
#   net-static.ps1 -Mac 52-54-00-77-12-97 -Address 10.77.0.97 [-Mask 255.255.255.0] [-TargetDisk 1]
param([Parameter(Mandatory)][string]$Mac, [Parameter(Mandatory)][string]$Address, [string]$Mask = '255.255.255.0', [int]$TargetDisk = 1)
$ErrorActionPreference = 'Stop'
function Say($s) { "P4-LAB net-static INFO $s" }
function Reg { $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; try { & reg.exe @args 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $old } }
try {
    $nic = Get-NetAdapter -Physical | Where-Object { $_.MacAddress -eq $Mac } | Select-Object -First 1
    if (-not $nic) { throw "no NIC with MAC $Mac in this guest" }
    $guid = $nic.InterfaceGuid
    Say "NIC $($nic.Name) $Mac interface guid $guid"
    if (Test-Path 'T:\') { mountvol T: /D }
    if ((Get-Disk -Number $TargetDisk).IsOffline) { Set-Disk -Number $TargetDisk -IsOffline $false }
    $os = Get-Partition -DiskNumber $TargetDisk | Where-Object { $_.Type -eq 'Basic' } | Sort-Object Size -Descending | Select-Object -First 1
    Set-Partition -DiskNumber $TargetDisk -PartitionNumber $os.PartitionNumber -NewDriveLetter T
    $o = Reg load HKLM\P4SYS T:\Windows\System32\config\SYSTEM; if ($LASTEXITCODE -ne 0) { throw "reg load: $o" }
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("P4SYS\ControlSet001\Services\Tcpip\Parameters\Interfaces\$guid", $true)
    if ($null -eq $k) { throw "the offline image has no Tcpip interface key $guid" }
    Say ("before: EnableDHCP={0} IPAddress={1}" -f $k.GetValue('EnableDHCP'), ($k.GetValue('IPAddress') -join ','))
    $k.SetValue('EnableDHCP', 0, 'DWord')
    $k.SetValue('IPAddress', [string[]]@($Address), 'MultiString')
    $k.SetValue('SubnetMask', [string[]]@($Mask), 'MultiString')
    Say ("after:  EnableDHCP={0} IPAddress={1} SubnetMask={2}" -f $k.GetValue('EnableDHCP'), ($k.GetValue('IPAddress') -join ','), ($k.GetValue('SubnetMask') -join ','))
    $k.Close()
    $done = $false
    for ($i = 0; $i -lt 15 -and -not $done; $i++) { [gc]::Collect(); [gc]::WaitForPendingFinalizers(); $o = Reg unload HKLM\P4SYS; if ($LASTEXITCODE -eq 0) { $done = $true } else { Start-Sleep 1 } }
    if (-not $done) { throw "reg unload: $o" }
    Write-VolumeCache -DriveLetter T -ErrorAction SilentlyContinue
    mountvol T: /D; Set-Disk -Number $TargetDisk -IsOffline $true
    "P4-LAB net-static PASS"
} catch { "P4-LAB net-static FAIL $($_.Exception.Message)"; exit 1 }
