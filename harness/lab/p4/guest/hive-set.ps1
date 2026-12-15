# SPDX-License-Identifier: MIT
# hive-set.ps1 - set one DWORD value in the offline SYSTEM hive of the target disk (a second disk of this throwaway guest), for the bisecting of a boot
# problem: the volume is brought online, the hive loaded, the value written, the hive unloaded (checked), the disk taken offline again.
#   hive-set.ps1 -Key Services\winrbd -Name Start -Value 3 [-TargetDisk 1]
param([Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][int]$Value, [int]$TargetDisk = 1)
$ErrorActionPreference = 'Stop'
function Say($s) { "P4-LAB hive-set INFO $s" }
function Reg { $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; try { & reg.exe @args 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $old } }
try {
    foreach ($l in 'T') { if (Test-Path "${l}:\") { mountvol "${l}:" /D } }
    if ((Get-Disk -Number $TargetDisk).IsOffline) { Set-Disk -Number $TargetDisk -IsOffline $false }
    $os = Get-Partition -DiskNumber $TargetDisk | Where-Object { $_.Type -eq 'Basic' } | Sort-Object Size -Descending | Select-Object -First 1
    Set-Partition -DiskNumber $TargetDisk -PartitionNumber $os.PartitionNumber -NewDriveLetter T
    $o = Reg load HKLM\P4SYS T:\Windows\System32\config\SYSTEM; if ($LASTEXITCODE -ne 0) { throw "reg load: $o" }
    $k = "HKLM:\P4SYS\ControlSet001\$Key"
    Say ("before: {0} {1} = {2}" -f $Key, $Name, (Get-ItemProperty $k).$Name)
    Set-ItemProperty $k $Name $Value -Type DWord
    Say ("after:  {0} {1} = {2}" -f $Key, $Name, (Get-ItemProperty $k).$Name)
    $done = $false
    for ($i = 0; $i -lt 15 -and -not $done; $i++) { [gc]::Collect(); [gc]::WaitForPendingFinalizers(); $o = Reg unload HKLM\P4SYS; if ($LASTEXITCODE -eq 0) { $done = $true } else { Start-Sleep 1 } }
    if (-not $done) { throw "reg unload: $o" }
    Write-VolumeCache -DriveLetter T -ErrorAction SilentlyContinue
    mountvol T: /D; Set-Disk -Number $TargetDisk -IsOffline $true
    "P4-LAB hive-set PASS"
} catch { "P4-LAB hive-set FAIL $($_.Exception.Message)"; exit 1 }
