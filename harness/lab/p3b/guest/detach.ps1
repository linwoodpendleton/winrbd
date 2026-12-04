# SPDX-License-Identifier: MIT
# detach.ps1 - take the data disk offline and remove the adapter (devcon remove root\winrbd): the driver closes its connections (the polite
# close of design 5.6 when it works), the disk goes. -Uninstall also deletes the driver package and the service.
param([string]$Tools = 'C:\lab\p3b\bin', [switch]$Uninstall)
$ErrorActionPreference = 'Continue'
$t0 = Get-Date
& "$Tools\devcon.exe" remove 'root\winrbd' 2>&1 | ForEach-Object { "P3B-LAB detach INFO devcon: $_" }
$gone = $false
for ($i = 0; $i -lt 60; $i++) { if (-not (Get-Disk | Where-Object { $_.FriendlyName -like 'WINRBD*' -or $_.Model -like 'WINRBD*' })) { $gone = $true; break }; Start-Sleep 1 }
"P3B-LAB detach INFO took {0:N1} s, disk gone={1}" -f ((Get-Date) - $t0).TotalSeconds, $gone
if ($Uninstall) {
    foreach ($l in (pnputil /enum-drivers | Out-String) -split "`r?`n`r?`n") {
        if ($l -match 'winrbd\.inf' -and $l -match '(oem\d+\.inf)') { pnputil /delete-driver $Matches[1] /uninstall /force 2>&1 | ForEach-Object { "P3B-LAB detach INFO pnputil: $_" } }
    }
}
if ($gone) { 'P3B-LAB detach PASS' } else { 'P3B-LAB detach FAIL the disk is still there after 60 s'; exit 1 }
