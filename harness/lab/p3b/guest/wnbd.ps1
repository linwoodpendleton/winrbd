# SPDX-License-Identifier: MIT
# wnbd.ps1 - the Ceph client for Windows (rbd-wnbd, WNBD) in the guest, for E7: map one image as a disk, unmap it, or only read the cluster (interop).
#   wnbd.ps1 map   -Monitors M -User U -Image I -KeyFile K [-Pool winrbd]   writes a ceph.conf, maps the image (not persistent), prints the disk number
#   wnbd.ps1 unmap -Image I                                                  unmaps it (soft disconnect first), deletes the conf
# The mapping is made by the client's own service (`rbd-wnbd map`). The key file is overwritten and deleted at once after the map. Prints "P3B-LAB wnbd INFO|PASS|FAIL ..." lines.
param(
    [Parameter(Mandatory, Position = 0)][ValidateSet('map', 'unmap')][string]$Mode,
    [string]$Monitors, [string]$User, [string]$Image, [string]$KeyFile, [string]$Pool = 'winrbd',
    [string]$Bin = 'C:\Program Files\Ceph\bin', [string]$Dir = 'C:\lab\p3b'
)
$ErrorActionPreference = 'Continue'
$conf = 'C:\ProgramData\ceph\ceph.conf'          # where the Ceph client for Windows (and its service) looks: --conf is not honoured by `map`
function Say($s) { "P3B-LAB wnbd INFO $s" }
function WnbdDisks { @(Get-Disk | Where-Object { $_.FriendlyName -like 'WNBD*' -or $_.Manufacturer -like 'WNBD*' -or $_.Model -like 'WNBD*' }) }
if ($Mode -eq 'map') {
    try {
        # the key file goes into the conf with forward slashes: the Ceph config parser takes a backslash for an escape
        $kf = $KeyFile -replace '\\', '/'
        New-Item -ItemType Directory -Force -Path (Split-Path $conf) | Out-Null
        Set-Content -Path $conf -Value "[global]`nmon_host = $Monitors`nkeyring = $kf`nlog_to_stderr = true`n" -Encoding ascii
        $before = (WnbdDisks | ForEach-Object { $_.Number })
        $o = & "$Bin\rbd-wnbd.exe" map "$Pool/$Image" --id $User --non-persistent 2>&1 | Out-String
        Say ("rbd-wnbd map exit {0}: {1}" -f $LASTEXITCODE, (($o -split "`r?`n" | Where-Object { $_ } | Select-Object -First 6) -join ' | '))
        $new = $null
        for ($i = 0; $i -lt 60 -and -not $new; $i++) { $new = WnbdDisks | Where-Object { $before -notcontains $_.Number } | Select-Object -First 1; if (-not $new) { Start-Sleep 1 } }
        if (-not $new) { 'P3B-LAB wnbd FAIL no WNBD disk appeared'; exit 1 }
        Say ("disk {0} '{1}' size {2} logical {3} physical {4} bus {5} offline={6}" -f $new.Number, $new.FriendlyName, $new.Size, $new.LogicalSectorSize, $new.PhysicalSectorSize, $new.BusType, $new.IsOffline)
        if ($new.IsOffline) { Set-Disk -Number $new.Number -IsOffline $false }
        if ($new.IsReadOnly) { Set-Disk -Number $new.Number -IsReadOnly $false }
        "P3B-LAB wnbd PASS disk=$($new.Number)"
    } finally {
        if (Test-Path $KeyFile) { $n = (Get-Item $KeyFile).Length; [IO.File]::WriteAllBytes($KeyFile, (New-Object byte[] $n)); Remove-Item $KeyFile -Force }
    }
} else {
    $o = & "$Bin\rbd-wnbd.exe" unmap "$Pool/$Image" 2>&1 | Out-String
    Say ("rbd-wnbd unmap exit {0}: {1}" -f $LASTEXITCODE, (($o -split "`r?`n" | Where-Object { $_ } | Select-Object -First 4) -join ' | '))
    Remove-Item $conf -Force -ErrorAction SilentlyContinue
    "P3B-LAB wnbd PASS unmapped"
}
