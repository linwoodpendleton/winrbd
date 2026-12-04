# SPDX-License-Identifier: MIT
# interop.ps1 - can the Ceph client for Windows installed in the guest (rbd.exe / rbd-wnbd.exe) talk to the lab cluster at all?
# Read only: `rbd ls` and `rbd info` of one image with a throwaway user's own key. It maps nothing. The ceph.conf and the keyring are made
# in a temporary directory and overwritten and deleted at the end. (E7 asks for this before any comparison with rbd-wnbd.)
param(
    [Parameter(Mandatory)][string]$Monitors, [Parameter(Mandatory)][string]$User, [Parameter(Mandatory)][string]$Image,
    [Parameter(Mandatory)][string]$KeyFile,                           # a keyring file in the guest; deleted at the end
    [string]$Pool = 'winrbd', [string]$Bin = 'C:\Program Files\Ceph\bin'
)
$ErrorActionPreference = 'Continue'
$d = Join-Path $env:TEMP ('p3b-iop-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $d | Out-Null
$rc = 0
try {
    Set-Content -Path "$d\ceph.conf" -Value "[global]`nmon_host = $Monitors`nlog_to_stderr = true`nlog_file =`n" -Encoding ascii
    "P3B-LAB interop INFO client: " + ((& "$Bin\rbd.exe" --version 2>&1 | Out-String).Trim())
    $rc = @{}
    foreach ($sub in @(@('ls', $Pool), @('info', "$Pool/$Image"))) {
        $out = & "$Bin\rbd.exe" -c "$d\ceph.conf" --id $User --keyring $KeyFile @sub 2>&1 | Out-String
        $rc[$sub[0]] = $LASTEXITCODE
        "P3B-LAB interop INFO rbd $($sub -join ' ') exit $LASTEXITCODE : " + (($out -split "`r?`n" | Where-Object { $_ } | Select-Object -First 6) -join ' | ')
    }
    if ($rc['ls'] -eq 0 -and $rc['info'] -eq 0) { 'P3B-LAB interop PASS the client reads the cluster' } else { 'P3B-LAB interop FAIL the client could not read the cluster'; $rc = 1 }
} finally {
    if (Test-Path $KeyFile) { $n = (Get-Item $KeyFile).Length; [IO.File]::WriteAllBytes($KeyFile, (New-Object byte[] $n)); Remove-Item $KeyFile -Force }
    Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue
}
exit $rc
