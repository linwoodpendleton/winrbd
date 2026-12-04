# SPDX-License-Identifier: MIT
# attach.ps1 - install the (signed) winrbd package in the guest if it is not there, configure one image, restart the adapter, and wait for
# the disk. The key file is read by winrbd-config.ps1 and then overwritten and deleted. Prints "P3B-LAB attach INFO|PASS|FAIL text" lines.
param(
    [Parameter(Mandatory)][string]$Pkg,            # the signed package directory (winrbd.sys, .inf, .cat)
    [Parameter(Mandatory)][string]$Monitors,       # literal monitor address(es), e.g. 10.77.0.10
    [Parameter(Mandatory)][string]$User,           # the cephx id of the throwaway user (wrtest-p3b-...)
    [Parameter(Mandatory)][string]$Image,
    [Parameter(Mandatory)][string]$KeyFile,        # a keyring file; deleted at the end
    [string]$Pool = 'winrbd',
    [ValidateSet(512, 4096)][int]$BlockSize = 512,
    [string]$Tools = 'C:\lab\p3b\bin',             # devcon.exe, rbdsmoke.exe
    [string]$Config = 'C:\lab\p3b\winrbd-config.ps1',
    [int]$WaitS = 120,
    [string]$ExtraConfig = ''                      # more `winrbd-config.ps1 Set` arguments, e.g. '-MaxTransfer 262144 -IoTimeoutMs 30000'
)
$ErrorActionPreference = 'Stop'
function Say($s) { "P3B-LAB attach INFO $s" }
$rc = 0
try {
    # the device node is what attaches a disk: after a `detach` (devcon remove) the service and the driver package stay, the node is gone
    $node = (& "$Tools\devcon.exe" status 'root\winrbd' 2>&1 | Out-String)
    if ($node -match 'No matching devices') {
        Say 'creating the adapter node (devcon install, root\winrbd)'
        & "$Tools\devcon.exe" install (Join-Path $Pkg 'winrbd.inf') 'root\winrbd' 2>&1 | ForEach-Object { Say "devcon: $_" }
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1) { throw "devcon install exit $LASTEXITCODE" }
        $t = 0; while (-not (Get-Service winrbd -ErrorAction SilentlyContinue) -and $t -lt 30) { Start-Sleep 1; $t++ }
        if (-not (Get-Service winrbd -ErrorAction SilentlyContinue)) { throw 'the winrbd service key did not appear after devcon install' }
    }
    $args2 = @('Set', '-Monitors', $Monitors, '-User', $User, '-Pool', $Pool, '-Image', $Image, '-KeyFile', $KeyFile, '-BlockSize', $BlockSize, '-Enable', 1)
    $extra = @(); if ($ExtraConfig) { $extra = $ExtraConfig -split '\s+' }
    & powershell -NoProfile -ExecutionPolicy Bypass -File $Config @args2 @extra 2>&1 | ForEach-Object { Say "config: $_" }
    if ($LASTEXITCODE -ne 0) { throw "winrbd-config.ps1 exit $LASTEXITCODE" }
    Say 'restarting the adapter'
    & "$Tools\devcon.exe" restart 'root\winrbd' 2>&1 | ForEach-Object { Say "devcon: $_" }
    & "$Tools\rbdsmoke.exe" find --wait $WaitS --step attach-find
    if ($LASTEXITCODE -ne 0) { throw "no WINRBD disk within $WaitS s (an adapter that started with no disk is how every configuration error looks: read the log)" }
    "P3B-LAB attach PASS disk found (BlockSize $BlockSize, image $Image)"
} catch {
    "P3B-LAB attach FAIL $($_.Exception.Message)"
    $rc = 1
} finally {
    if (Test-Path $KeyFile) {
        $n = (Get-Item $KeyFile).Length
        [IO.File]::WriteAllBytes($KeyFile, (New-Object byte[] $n))
        Remove-Item $KeyFile -Force
    }
}
exit $rc
