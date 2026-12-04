# SPDX-License-Identifier: MIT
# e3.ps1 - E3: an NTFS volume on the winrbd disk, a large seeded file and a copy of it, chkdsk; and, after a restart or a re-attach, the same files again.
#   e3.ps1 make  [-Letter R] [-Unit 0] [-SizeMB 192] [-Seed 7]   format (GPT, NTFS), write R:\src.bin (seeded), copy it to R:\copy.bin, hash both,
#                                                                 read both back against the seed, chkdsk (read only) and chkdsk /f
#   e3.ps1 check [-Letter R] [-SizeMB 192] [-Seed 7]              disk online, the volume present (a letter is given back if it is gone), the same checks
# Prints "P3B-LAB e3 ..." lines and rbdsmoke's own; the SHA-256 of the files is what oracle.sh ntfs reads on the Linux side (ntfscat, no mount).
param(
    [Parameter(Mandatory, Position = 0)][ValidateSet('make', 'check')][string]$Mode,
    [string]$Letter = 'R', [int]$Unit = 0, [int]$SizeMB = 192, [int]$Seed = 7, [string]$Tools = 'C:\lab\p3b\bin',
    [string]$Files = ''     # check mode: NAME:SEED:MB,... (default src.bin and copy.bin of `make`)
)
$ErrorActionPreference = 'Continue'
$rs = "$Tools\rbdsmoke.exe"
$bad = 0
function Say($s) { "P3B-LAB e3 INFO $s" }
function Run($step, [string[]]$a) { $o = & $rs @a --step $step 2>&1; $rc = $LASTEXITCODE; $o | ForEach-Object { "$_" }; if ($rc -ne 0) { $script:bad++; "P3B-LAB $step FAIL rbdsmoke exit $rc" } }
function Winrbd { Get-Disk | Where-Object { $_.FriendlyName -like 'WINRBD*' -or $_.Model -like 'WINRBD*' } | Select-Object -First 1 }
$size = [uint64]$SizeMB * 1MB
if ($Mode -eq 'make') {
    $fa = @{ Letter = $Letter }; if ($Unit -gt 0) { $fa.Unit = $Unit }
    & "$PSScriptRoot\disk.ps1" format @fa
    if ($LASTEXITCODE -ne 0) { $bad++ }
    $t = Get-Date
    Run 'e3-filegen' @('filegen', '--file', "${Letter}:\src.bin", '--size', $size, '--seed', $Seed)
    Say ("filegen {0} MiB took {1:N1} s" -f $SizeMB, ((Get-Date) - $t).TotalSeconds)
    $t = Get-Date
    Copy-Item "${Letter}:\src.bin" "${Letter}:\copy.bin"
    Say ("Copy-Item {0} MiB took {1:N1} s" -f $SizeMB, ((Get-Date) - $t).TotalSeconds)
    # a flush of the whole volume, as an application would ask for it
    Write-VolumeCache -DriveLetter $Letter
}
else {
    $d = Winrbd
    if (-not $d) { 'P3B-LAB e3 FAIL no WINRBD disk'; exit 1 }
    if ($d.IsOffline) { Set-Disk -Number $d.Number -IsOffline $false }
    if ($d.IsReadOnly) { Set-Disk -Number $d.Number -IsReadOnly $false }
    $t = 0; while (-not (Test-Path "${Letter}:\") -and $t -lt 30) {
        $p = Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 'Basic' } | Select-Object -First 1
        if ($p -and -not $p.DriveLetter) { Set-Partition -DiskNumber $d.Number -PartitionNumber $p.PartitionNumber -NewDriveLetter $Letter }
        Start-Sleep 2; $t += 2
    }
    if (-not (Test-Path "${Letter}:\")) { 'P3B-LAB e3 FAIL the volume did not come back'; exit 1 }
    Say "the volume is back: $((Get-Volume -DriveLetter $Letter | ForEach-Object { '{0} {1} {2} bytes' -f $_.FileSystem, $_.HealthStatus, $_.Size }))"
}
if (-not $Files) { $Files = "src.bin:${Seed}:${SizeMB},copy.bin:${Seed}:${SizeMB}" }
$n = 0
foreach ($f in ($Files -split ',')) {
    $p = $f -split ':'
    Run "e3-check-$($p[0])" @('filecheck', '--file', "${Letter}:\$($p[0])", '--seed', $p[1], '--size', ([uint64]$p[2] * 1MB))
    Run "e3-sha-$($p[0])" @('sha256', "${Letter}:\$($p[0])")
    $n++
}
if ($n -eq 2 -and $Files -eq "src.bin:${Seed}:${SizeMB},copy.bin:${Seed}:${SizeMB}") { Run 'e3-cmp' @('cmp', "${Letter}:\src.bin", "${Letter}:\copy.bin") }
& "$PSScriptRoot\disk.ps1" chkdsk -Letter $Letter
if ($LASTEXITCODE -ne 0) { $bad++ }
& "$PSScriptRoot\disk.ps1" chkdsk -Letter $Letter -Fix
if ($LASTEXITCODE -ne 0) { $bad++ }
if ($bad -eq 0) { "P3B-LAB e3 PASS ($Mode)" } else { "P3B-LAB e3 FAIL $bad step(s) ($Mode)"; exit 1 }
