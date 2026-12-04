# SPDX-License-Identifier: MIT
# e4trim.ps1 - E4 on NTFS: delete files, re-trim the volume, and see that the files that stay are intact. The host reads `rbd du` before and after.
#   e4trim.ps1 prep [-Letter R]    DisableDeleteNotify, a third file keep.bin (seeded, 64 MiB), a flush
#   e4trim.ps1 trim [-Letter R]    delete src.bin and copy.bin, Optimize-Volume -ReTrim (timed), keep.bin checked against its seed, chkdsk
param([Parameter(Mandatory, Position = 0)][ValidateSet('prep', 'trim')][string]$Mode, [string]$Letter = 'R', [int]$KeepMB = 64, [int]$Seed = 9, [string]$Tools = 'C:\lab\p3b\bin')
$ErrorActionPreference = 'Continue'
$rs = "$Tools\rbdsmoke.exe"
$bad = 0
function Say($s) { "P3B-LAB e4trim INFO $s" }
function Run($step, [string[]]$a) { $o = & $rs @a --step $step 2>&1; $rc = $LASTEXITCODE; $o | ForEach-Object { "$_" }; if ($rc -ne 0) { $script:bad++; "P3B-LAB $step FAIL rbdsmoke exit $rc" } }
Say ((fsutil behavior query DisableDeleteNotify) -join ' | ')
if ($Mode -eq 'prep') {
    Run 'e4trim-keep-gen' @('filegen', '--file', "${Letter}:\keep.bin", '--size', ([uint64]$KeepMB * 1MB), '--seed', $Seed)
    Write-VolumeCache -DriveLetter $Letter
    Say ("volume {0}: free {1:N0} MiB of {2:N0} MiB" -f $Letter, ((Get-Volume -DriveLetter $Letter).SizeRemaining / 1MB), ((Get-Volume -DriveLetter $Letter).Size / 1MB))
} else {
    Remove-Item "${Letter}:\src.bin", "${Letter}:\copy.bin" -Force
    Write-VolumeCache -DriveLetter $Letter
    $t = Get-Date
    Optimize-Volume -DriveLetter $Letter -ReTrim -Verbose 4>&1 | ForEach-Object { Say "optimize: $_" }
    Say ("Optimize-Volume -ReTrim took {0:N1} s" -f ((Get-Date) - $t).TotalSeconds)
    Run 'e4trim-keep-check' @('filecheck', '--file', "${Letter}:\keep.bin", '--seed', $Seed, '--size', ([uint64]$KeepMB * 1MB))
    Run 'e4trim-keep-sha' @('sha256', "${Letter}:\keep.bin")
    & "$PSScriptRoot\disk.ps1" chkdsk -Letter $Letter
    if ($LASTEXITCODE -ne 0) { $bad++ }
}
if ($bad -eq 0) { "P3B-LAB e4trim PASS ($Mode)" } else { "P3B-LAB e4trim FAIL $bad step(s) ($Mode)"; exit 1 }
