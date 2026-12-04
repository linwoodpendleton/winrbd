# SPDX-License-Identifier: MIT
# e2.ps1 - E2 on the raw disk: load.ps1 at several block sizes, queue depths and thread counts, each with three verified ranges that cross object
# boundaries (the offsets are odd multiples of the sector size on purpose). Run once per block size of the disk. Prints what load.ps1 prints; the
# "load-hash-N" lines of each profile are what compare.sh checks against the cluster (seed = SeedBase + N).
param(
    [Parameter(Mandatory)][int]$Disk, [Parameter(Mandatory)][ValidateSet(512, 4096)][int]$BlockSize,
    [int]$Seconds = 60, [string]$Profiles = '4:1:1,4:4:32,64:2:8,1024:1:4',      # BlockKB:Threads:QD, comma separated
    [int]$SeedBase = 0x5eed0
)
$b = if ($BlockSize -eq 4096) { '4K' } else { '512' }
$odd = if ($BlockSize -eq 4096) { '8K' } else { '1K' }
$k = 0; $bad = 0
foreach ($p in ($Profiles -split ',')) {
    $f = $p -split ':'
    $m = 32 * $k      # every profile has ranges of its own, so that all of them can be compared with the cluster at the end
    $ranges = @("$(300 + $m)M-${b}:1M+$odd", "$(320 + $m)M:8M+${b}", "$(400 + $m)M+${b}:3M")
    "P3B-LAB e2 INFO profile $p (BlockKB:Threads:QD), $Seconds s, ranges $($ranges -join ' '), seeds from $($SeedBase + 16 * $k) (step names load-hash-N: see the log of this profile)"
    & "$PSScriptRoot\load.ps1" -Disk $Disk -Ranges $ranges -SeedBase ($SeedBase + 16 * $k) -ScratchLen 256M -BlockKB ([int]$f[0]) -Threads ([int]$f[1]) -QD ([int]$f[2]) -Seconds $Seconds
    if ($LASTEXITCODE -ne 0) { $bad++ }
    $k++
}
if ($bad -eq 0) { 'P3B-LAB e2 PASS every profile verified' } else { "P3B-LAB e2 FAIL $bad profile(s)"; exit 1 }
