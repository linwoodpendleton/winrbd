# SPDX-License-Identifier: MIT
# load.ps1 - E2: a verified write/read load on the raw winrbd disk, with a diskspd background load beside it.
#
# Raw disk, no file system: N parallel `rbdsmoke fill` processes each write a seeded, position-dependent pattern into their own disjoint range
# (the ranges are chosen by the caller so that they cross object boundaries), diskspd runs a mixed random read/write load on a separate scratch
# area at the START of the same disk (offset 0 up to ScratchLen; the verified ranges must lie above it) at the given queue depth and thread
# count, then every range is verified (`rbdsmoke verify`) and hashed (`rbdsmoke hash`).
# The hashes are the thing the Linux side compares: krbd, the core and `rbd export` must give the same SHA-256 (cluster.sh oracle ...).
# diskspd has no verify mode; what it writes into its scratch range is not checked for content, only that it does not disturb the neighbours.
param(
    [Parameter(Mandatory)][int]$Disk,                 # the disk number of the WINRBD disk (disk.ps1 info)
    [Parameter(Mandatory)][string[]]$Ranges,          # OFF:LEN for each rbdsmoke worker, e.g. 4M-8K:64K 64M:8M ...
    [int]$SeedBase = 0x5eed0,                         # worker i uses seed SeedBase + i
    [Parameter(Mandatory)][string]$ScratchLen,        # diskspd uses only the first ScratchLen bytes of the disk (diskspd -f), e.g. 256M: the verified ranges lie above it
    [int]$BlockKB = 4, [int]$Threads = 4, [int]$QD = 32, [int]$WritePct = 50, [int]$Seconds = 120, [int]$Io = 65536,
    [string]$Tools = 'C:\lab\p3b\bin', [string]$Diskspd = 'C:\tools\diskspd\amd64\diskspd.exe'
)
$ErrorActionPreference = 'Continue'
function Say($s) { "P3B-LAB load INFO $s" }
Say ("diskspd on #{0}: first {1} bytes, {2} KiB blocks, {3} threads x QD {4}, {5}% writes, {6} s, {7} verified ranges" -f $Disk, $ScratchLen, $BlockKB, $Threads, $QD, $WritePct, $Seconds, $Ranges.Count)
$procs = @()
for ($i = 0; $i -lt $Ranges.Count; $i++) {
    $seed = $SeedBase + $i
    $p = Start-Process -FilePath "$Tools\rbdsmoke.exe" -ArgumentList @('fill', '--disk', $Disk, '--ranges', $Ranges[$i], '--seed', $seed, '--io', $Io, '--step', "load-fill-$i") -PassThru -NoNewWindow -RedirectStandardOutput "C:\lab\p3b\logs\fill-$i.txt"
    $null = $p.Handle      # Windows PowerShell 5.1 loses ExitCode of a -PassThru process unless its handle was read while it ran
    $procs += $p
}
$dsOut = "C:\lab\p3b\logs\diskspd-$BlockKB-$QD-$Threads.txt"
$t0 = Get-Date
& $Diskspd "-b${BlockKB}K" -r -w$WritePct "-t$Threads" "-o$QD" "-d$Seconds" -Sh -L -Z1M "-f$ScratchLen" "#$Disk" 2>&1 | Out-File $dsOut -Encoding ascii
Say ("diskspd exit {0} after {1:N0} s, output {2}" -f $LASTEXITCODE, ((Get-Date) - $t0).TotalSeconds, $dsOut)
Select-String -Path $dsOut -Pattern 'total IO|^total:|avg\.|MiB/s' -SimpleMatch:$false | Select-Object -First 4 | ForEach-Object { Say $_.Line.Trim() }
$procs | ForEach-Object { $_.WaitForExit() }
$bad = 0
for ($i = 0; $i -lt $Ranges.Count; $i++) {
    Get-Content "C:\lab\p3b\logs\fill-$i.txt" | ForEach-Object { Say $_ }
    if ($procs[$i].ExitCode -ne 0) { $bad++ }
    $v = & "$Tools\rbdsmoke.exe" verify --disk $Disk --ranges $Ranges[$i] --seed ($SeedBase + $i) --io $Io --step "load-verify-$i"
    $v | ForEach-Object { Say $_ }
    if ($LASTEXITCODE -ne 0) { $bad++ }
    & "$Tools\rbdsmoke.exe" hash --disk $Disk --ranges $Ranges[$i] --io $Io --step "load-hash-$i" | ForEach-Object { Say $_ }
}
if ($bad -eq 0) { 'P3B-LAB load PASS every range verified' } else { "P3B-LAB load FAIL $bad step(s) failed"; exit 1 }
