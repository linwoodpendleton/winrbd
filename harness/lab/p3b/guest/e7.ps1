# SPDX-License-Identifier: MIT
# e7.ps1 - E7: diskspd cases against two raw disks (A = winrbd, B = rbd-wnbd) in an interleaved order: for every case, for every repetition, A then B on
# odd repetitions and B then A on even ones. Every run prints one row; the host timestamps each line with the load of the lab machine as it arrives, and
# the medians and spreads are made from the rows afterwards (a difference smaller than the spread is not a difference).
#   e7.ps1 -DiskA 1 -DiskB 2 [-Reps 3] [-Seconds 20] [-Size 512M] [-Cases name,name,...]
param(
    [Parameter(Mandatory)][int]$DiskA, [Parameter(Mandatory)][int]$DiskB,
    [int]$Reps = 3, [int]$Seconds = 20, [string]$Size = '512M', [string]$Cases = '',
    [string]$Diskspd = 'C:\tools\diskspd\amd64\diskspd.exe', [string]$Tools = 'C:\lab\p3b\bin', [switch]$Prefill
)
$ErrorActionPreference = 'Continue'
$all = [ordered]@{
    'r4k-qd1'    = '-b4K -r -w0 -t1 -o1'
    'w4k-qd1'    = '-b4K -r -w100 -t1 -o1'
    'r4k-qd32'   = '-b4K -r -w0 -t1 -o32'
    'w4k-qd32'   = '-b4K -r -w100 -t1 -o32'
    'r64k-seq'   = '-b64K -s -w0 -t1 -o8'
    'w64k-seq'   = '-b64K -s -w100 -t1 -o8'
    'r1m-seq'    = '-b1M -s -w0 -t1 -o4'
    'w1m-seq'    = '-b1M -s -w100 -t1 -o4'
}
$names = if ($Cases) { $Cases -split ',' } else { @($all.Keys) }
$disks = @{ winrbd = $DiskA; wnbd = $DiskB }
if ($Prefill) {
    # both disks hold real data over the whole test area, so a read is a read of an object that exists, on both
    foreach ($t in 'winrbd', 'wnbd') {
        $t0 = Get-Date
        & "$Tools\rbdsmoke.exe" fill --disk $disks[$t] --vendor '*' --ranges "0:$Size" --seed 99 --io 4M --step "e7-prefill-$t" | Select-Object -Last 1
        "P3B-LAB e7 INFO prefill $t took {0:N0} s" -f ((Get-Date) - $t0).TotalSeconds
    }
}
function Row($target, $rep, $case, $out) {
    # the "Total IO" block: the first "total:" row is  bytes | I/Os | MiB/s | I/O per s | AvgLat | LatStdDev | file
    $txt = $out -join "`n"
    $i = $txt.IndexOf('Total IO'); if ($i -lt 0) { return "P3B-LAB e7 ROW target=$target rep=$rep case=$case error=no-total-io" }
    $m = [regex]::Match($txt.Substring($i), 'total:\s*(\d+)\s*\|\s*(\d+)\s*\|\s*([\d.]+)\s*\|\s*([\d.]+)\s*\|\s*([\d.]+)\s*\|\s*([\d.]+)')
    if (-not $m.Success) { return "P3B-LAB e7 ROW target=$target rep=$rep case=$case error=no-total-row" }
    $cpu = [regex]::Match($txt, 'avg\.\|\s*([\d.]+)%')
    "P3B-LAB e7 ROW target=$target rep=$rep case=$case bytes=$($m.Groups[1].Value) ios=$($m.Groups[2].Value) mibps=$($m.Groups[3].Value) iops=$($m.Groups[4].Value) avg_ms=$($m.Groups[5].Value) sd_ms=$($m.Groups[6].Value) cpu_pct=$($cpu.Groups[1].Value)"
}
foreach ($c in $names) {
    $a = $all[$c] -split ' '
    for ($r = 1; $r -le $Reps; $r++) {
        $order = if ($r % 2 -eq 1) { @('winrbd', 'wnbd') } else { @('wnbd', 'winrbd') }
        foreach ($t in $order) {
            "P3B-LAB e7 INFO start target=$t rep=$r case=$c"
            $out = & $Diskspd @a "-d$Seconds" -W2 -C1 -Sh -L "-f$Size" "#$($disks[$t])" 2>&1
            Row $t $r $c $out
        }
    }
}
'P3B-LAB e7 DONE'
