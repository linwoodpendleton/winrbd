# SPDX-License-Identifier: MIT
# etw-firstseen.ps1 - Phase 5 part A (design 30.4): one pass over the CSV that tracerpt made of the AutoLogger trace (C:\lab\p5\dump.csv): for every (provider, task, event id) the time of the first and of
# the last event, how many there are, and the first user-data text; sorted by the time of the first event. The time is Clock-Time of the CSV (the trace's clock), printed as seconds from the first event of the
# trace. "P4-LAB etw-first ..." lines. Reads the file as a stream (it is hundreds of MB).
param([string]$Csv = 'C:\lab\p5\dump.csv', [int]$KeepData = 110, [string]$AnchorPattern = 'SCSIADAPTER')
$ErrorActionPreference = 'Continue'
function Say($s) { "P4-LAB etw-first $s" }
$sr = New-Object IO.StreamReader($Csv)
$hdr = $sr.ReadLine(); $cols = @($hdr -split ',' | ForEach-Object { $_.Trim() })
Say ("columns: " + ($cols -join '|'))
$ix = @{}; for ($i = 0; $i -lt $cols.Count; $i++) { if (-not $ix.ContainsKey($cols[$i])) { $ix[$cols[$i]] = $i } }
$cT = $ix['Clock-Time']; $cI = $ix['Event ID']; $cK = $ix['Task']; $cN = $ix['Event Name']; $cL = $ix['Level']; $cU = $ix['User Data']
$seen = @{}; $first = $null; $n = 0; $rows = 0; $anchor = $null
while ($null -ne ($line = $sr.ReadLine())) {
    $rows++
    if ($rows -le 3) { Say ("row$rows : " + $line.Substring(0, [Math]::Min(300, $line.Length))) }
    $f = $line.Split(',')
    if ($f.Count -le $cT) { continue }
    $t = [int64]($f[$cT].Trim())
    if ($null -eq $first) { $first = $t }
    $key = ($f[$cN].Trim() -replace 'Microsoft-Windows-', '') + ' ' + $f[$cK].Trim() + ' ' + $f[$cI].Trim() + ' L' + $f[$cL].Trim()
    $e = $seen[$key]
    if ($null -eq $e) {
        $ud = if ($f.Count -gt $cU) { (($f[$cU..($f.Count - 1)] -join ',') -replace '\s+', ' ').Trim() } else { '' }
        if ($ud.Length -gt $KeepData) { $ud = $ud.Substring(0, $KeepData) }
        $seen[$key] = [pscustomobject]@{ Key = $key; First = $t; Last = $t; N = 1; Data = $ud }
        if ($null -eq $anchor -and $key -match '^Kernel-PnP' -and $line -match $AnchorPattern) { $anchor = $t; Say ("anchor candidate (first Kernel-PnP event naming $AnchorPattern): {0:N3} s: {1}" -f (($t - $first) / 1e7), $key) }
    } else { $e.Last = $t; $e.N++ }
    if ($null -eq $anchor -and $f[$cN] -match 'Kernel-PnP' -and $line -match $AnchorPattern) { $anchor = $t; Say ("anchor (first Kernel-PnP event naming ${AnchorPattern}): {0:N3} s from the first event of the trace" -f (($t - $first) / 1e7)) }
}
$sr.Close()
Say ("rows {0}, kinds {1}, first clock {2}" -f $rows, $seen.Count, $first)
foreach ($e in ($seen.Values | Sort-Object First)) {
    Say ("{0,9:N3} .. {1,9:N3}  n={2,-7} {3}  | {4}" -f (($e.First - $first) / 1e7), (($e.Last - $first) / 1e7), $e.N, $e.Key, $e.Data)
}
