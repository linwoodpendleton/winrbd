# SPDX-License-Identifier: MIT
# etw-window.ps1 - Phase 5 part A (design 30.4): the events around the moment the TCP/IP stack binds to the boot NIC, from the CSV of tracerpt (C:\lab\p5\dump.csv, one pass, streamed).
#   * every NDIS, Kernel-PnP and NetworkProfile event of the first -Until seconds of the trace (the managers' own events are few), time, id, level and the first 90 characters of the data;
#   * the TCP/IP events of level 4 or lower (informational, warning, error) of the window [-Lo, -Hi] seconds, the flood of level 5 left out;
#   * for every TCP/IP event kind that is NOT level 5: how many, from when to when, and the KEYWORD bits it carries (so that an AutoLogger session can ask for them and not for the flood).
# Times are seconds from the first event of the trace (Clock-Time, 100 ns units). "P4-LAB etw-win ..." lines.
param([string]$Csv = 'C:\lab\p5\dump.csv', [double]$Lo = 28, [double]$Hi = 38, [double]$Until = 60)
$ErrorActionPreference = 'Continue'
function Say($s) { "P4-LAB etw-win $s" }
$sr = New-Object IO.StreamReader($Csv)
$cols = @($sr.ReadLine() -split ',' | ForEach-Object { $_.Trim() }); $ix = @{}; for ($i = 0; $i -lt $cols.Count; $i++) { if (-not $ix.ContainsKey($cols[$i])) { $ix[$cols[$i]] = $i } }
$cT = $ix['Clock-Time']; $cI = $ix['Event ID']; $cK = $ix['Task']; $cN = $ix['Event Name']; $cL = $ix['Level']; $cW = $ix['Keyword']; $cU = $ix['User Data']
$first = $null; $kinds = @{}
while ($null -ne ($line = $sr.ReadLine())) {
    $f = $line.Split(',')
    if ($f.Count -le $cT) { continue }
    $t = [int64]($f[$cT].Trim()); if ($null -eq $first) { $first = $t }
    $s = ($t - $first) / 1e7
    $p = ($f[$cN].Trim() -replace 'Microsoft-Windows-', ''); $lvl = [int]($f[$cL].Trim())
    $ud = if ($f.Count -gt $cU) { (($f[$cU..($f.Count - 1)] -join ',') -replace '\s+', ' ').Trim() } else { '' }
    if ($ud.Length -gt 90) { $ud = $ud.Substring(0, 90) }
    $id = $f[$cI].Trim(); $task = $f[$cK].Trim()
    if ($p -ne 'TCPIP') {
        if ($s -le $Until -and $p -in 'NDIS', 'Kernel-PnP', 'NetworkProfile') { Say ("{0,8:N3} {1} {2}/{3} L{4} | {5}" -f $s, $p, $task, $id, $lvl, $ud) }
        continue
    }
    if ($lvl -ge 5) { continue }
    $k = "$task/$id L$lvl kw " + $f[$cW].Trim()
    $e = $kinds[$k]; if ($null -eq $e) { $kinds[$k] = [pscustomobject]@{ K = $k; F = $s; L = $s; N = 1 } } else { $e.L = $s; $e.N++ }
    if ($s -ge $Lo -and $s -le $Hi) { Say ("{0,8:N3} TCPIP {1}/{2} L{3} | {4}" -f $s, $task, $id, $lvl, $ud) }
}
$sr.Close()
foreach ($e in ($kinds.Values | Sort-Object F)) { Say ("kind first {0,8:N3} last {1,8:N3} n={2,-6} {3}" -f $e.F, $e.L, $e.N, $e.K) }
