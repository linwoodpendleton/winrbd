# SPDX-License-Identifier: MIT
# etw-summary.ps1 - Phase 5 part A (design 30.4): how many events of which kind an ETL file holds (tracerpt's own summary, sorted by count), to choose the providers, levels and keywords of an
# AutoLogger session that does not fill the file before the boot is over. Re-reads C:\lab\p5\summary.txt of an earlier run when it is there and -Again is not given.
param([string]$Etl = 'C:\lab\p5\boot.etl', [switch]$Again)
$ErrorActionPreference = 'Continue'
function Say($s) { "P4-LAB etw-summary $s" }
if ($Again -or -not (Test-Path C:\lab\p5\summary.txt)) {
    Say ("file {0} {1} bytes" -f $Etl, (Get-Item $Etl).Length)
    $t = Get-Date
    & tracerpt.exe $Etl -summary C:\lab\p5\summary.txt -of CSV -o C:\lab\p5\dump.csv -y 2>&1 | Out-Null
    Say ("tracerpt took {0:N0} s" -f ((Get-Date) - $t).TotalSeconds)
}
$lines = Get-Content C:\lab\p5\summary.txt
$lines | Select-Object -First 12 | ForEach-Object { Say "summary: $_" }
$rows = foreach ($l in $lines) { if ($l -match '^\|\s*(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\{[0-9a-f-]+\})') { [pscustomobject]@{ N = [int64]$Matches[1]; Name = $Matches[2]; Task = $Matches[3]; Opcode = $Matches[4] } } }
$rows | Sort-Object N -Descending | Select-Object -First 40 | ForEach-Object { Say ("top {0,9} {1} task {2} opcode {3}" -f $_.N, $_.Name, $_.Task, $_.Opcode) }
$rows | Group-Object Name | ForEach-Object { [pscustomobject]@{ P = $_.Name; N = ($_.Group | Measure-Object N -Sum).Sum } } | Sort-Object N -Descending | ForEach-Object { Say ("provider {0,9} {1}" -f $_.N, $_.P) }
Say ("dump.csv {0} bytes" -f (Get-Item C:\lab\p5\dump.csv -ErrorAction SilentlyContinue).Length)
