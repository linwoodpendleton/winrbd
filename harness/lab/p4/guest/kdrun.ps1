# SPDX-License-Identifier: MIT
# kdrun.ps1 - Phase 4 part C (design 29.1): one kernel debugger session over COM1 (the serial line that the guest under test serves). Commands arrive by appending lines to C:\lab\kdin.txt;
# what the debugger prints goes to this process's stdout and the log of the whole session to C:\lab\kd-<Tag>.log. Ends when C:\lab\kdin.txt gets the line "q" or the process is killed.
param([string]$Tag = 'c1', [switch]$Early, [switch]$Keep)
$k = 'C:\lab\dbg\x64\amd64\kd.exe'
if (-not $Keep) { Remove-Item C:\lab\kdin.txt -ErrorAction SilentlyContinue; New-Item C:\lab\kdin.txt -ItemType File | Out-Null }
$a = '-k com:port=COM1,baud=115200 -y "srv*C:\lab\sym*https://msdl.microsoft.com/download/symbols;C:\lab\pdb" -logo C:\lab\kd-' + $Tag + '.log'
if ($Early) { $a += ' -d' }   # break at the first kernel module load after a reboot of the target
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $k; $psi.Arguments = $a; $psi.UseShellExecute = $false
$psi.RedirectStandardInput = $true   # stdout and stderr stay with this process (they go to the ssh session, which the caller puts in a file): a pipe that nobody reads fills up after a few KB and blocks the debugger
$p = [System.Diagnostics.Process]::Start($psi)
$p.StandardInput.WriteLine('')   # the first thing written to a redirected stdin carries a byte order mark: let it be an empty line
$p.StandardInput.Flush()
$pos = 0
if ($Keep) { $pos = @(Get-Content C:\lab\kdin.txt | Where-Object { $_ -ne '' }).Count }   # a restart: what is in the file was sent before
while (-not $p.HasExited) {
    $lines = @()
    try { $fs = [IO.File]::Open('C:\lab\kdin.txt', 'Open', 'Read', 'ReadWrite'); $sr = New-Object IO.StreamReader($fs); $lines = @($sr.ReadToEnd() -split "`r?`n" | Where-Object { $_ -ne '' }); $sr.Close() } catch { Start-Sleep -Milliseconds 200; continue }
    while ($pos -lt $lines.Count) { $l = $lines[$pos]; $pos++; $p.StandardInput.WriteLine($l); $p.StandardInput.Flush() }
    Start-Sleep -Milliseconds 400
}
