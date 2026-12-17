# SPDX-License-Identifier: MIT
# kdnet86-udptest.ps1 - Phase 5 part C, design 31.10: before a debugger session, does a UDP datagram to this machine's KDNET port arrive? Listens on the port for -Secs seconds (the debugger must NOT be
# running: it owns the port) and writes what it got (the sender's address and the text) to -Out.
param([Parameter(Mandatory)][int]$Port, [int]$Secs = 60, [string]$Out = 'C:\wrbkd\udptest.txt')
$u = New-Object System.Net.Sockets.UdpClient($Port)
$u.Client.ReceiveTimeout = 1000
$t0 = Get-Date; $got = @()
while (((Get-Date) - $t0).TotalSeconds -lt $Secs) {
    try { $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0); $b = $u.Receive([ref]$ep); $got += ("{0} {1}:{2} {3}" -f (Get-Date -Format o), $ep.Address, $ep.Port, [Text.Encoding]::ASCII.GetString($b)) } catch { }
}
$u.Close()
if ($got.Count -eq 0) { $got = @('nothing received') }
$got | Set-Content $Out
"done: " + $got.Count
