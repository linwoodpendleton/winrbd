# SPDX-License-Identifier: MIT
# login-facts.ps1 - read-only: is somebody logged in at the CONSOLE of this guest (Phase 5 part A, design 30.3)? "P4-LAB login INFO text" lines.
$ErrorActionPreference = 'Continue'
function Say($s) { "P4-LAB login INFO $s" }
Say ("uptime since boot: {0:N0} s" -f ((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalSeconds)
(quser 2>&1) | ForEach-Object { Say "quser: $($_ -replace '\s{2,}', ' | ')" }
Get-CimInstance Win32_LogonSession -Filter 'LogonType = 2' -ErrorAction SilentlyContinue | ForEach-Object { Say ("interactive logon session {0}: logon type {1}, started {2:HH:mm:ss}" -f $_.LogonId, $_.LogonType, $_.StartTime) }
Get-Process -Name explorer, LogonUI, winlogon -IncludeUserName -ErrorAction SilentlyContinue | ForEach-Object { Say ("process {0} id {1} session {2} user {3}" -f $_.ProcessName, $_.Id, $_.SessionId, $_.UserName) }
Get-CimInstance Win32_ComputerSystem | ForEach-Object { Say ("console user according to Win32_ComputerSystem: {0}" -f $_.UserName) }
Get-Disk | Where-Object { $_.IsBoot } | ForEach-Object { Say ("boot disk {0}: {1}, boot {2}, system {3}, guid {4}" -f $_.Number, $_.FriendlyName, $_.IsBoot, $_.IsSystem, $_.Guid) }
