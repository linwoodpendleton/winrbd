# SPDX-License-Identifier: MIT
# kdnet86-fw.ps1 - Phase 5 part C, design 31.10: one named inbound UDP rule of the debugger machine for the kernel debugger's KDNET port, added for a session and removed at its end.
#   kdnet86-fw.ps1 -Action add|remove|show -Port N
# Nothing else of the firewall is read or changed. Run elevated (an sshd session on the debugger machine is).
param([Parameter(Mandatory)][ValidateSet('add', 'remove', 'show')][string]$Action, [Parameter(Mandatory)][ValidateRange(1024, 65535)][int]$Port)
$name = "WRBKD kdnet UDP $Port (winrbd lab, temporary)"
switch ($Action) {
    'add'    { if (-not (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue)) { New-NetFirewallRule -DisplayName $name -Direction Inbound -Protocol UDP -LocalPort $Port -Action Allow | Out-Null }; "rule present: $name" }
    'remove' { Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule; "rule removed: $name" }
    'show'   { Get-NetFirewallRule -DisplayName 'WRBKD*' -ErrorAction SilentlyContinue | ForEach-Object { "{0} enabled={1}" -f $_.DisplayName, $_.Enabled }; 'shown' }
}
