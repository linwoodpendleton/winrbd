# SPDX-License-Identifier: MIT
# kdnet86-task.ps1 - Phase 5 part C, design 31.10: start, show or end the scheduled task that runs kdnet86-server.ps1 (task name WRBKD, run as SYSTEM, made for the session and deleted at its end).
#   kdnet86-task.ps1 -Action start -Port N -Tag TAG [-Early] | status | stop
param([Parameter(Mandatory)][ValidateSet('start', 'status', 'stop')][string]$Action, [int]$Port = 0, [string]$Tag = 'x', [switch]$Early)
$n = 'WRBKD'
switch ($Action) {
    'start' {
        Stop-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue; Get-CimInstance Win32_Process -Filter "Name='kd.exe'" | Where-Object { $_.CommandLine -like '*C:\wrbkd\*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
        $arg = "-NoProfile -ExecutionPolicy Bypass -File C:\wrbkd\kdnet86-server.ps1 -Port $Port -Tag $Tag" + $(if ($Early) { ' -Early' } else { '' })
        $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
        Register-ScheduledTask -TaskName $n -Action $act -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
        Start-ScheduledTask -TaskName $n; Start-Sleep 3; "started: " + (Get-ScheduledTask -TaskName $n).State
    }
    'status' { $t = Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue; if ($t) { "task state: " + $t.State } else { 'no task' }; Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -in @((Get-CimInstance Win32_Process -Filter "Name='kd.exe'" | Where-Object { $_.CommandLine -like '*C:\wrbkd\*' }).ProcessId) } | ForEach-Object { "kd listens on UDP {0}" -f $_.LocalPort } }
    'stop'   { Stop-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue; Get-CimInstance Win32_Process -Filter "Name='kd.exe'" | Where-Object { $_.CommandLine -like '*C:\wrbkd\*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; Unregister-ScheduledTask -TaskName $n -Confirm:$false -ErrorAction SilentlyContinue; "task removed" }
}
