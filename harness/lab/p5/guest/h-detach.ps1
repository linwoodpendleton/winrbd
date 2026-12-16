# SPDX-License-Identifier: MIT
# h-detach.ps1 - start a command in the guest OUTSIDE the ssh session (WMI Win32_Process.Create: a child of the WMI host, not of sshd, so that it survives the end of the
# ssh connection); prints the process id. The command line is run as given (use "cmd /c ... > file 2>&1" for a redirect).
param([Parameter(Mandatory)][string]$Cmd, [string]$Dir = 'C:\lab\p5')
$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $Cmd; CurrentDirectory = $Dir }
if ($r.ReturnValue -ne 0) { "P5-LAB detach FAIL return value $($r.ReturnValue)"; exit 1 }
"P5-LAB detach PASS pid $($r.ProcessId)"
