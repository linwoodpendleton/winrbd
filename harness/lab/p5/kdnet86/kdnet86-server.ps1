# SPDX-License-Identifier: MIT
# kdnet86-server.ps1 - Phase 5 part C, design 31.10: the kernel debugger of one KDNET session, run as a scheduled task of the debugger machine (a process of an ssh session ends with the session).
#   kdnet86-server.ps1 -Port N -Tag TAG [-Early] [-Setup FILE]
# The key is read from C:\wrbkd\key.txt (one line, four words of [0-9a-z] separated by dots), never from a command line. The debugger is Microsoft's kd.exe that is already on this machine
# (its path is the one line of C:\wrbkd\kd-path.txt); nothing is installed. -Early: break at the first kernel module load of the target's boot (kd -d) and run the setup file there; the setup file's
# last command is `g`. The whole transcript is C:\wrbkd\kd-TAG.log. Symbols: only C:\wrbkd\sym and C:\wrbkd\pdb (no symbol server: the link of this machine is slow and the target must not wait for it).
param([Parameter(Mandatory)][int]$Port, [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9]{1,12}$')][string]$Tag, [switch]$Early, [string]$Setup = 'C:\wrbkd\setup.txt')
$kd = (Get-Content C:\wrbkd\kd-path.txt -TotalCount 1).Trim()
if (-not (Test-Path $kd)) { throw 'C:\wrbkd\kd-path.txt does not name a kd.exe' }
$key = (Get-Content C:\wrbkd\key.txt -TotalCount 1).Trim()
if ($key -notmatch '^[0-9a-z]{1,13}(\.[0-9a-z]{1,13}){3}$') { throw 'C:\wrbkd\key.txt does not hold a KDNET key' }
$log = "C:\wrbkd\kd-$Tag.log"
$a = @('-k', "net:port=$Port,key=$key", '-logo', $log, '-y', 'C:\wrbkd\sym;C:\wrbkd\pdb')
if (Test-Path $Setup) { $a += @('-cf', $Setup) }
if ($Early) { $a += '-d' }
& $kd @a
