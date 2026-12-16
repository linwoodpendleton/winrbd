# SPDX-License-Identifier: MIT
# h-inject.ps1 - Phase 5 part A step 2 (design 30.9): two offline settings of the target image's SYSTEM hive (a second disk of this throwaway guest), made before the image is
# imported into the lab cluster:
#   -PageFileMB N       the pagefile on C: is a fixed N MiB (initial = maximum), not "system managed": the memory-pressure run needs a pagefile that is there from the first second
#   -VerifierFlags F    Driver Verifier settings for winrbd.sys only (Session Manager\Memory Management: VerifyDriverLevel = F, VerifyDrivers = "winrbd.sys"), what
#                       `verifier /flags F /driver winrbd.sys` writes; they take effect at the next start of the system, boot-start drivers included
#   -StorportVerify     Storport Verification (Control\StorPort\Verifier: VerifyLevel = 1, maximum verification; it needs at least one other verifier option, above)
#   -NoAutoReboot       a bugcheck stays on the screen (CrashControl: AutoReboot 0, CrashDumpEnabled 0: a network system disk has no dump, 30.9) so that the stop code is in a kept frame
#   -VerifierOff        remove both values
# Run only in the throwaway tool guest, elevated, the target disk as its second disk (stage-inject.sh TARGET run '...').
param([int]$PageFileMB = 0, [string]$VerifierFlags = '', [switch]$VerifierOff, [switch]$StorportVerify, [switch]$NoAutoReboot, [int]$TargetDisk = 1)
$ErrorActionPreference = 'Stop'
function Say($s) { "P5-LAB h-inject INFO $s" }
function Reg { $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; try { & reg.exe @args 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $old } }
try {
    foreach ($l in 'T') { if (Test-Path "${l}:\") { mountvol "${l}:" /D } }
    if ((Get-Disk -Number $TargetDisk).IsOffline) { Set-Disk -Number $TargetDisk -IsOffline $false }
    $os = Get-Partition -DiskNumber $TargetDisk | Where-Object { $_.Type -eq 'Basic' } | Sort-Object Size -Descending | Select-Object -First 1
    Set-Partition -DiskNumber $TargetDisk -PartitionNumber $os.PartitionNumber -NewDriveLetter T
    $o = Reg load HKLM\P5SYS T:\Windows\System32\config\SYSTEM; if ($LASTEXITCODE -ne 0) { throw "reg load: $o" }
    $mm = 'HKLM:\P5SYS\ControlSet001\Control\Session Manager\Memory Management'
    Say ("before: PagingFiles = {0}; VerifyDriverLevel = {1}; VerifyDrivers = {2}" -f ((Get-ItemProperty $mm).PagingFiles -join ' | '), (Get-ItemProperty $mm).VerifyDriverLevel, (Get-ItemProperty $mm).VerifyDrivers)
    if ($PageFileMB -gt 0) {
        Set-ItemProperty $mm PagingFiles ([string[]]@("C:\pagefile.sys $PageFileMB $PageFileMB")) -Type MultiString
    }
    if ($VerifierOff) {
        Remove-ItemProperty $mm VerifyDriverLevel -ErrorAction SilentlyContinue
        Remove-ItemProperty $mm VerifyDrivers -ErrorAction SilentlyContinue
    } elseif ($VerifierFlags -ne '') {
        $f = [Convert]::ToInt32(($VerifierFlags -replace '^0x', ''), 16)
        Set-ItemProperty $mm VerifyDriverLevel $f -Type DWord
        Set-ItemProperty $mm VerifyDrivers 'winrbd.sys' -Type String
    }
    if ($StorportVerify) {
        $sp = 'HKLM:\P5SYS\ControlSet001\Control\StorPort\Verifier'
        New-Item -Path $sp -Force | Out-Null
        Set-ItemProperty $sp VerifyLevel 1 -Type DWord
        Say ("StorPort\Verifier VerifyLevel = {0}" -f (Get-ItemProperty $sp).VerifyLevel)
    }
    if ($NoAutoReboot) {
        $cc = 'HKLM:\P5SYS\ControlSet001\Control\CrashControl'
        Set-ItemProperty $cc AutoReboot 0 -Type DWord
        Set-ItemProperty $cc CrashDumpEnabled 0 -Type DWord
        Say ("CrashControl: AutoReboot {0}, CrashDumpEnabled {1}" -f (Get-ItemProperty $cc).AutoReboot, (Get-ItemProperty $cc).CrashDumpEnabled)
    }
    Say ("after:  PagingFiles = {0}; VerifyDriverLevel = {1}; VerifyDrivers = {2}" -f ((Get-ItemProperty $mm).PagingFiles -join ' | '), (Get-ItemProperty $mm).VerifyDriverLevel, (Get-ItemProperty $mm).VerifyDrivers)
    $done = $false
    for ($i = 0; $i -lt 15 -and -not $done; $i++) { [gc]::Collect(); [gc]::WaitForPendingFinalizers(); $o = Reg unload HKLM\P5SYS; if ($LASTEXITCODE -eq 0) { $done = $true } else { Start-Sleep 1 } }
    if (-not $done) { throw "reg unload: $o" }
    Write-VolumeCache -DriveLetter T -ErrorAction SilentlyContinue
    mountvol T: /D; Set-Disk -Number $TargetDisk -IsOffline $true
    "P5-LAB h-inject PASS"
} catch { "P5-LAB h-inject FAIL $($_.Exception.Message)"; exit 1 }
