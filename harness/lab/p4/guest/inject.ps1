# SPDX-License-Identifier: MIT
# inject.ps1 - Phase 4 part A, milestone 2: offline injection of winrbd.sys as a BOOT-START driver into a Windows image that is attached to this
# (throwaway, test-signing) guest as a second disk. Everything is done to the OFFLINE image: DISM /Add-Driver for the package, a copy of the
# driver file, the service and the root device node in the offline SYSTEM hive, the experiment (or the cluster) configuration, and the boot
# options in the image's own BCD. What DISM alone does and does not do is printed before and after, because the design (27.3) depends on it.
#
# The registry entries are harvested from an ordinary online install of the same package in THIS guest (devcon install root\winrbd): a device node
# that PnP made itself is the only specification of "a root-enumerated device node" that is not a guess. Start is then changed to 0.
#
#   inject.ps1 -Mode ram|ivshmem|rbd|handoff [-ExpMiB N] [-Pkg DIR] [-TargetDisk N] [-Devcon PATH]
#              [-Monitors M -User U -Pool P -Image I -KeyFile F]          (-Mode rbd: the cluster configuration of the normal driver)
#              [-ExtraConfig '-AttachWaitMs N -OpenTimeoutMs N [-KeyFile F]']   (-Mode handoff, Phase 4 part B: NO identity in the registry; the loader's
#                                                                                rBFT table says where the disk is, the registry has only how long to wait, and
#                                                                                optionally the key (Secret\Key) when the table does not carry it)
#              [-ExpValues 'ExpAttachMode=1,...']                         (lab-only DWORDs of Parameters read by the LabBootExp flavour, wrb_attachexp.c)
#              [-KernelDebug serial]                                      (Phase 4 part C: the image's BCD gets `debug on` and `dbgsettings serial debugport:1 baudrate:115200`: a kernel
#                                                                           debugger can attach over COM1 of the guest; lab images only, never a release)
#              [-KernelDebug net -KdHost IP -KdPort N -KdKey KEY -KdBus B.D.F]   (Phase 5 part C, design 31.10: `dbgsettings net hostip:IP port:N key:KEY busparams:B.D.F` and `debug on`: KDNET on ONE
#                                                                           NIC of the guest, which is not the boot NIC; a kernel debugger on another machine listens on UDP N with the same key; lab images only.
#                                                                           The key is masked in everything this script prints)
#              [-LoadGroup NAME] [-Tag N]                                 (the service's Group, appended to ServiceGroupOrder\List when it is not in it:
#                                                                           the order in which boot-start drivers are loaded; design 28.5)
#
# The target disk must have a GPT disk GUID that differs from this guest's own boot disk (image.sh set-guid): Windows puts a disk with the same
# GUID offline. Prints "P4-LAB inject INFO|PASS|FAIL text". Run only in the throwaway guest, elevated, with test signing on.
param(
    [Parameter(Mandatory)][ValidateSet('ram', 'ivshmem', 'rbd', 'handoff')][string]$Mode,
    [string]$LoadGroup = '', [int]$Tag = 0,
    [int]$ExpMiB = 64,
    [string]$Pkg = 'C:\lab\p4\pkg\LabBootExp',
    [int]$TargetDisk = 1,
    [string]$Devcon = 'C:\lab\p4\bin\devcon.exe',
    [string]$Monitors = '', [string]$User = '', [string]$Pool = '', [string]$Image = '', [string]$KeyFile = '',
    [ValidateSet('', 'serial', 'net')][string]$KernelDebug = '',             # Phase 4 part C: 'serial' = kernel debugging over COM1 (the image's BCD); Phase 5 part C: 'net' = KDNET
    [string]$KdHost = '', [int]$KdPort = 0, [string]$KdKey = '', [string]$KdBus = '',
    [string]$ExpValues = '',                                                 # lab experiments (wrb_attachexp.c): 'ExpAttachMode=1,ExpSettleMs=3000' = DWORDs of Parameters
    [string]$ExtraConfig = '',                                              # more `winrbd-config.ps1 Set` arguments, e.g. '-OpenTimeoutMs 240000' (mode rbd)
    [string]$Config = 'C:\lab\p4\winrbd-config.ps1',
    [ValidateSet('all', 'dism', 'reg', 'bcd')][string]$Stage = 'all'     # a stage on its own, to bisect a boot problem of the injected image (run them in this order)
)
$ErrorActionPreference = 'Stop'
function Say($s) { "P4-LAB inject INFO $s" }
$OS = 'T'; $ESP = 'U'; $HK = 'P4SYS'
# reg.exe writes errors to stderr, which Windows PowerShell 5.1 turns into terminating errors under $ErrorActionPreference = 'Stop': run it lenient and look at the exit code
function Reg { $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; try { & reg.exe @args 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $old } }
function LoadHive([string]$Name, [string]$File) {
    $o = Reg load "HKLM\$Name" $File
    if ($LASTEXITCODE -ne 0) { throw "reg load $Name failed: $o" }
}
function UnloadHive([string]$Name) {
    # the registry provider keeps handles until the garbage collector has run: unload must be checked, a hive left loaded is written back dirty
    for ($i = 0; $i -lt 15; $i++) {
        [gc]::Collect(); [gc]::WaitForPendingFinalizers()
        $o = Reg unload "HKLM\$Name"
        if ($LASTEXITCODE -eq 0) { Say "hive $Name unloaded"; return }
        Start-Sleep 1
    }
    throw "reg unload $Name failed: $o"
}
$rc = 0
try {
    # ---- the target disk ------------------------------------------------------------------------------------------------------------------
    foreach ($l in $OS, $ESP) { if (Test-Path "${l}:\") { mountvol "${l}:" /D } }   # a letter left by an earlier, failed run
    $d = Get-Disk -Number $TargetDisk
    if ($d.IsOffline) { Set-Disk -Number $TargetDisk -IsOffline $false }
    if ($d.IsReadOnly) { Set-Disk -Number $TargetDisk -IsReadOnly $false }
    Say ("target disk {0}: {1} bytes, {2}, guid {3}" -f $TargetDisk, $d.Size, $d.PartitionStyle, (Get-Disk -Number $TargetDisk).Guid)
    $parts = Get-Partition -DiskNumber $TargetDisk
    $osPart = $parts | Where-Object { $_.Type -eq 'Basic' } | Sort-Object Size -Descending | Select-Object -First 1
    $espPart = $parts | Where-Object { $_.Type -eq 'System' } | Select-Object -First 1
    if (-not $osPart -or -not $espPart) { throw 'the target disk has no Windows volume or no ESP' }
    Set-Partition -DiskNumber $TargetDisk -PartitionNumber $osPart.PartitionNumber -NewDriveLetter $OS
    @("select disk $TargetDisk", "select partition $($espPart.PartitionNumber)", "assign letter=$ESP") | Set-Content -Encoding ASCII C:\lab\p4\dp.txt
    diskpart /s C:\lab\p4\dp.txt | Out-Null
    foreach ($l in $OS, $ESP) { if (-not (Test-Path "${l}:\")) { throw "drive ${l}: did not appear" } }
    Say ("os volume {0}:, esp {1}: ({2})" -f $OS, $ESP, ((Get-ChildItem "${ESP}:\EFI" | % Name) -join ', '))
    if (-not (Test-Path "${OS}:\Windows\System32\config\SYSTEM")) { throw 'no SYSTEM hive on the target volume' }

    if ($Stage -in 'all', 'dism') {
    # ---- what the image has before anything is done -------------------------------------------------------------------------------------
    Say ("BEFORE: drivers\winrbd.sys present: {0}; DriverStore winrbd dirs: {1}" -f (Test-Path "${OS}:\Windows\System32\drivers\winrbd.sys"), (@(Get-ChildItem "${OS}:\Windows\System32\DriverStore\FileRepository" -Filter 'winrbd*' -ErrorAction SilentlyContinue).Count))
    LoadHive $HK "${OS}:\Windows\System32\config\SYSTEM"
    Say ("BEFORE: offline Services\winrbd present: {0}; ControlSet001 Control\CriticalDeviceDatabase present: {1}" -f (Test-Path "HKLM:\$HK\ControlSet001\Services\winrbd"), (Test-Path "HKLM:\$HK\ControlSet001\Control\CriticalDeviceDatabase"))
    UnloadHive $HK

    # ---- DISM /Add-Driver ----------------------------------------------------------------------------------------------------------------
    Say 'dism /Add-Driver (the package into the offline driver store)'
    dism.exe /Image:"${OS}:\" /Add-Driver /Driver:"$Pkg\winrbd.inf" /ForceUnsigned 2>&1 | ForEach-Object { if ($_ -match '\S') { Say "dism: $_" } }
    if ($LASTEXITCODE -ne 0) { throw "dism exit $LASTEXITCODE" }
    Say ("AFTER DISM: drivers\winrbd.sys present: {0}; DriverStore winrbd dirs: {1}" -f (Test-Path "${OS}:\Windows\System32\drivers\winrbd.sys"), ((Get-ChildItem "${OS}:\Windows\System32\DriverStore\FileRepository" -Filter 'winrbd*' | % Name) -join ','))
    LoadHive $HK "${OS}:\Windows\System32\config\SYSTEM"
    Say ("AFTER DISM: offline Services\winrbd present: {0}" -f (Test-Path "HKLM:\$HK\ControlSet001\Services\winrbd"))
    UnloadHive $HK
    $dr = "${OS}:\Windows\System32\config\DRIVERS"
    if (Test-Path $dr) { LoadHive "${HK}D" $dr; $db = "HKLM:\${HK}D\DriverDatabase\DriverPackages"; Say ("AFTER DISM: DRIVERS hive has a winrbd package key: {0}" -f (@(Get-ChildItem $db -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'winrbd*' }).Count -gt 0)); UnloadHive "${HK}D" }

    }
    if ($Stage -in 'all', 'reg') {
    # ---- the template: an ordinary online install in this guest ----------------------------------------------------------------------------
    if (-not (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\winrbd')) {
        Say 'online install of the same package in this guest, as the template of the device node (devcon install root\winrbd)'
        & $Devcon install "$Pkg\winrbd.inf" 'root\winrbd' 2>&1 | ForEach-Object { Say "devcon: $_" }
        $t = 0; while (-not (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\winrbd') -and $t -lt 30) { Start-Sleep 1; $t++ }
        if (-not (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\winrbd')) { throw 'the template service key did not appear' }
    }
    $node = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\ROOT' -Recurse -ErrorAction SilentlyContinue | Where-Object { try { ((Get-ItemProperty $_.PSPath -ErrorAction Stop).HardwareID -join ';') -match 'root\\winrbd' } catch { $false } } | Select-Object -First 1
    if (-not $node) { throw 'no root\winrbd device node in this guest to harvest' }
    $nodeRel = $node.Name -replace '^HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\', ''
    $np = Get-ItemProperty $node.PSPath
    Say ("template device node: {0}; Service={1} Class={2} ConfigFlags={3} Driver={4} Capabilities={5}" -f $nodeRel, $np.Service, $np.Class, $np.ConfigFlags, $np.Driver, $np.Capabilities)
    $classRel = 'Control\Class\' + $np.Driver

    # ---- the offline hive ----------------------------------------------------------------------------------------------------------------
    LoadHive $HK "${OS}:\Windows\System32\config\SYSTEM"
    $cs = "HKLM:\$HK\ControlSet001"
    # the device node's key (Enum) is readable but not copyable by an administrator (its subkeys are SYSTEM only): copy the values, key by key, with .NET
    function Copy-KeyValues([string]$SrcRel, [string]$DstRel) {
        $src = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\$SrcRel", $false)
        if ($null -eq $src) { return $false }
        $dst = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey("$HK\ControlSet001\$DstRel")
        foreach ($n in $src.GetValueNames()) { $dst.SetValue($n, $src.GetValue($n, $null, 'DoNotExpandEnvironmentNames'), $src.GetValueKind($n)) }
        $dst.Close(); $src.Close(); return $true
    }
    Reg delete "HKLM\$HK\ControlSet001\$nodeRel" /f | Out-Null
    $okNode = Copy-KeyValues $nodeRel $nodeRel
    $okDp = Copy-KeyValues "$nodeRel\Device Parameters" "$nodeRel\Device Parameters"
    Say ("copied the device node's values: node {0}, Device Parameters {1}" -f $okNode, $okDp)
    foreach ($rel in 'Services\winrbd', $classRel) {
        # reg.exe, not Remove-Item / Copy-Item: the registry provider fails on a key tree it has just been told exists, and chokes on {guid} names
        $dst = "HKLM\$HK\ControlSet001\$rel"; $src = "HKLM\SYSTEM\CurrentControlSet\$rel"
        Reg delete $dst /f | Out-Null
        Reg add (Split-Path $dst) /f | Out-Null              # reg copy wants the parent of the destination to exist
        Reg copy $src $dst /s /f | ForEach-Object { if ($_ -match '\S') { Say "reg copy $rel : $_" } }
        if ($LASTEXITCODE -ne 0) { throw "reg copy of $rel failed ($LASTEXITCODE)" }
    }
    $svc = "$cs\Services\winrbd"
    foreach ($sub in 'Parameters', 'Enum') { Reg delete ("HKLM\$HK\ControlSet001\Services\winrbd\$sub") /f | Out-Null }
    Set-ItemProperty $svc Start 0 -Type DWord                  # SERVICE_BOOT_START
    Set-ItemProperty $svc ErrorControl 1 -Type DWord           # normal: a driver that fails to load must not be a boot loop in the experiment
    Say ("service as written: " + ((Get-ItemProperty $svc | Select-Object Type, Start, ErrorControl, Group, ImagePath, DisplayName | Out-String).Trim() -replace '\s+', ' '))
    New-Item "$svc\Parameters" -Force | Out-Null
    if ($Mode -eq 'handoff') {
        # no identity at all: only the options (and the key, when asked); the table of the boot loader says where the disk is
        & powershell -NoProfile -ExecutionPolicy Bypass -File $Config Set -ServiceKeyPath "$HK\ControlSet001\Services\winrbd" -BlockSize 512 @($ExtraConfig -split '\s+' | Where-Object { $_ }) 2>&1 | ForEach-Object { Say "config: $_" }
        if ($LASTEXITCODE -ne 0) { throw "winrbd-config.ps1 exit $LASTEXITCODE" }
    } elseif ($Mode -eq 'rbd') {
        & powershell -NoProfile -ExecutionPolicy Bypass -File $Config Set -ServiceKeyPath "$HK\ControlSet001\Services\winrbd" -Monitors $Monitors -User $User -Pool $Pool -Image $Image -KeyFile $KeyFile -BlockSize 512 -Enable 1 @($ExtraConfig -split '\s+' | Where-Object { $_ }) 2>&1 | ForEach-Object { Say "config: $_" }
        if ($LASTEXITCODE -ne 0) { throw "winrbd-config.ps1 exit $LASTEXITCODE" }
    } else {
        Set-ItemProperty "$svc\Parameters" ExpMode $(if ($Mode -eq 'ram') { 1 } else { 2 }) -Type DWord
        Set-ItemProperty "$svc\Parameters" ExpMiB $ExpMiB -Type DWord
    }
    if ($ExpValues -ne '') {
        foreach ($kv in ($ExpValues -split ',')) {
            $n, $v = $kv -split '=', 2
            if ($n -notmatch '^Exp[A-Za-z]{1,30}$' -or $v -notmatch '^[0-9]{1,9}$') { throw "bad -ExpValues item '$kv'" }
            Set-ItemProperty "$svc\Parameters" $n ([int]$v) -Type DWord
            Say "experiment value Parameters\$n = $v"
        }
    }
    if ($LoadGroup -ne '') {
        # the load order of boot-start drivers: Group names a group, ServiceGroupOrder\List says in which order the groups are loaded (a group that is not in the list
        # is appended: it is then loaded after every listed one), Tag orders the drivers inside a group (GroupOrderList is not used)
        $sgo = "$cs\Control\ServiceGroupOrder"
        $list = [string[]](Get-ItemProperty $sgo).List
        Say ("ServiceGroupOrder\List before: {0} groups, last 3: {1}" -f $list.Count, (($list | Select-Object -Last 3) -join ' | '))
        if ($list -notcontains $LoadGroup) { Set-ItemProperty $sgo List ([string[]]($list + $LoadGroup)) -Type MultiString }
        $list = [string[]](Get-ItemProperty $sgo).List
        Say ("ServiceGroupOrder\List after:  {0} groups, last 3: {1}" -f $list.Count, (($list | Select-Object -Last 3) -join ' | '))
        Set-ItemProperty $svc Group $LoadGroup -Type String
        if ($Tag -gt 0) { Set-ItemProperty $svc Tag $Tag -Type DWord }
        Say ("service group now: " + ((Get-ItemProperty $svc | Select-Object Group, Tag | Out-String).Trim() -replace '\s+', ' '))
    }
    Set-ItemProperty "$cs\Control\CrashControl" AutoReboot 0 -Type DWord   # keep the stop screen on the screen for the screenshots
    Say ("offline hive: CrashControl AutoReboot = " + (Get-ItemProperty "$cs\Control\CrashControl").AutoReboot)
    UnloadHive $HK

    # ---- the file ------------------------------------------------------------------------------------------------------------------------
    # DISM has already put the file there (see AFTER DISM above); it belongs to TrustedInstaller, so it is compared, not overwritten
    $want = (Get-FileHash "$Pkg\winrbd.sys").Hash; $have = (Get-FileHash "${OS}:\Windows\System32\drivers\winrbd.sys").Hash
    Say ("image's drivers\winrbd.sys sha256 {0}; the signed package's {1}; equal: {2}" -f $have, $want, ($have -eq $want))
    if ($have -ne $want) { throw 'the file DISM put into the image is not the signed package' }

    New-Item -Force -ItemType Directory "${OS}:\lab\p4" | Out-Null
    foreach ($f in 'collect.ps1', 'facts.ps1') { Copy-Item "C:\lab\p4\$f" "${OS}:\lab\p4\$f" -Force }

    }
    if ($Stage -in 'all', 'bcd') {
    # ---- the image's own BCD ------------------------------------------------------------------------------------------------------------
    $bcd = "${ESP}:\EFI\Microsoft\Boot\BCD"
    foreach ($a in @('/set', '{default}', 'testsigning', 'on'), @('/set', '{default}', 'bootlog', 'yes'), @('/set', '{default}', 'recoveryenabled', 'no'), @('/set', '{default}', 'bootstatuspolicy', 'ignoreallfailures')) {
        & bcdedit /store $bcd @a 2>&1 | ForEach-Object { Say "bcdedit $($a -join ' '): $_" }
    }
    if ($KernelDebug -eq 'serial') {
        foreach ($a in @('/dbgsettings', 'serial', 'debugport:1', 'baudrate:115200'), @('/set', '{default}', 'debug', 'on')) {
            & bcdedit /store $bcd @a 2>&1 | ForEach-Object { Say "bcdedit $($a -join ' '): $_" }
        }
        & bcdedit /store $bcd /dbgsettings 2>&1 | ForEach-Object { Say "bcd dbgsettings: $_" }
    }
    if ($KernelDebug -eq 'net') {
        if ($KdHost -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or $KdPort -lt 1024 -or $KdPort -gt 65535 -or $KdKey -notmatch '^[0-9a-z]{1,13}(\.[0-9a-z]{1,13}){3}$' -or $KdBus -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}$') { throw 'KDNET: -KdHost A.B.C.D, -KdPort 1024..65535, -KdKey four dot-separated words of [0-9a-z], -KdBus B.D.F' }
        $mask = { param($t) ($t -replace [regex]::Escape($KdKey), '<key masked>') }
        foreach ($a in @('/dbgsettings', 'net', "hostip:$KdHost", "port:$KdPort", "key:$KdKey", "busparams:$KdBus"), @('/set', '{default}', 'debug', 'on')) {
            & bcdedit /store $bcd @a 2>&1 | ForEach-Object { Say ("bcdedit " + (& $mask ($a -join ' ')) + ": " + (& $mask $_)) }
        }
        & bcdedit /store $bcd /dbgsettings 2>&1 | ForEach-Object { Say ("bcd dbgsettings: " + (& $mask $_)) }
    }
    & bcdedit /store $bcd /enum '{default}' 2>&1 | ForEach-Object { Say "bcd: $_" }

    }

    # ---- let go --------------------------------------------------------------------------------------------------------------------------
    Write-VolumeCache -DriveLetter $OS -ErrorAction SilentlyContinue
    Write-VolumeCache -DriveLetter $ESP -ErrorAction SilentlyContinue
    foreach ($l in $OS, $ESP) { mountvol "${l}:" /D }
    Set-Disk -Number $TargetDisk -IsOffline $true
    Say 'target disk offline (volumes flushed and dismounted)'
    "P4-LAB inject PASS image injected (mode $Mode)"
} catch {
    "P4-LAB inject FAIL $($_.Exception.Message)"
    $rc = 1
    try { [gc]::Collect(); Reg unload "HKLM\$HK" | Out-Null; Reg unload "HKLM\${HK}D" | Out-Null } catch {}
}
exit $rc
