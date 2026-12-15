# SPDX-License-Identifier: MIT
# nic-inject.ps1 - Phase 4 part B, milestone B2: make the boot NIC of the OFFLINE image start at boot and give its interface a STATIC address, with no user-mode
# service. The NIC is the one with the given MAC in THIS guest (the tool guest has the same NIC layout as the image, so the interface GUID is the same on both):
#   * the NIC miniport's service gets Start=0 (boot-start); with -BootFlags N the value HKR BootFlags (the AddReg form of the INF BootFlags directive,
#     design 28.4) is written too, for the experiment that asks whether it promotes the driver (it only does so when Windows decides it boots from the network);
#   * Tcpip\Parameters\Interfaces\{guid}: EnableDHCP 0, IPAddress, SubnetMask (from -Prefix), DefaultGateway (only with -Gateway: the lab has none), NameServer
#     (only with -Dns), IPAutoconfigurationEnabled 0 (no 169.254 address: the address does not change while the adapter waits for a DHCP server that does not exist);
#   * prints what the offline image says about the NIC's stack: the service's Start, Group, Tag, DependOnService, and any upper / lower filter of the NIC's
#     class and of its device node, so the order of the NIC's start is on record.
# The addresses are the ones the iPXE script gives the same NIC (gen-script.sh --ip), and the ones the rBFT NIC block carries: one source of truth for the run.
#   nic-inject.ps1 -Mac 52-54-00-77-12-97 -Address 10.77.0.97 [-Prefix 24] [-Gateway A] [-Dns A] [-BootFlags N] [-NicStart 0|3] [-TargetDisk 1] [-Services 'Afd=0,Tdx=0']
# -Services: the start type of other services of the offline image (name=0..4), e.g. Afd=0: the WSK provider is afd.sys, a system-start driver (design 28.4).
# Prints "P4-LAB nic-inject INFO|PASS|FAIL text". Run only in the throwaway guest, elevated.
param([Parameter(Mandatory)][string]$Mac, [Parameter(Mandatory)][string]$Address, [ValidateRange(1, 32)][int]$Prefix = 24, [string]$Gateway = '', [string]$Dns = '',
      [int]$BootFlags = 0, [ValidateSet(0, 3)][int]$NicStart = 0, [int]$TargetDisk = 1, [string]$Services = '')
$ErrorActionPreference = 'Stop'
function Say($s) { "P4-LAB nic-inject INFO $s" }
function Reg { $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; try { & reg.exe @args 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $old } }
try {
    $nic = Get-NetAdapter -Physical | Where-Object { $_.MacAddress -eq $Mac } | Select-Object -First 1
    if (-not $nic) { throw "no NIC with MAC $Mac in this guest" }
    $guid = $nic.InterfaceGuid
    $svcName = [IO.Path]::GetFileNameWithoutExtension($nic.DriverFileName)
    Say "NIC $($nic.Name) ${Mac}: interface guid $guid, driver file $($nic.DriverFileName), service $svcName, pnp $($nic.PnPDeviceID)"
    $mask = ([uint32]::MaxValue -shl (32 - $Prefix)) -band [uint32]::MaxValue
    $maskText = (3..0 | ForEach-Object { [string](($mask -shr (8 * $_)) -band 255) }) -join '.'
    if (Test-Path 'T:\') { mountvol T: /D }
    if ((Get-Disk -Number $TargetDisk).IsOffline) { Set-Disk -Number $TargetDisk -IsOffline $false }
    $os = Get-Partition -DiskNumber $TargetDisk | Where-Object { $_.Type -eq 'Basic' } | Sort-Object Size -Descending | Select-Object -First 1
    Set-Partition -DiskNumber $TargetDisk -PartitionNumber $os.PartitionNumber -NewDriveLetter T
    $o = Reg load HKLM\P4SYS T:\Windows\System32\config\SYSTEM; if ($LASTEXITCODE -ne 0) { throw "reg load: $o" }
    $cs = "HKLM:\P4SYS\ControlSet001"
    # ---- the NIC's service ----
    $sk = "$cs\Services\$svcName"
    if (-not (Test-Path $sk)) { throw "the offline image has no service $svcName" }
    $p = Get-ItemProperty $sk
    Say ("before: service {0}: Start={1} Type={2} Group={3} Tag={4} ErrorControl={5} DependOnService={6} BootFlags={7}" -f $svcName, $p.Start, $p.Type, $p.Group, $p.Tag, $p.ErrorControl, ($p.DependOnService -join ','), $p.BootFlags)
    Set-ItemProperty $sk Start $NicStart -Type DWord
    if ($BootFlags -ne 0) { Set-ItemProperty $sk BootFlags $BootFlags -Type DWord }
    $p = Get-ItemProperty $sk
    Say ("after:  service {0}: Start={1} BootFlags={2}" -f $svcName, $p.Start, $p.BootFlags)
    if ($Services -ne '') {
        foreach ($kv in ($Services -split ',')) {
            $n, $v = $kv -split '=', 2
            if ($n -notmatch '^[A-Za-z0-9_]{1,40}$' -or $v -notmatch '^[0-4]$') { throw "bad -Services item '$kv'" }
            $k2 = "$cs\Services\$n"
            if (-not (Test-Path $k2)) { throw "the offline image has no service $n" }
            $p2 = Get-ItemProperty $k2
            Say ("service {0}: Start {1} -> {2} (Group={3} Tag={4} DependOnService={5})" -f $n, $p2.Start, $v, $p2.Group, $p2.Tag, ($p2.DependOnService -join ','))
            Set-ItemProperty $k2 Start ([int]$v) -Type DWord
        }
    }
    # ---- what else sits on the NIC's stack: filters of the class and of the device node ----
    $cls = Get-ItemProperty "$cs\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}" -ErrorAction SilentlyContinue
    Say ("network class: UpperFilters=[{0}] LowerFilters=[{1}]" -f ($cls.UpperFilters -join ','), ($cls.LowerFilters -join ','))
    $en = Get-ItemProperty ("$cs\Enum\" + $nic.PnPDeviceID) -ErrorAction SilentlyContinue
    if ($en) { Say ("device node {0}: Service={1} UpperFilters=[{2}] LowerFilters=[{3}] ConfigFlags={4}" -f $nic.PnPDeviceID, $en.Service, ($en.UpperFilters -join ','), ($en.LowerFilters -join ','), $en.ConfigFlags) }
    foreach ($s in 'NDIS', 'Tcpip', 'NetBT', 'Ndisuio', 'WFPLWFS', 'MsLldp', 'Psched', 'NativeWifiP', 'vwifibus') {
        $k = Get-ItemProperty "$cs\Services\$s" -ErrorAction SilentlyContinue
        if ($k) { Say ("service {0,-9} Start={1} Group={2} Tag={3}" -f $s, $k.Start, $k.Group, $k.Tag) }
    }
    # ---- the address ----
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("P4SYS\ControlSet001\Services\Tcpip\Parameters\Interfaces\$guid", $true)
    if ($null -eq $k) { throw "the offline image has no Tcpip interface key $guid" }
    Say ("before: EnableDHCP={0} IPAddress={1} SubnetMask={2} DefaultGateway={3}" -f $k.GetValue('EnableDHCP'), ($k.GetValue('IPAddress') -join ','), ($k.GetValue('SubnetMask') -join ','), ($k.GetValue('DefaultGateway') -join ','))
    $k.SetValue('EnableDHCP', 0, 'DWord')
    $k.SetValue('IPAddress', [string[]]@($Address), 'MultiString')
    $k.SetValue('SubnetMask', [string[]]@($maskText), 'MultiString')
    $k.SetValue('IPAutoconfigurationEnabled', 0, 'DWord')
    if ($Gateway -ne '') { $k.SetValue('DefaultGateway', [string[]]@($Gateway), 'MultiString'); $k.SetValue('DefaultGatewayMetric', [int[]]@(0), 'MultiString') }
    elseif ($null -ne $k.GetValue('DefaultGateway')) { $k.DeleteValue('DefaultGateway'); Say 'removed the image''s old DefaultGateway' }
    if ($Dns -ne '') { $k.SetValue('NameServer', $Dns, 'String') }
    Say ("after:  EnableDHCP={0} IPAddress={1} SubnetMask={2} DefaultGateway={3} NameServer={4}" -f $k.GetValue('EnableDHCP'), ($k.GetValue('IPAddress') -join ','), ($k.GetValue('SubnetMask') -join ','), ($k.GetValue('DefaultGateway') -join ','), $k.GetValue('NameServer'))
    $k.Close()
    $done = $false
    for ($i = 0; $i -lt 15 -and -not $done; $i++) { [gc]::Collect(); [gc]::WaitForPendingFinalizers(); $o = Reg unload HKLM\P4SYS; if ($LASTEXITCODE -eq 0) { $done = $true } else { Start-Sleep 1 } }
    if (-not $done) { throw "reg unload: $o" }
    Write-VolumeCache -DriveLetter T -ErrorAction SilentlyContinue
    mountvol T: /D; Set-Disk -Number $TargetDisk -IsOffline $true
    "P4-LAB nic-inject PASS"
} catch { "P4-LAB nic-inject FAIL $($_.Exception.Message)"; try { [gc]::Collect(); Reg unload HKLM\P4SYS | Out-Null } catch {}; exit 1 }
