# SPDX-License-Identifier: LGPL-2.1-or-later
<#
.SYNOPSIS
    Write, show or clear the registry configuration of the winrbd data-disk driver.

.DESCRIPTION
    The driver reads its configuration by itself when it starts (docs/design/windows-driver.md, section 8): no service and no
    user-mode program is involved at run time. This script only WRITES the registry; it has no connection to the driver.

        HKLM\SYSTEM\CurrentControlSet\Services\winrbd\Parameters          Monitors, User, Pool, Image, ... (readable by every local user)
        HKLM\SYSTEM\CurrentControlSet\Services\winrbd\Parameters\Secret   value Key (the cephx key); ACL: SYSTEM and Administrators only

    The Secret key is created WITH its security descriptor in one call (RegCreateKeyEx with SECURITY_ATTRIBUTES), so there is no
    moment where it exists with the inherited ACL. An existing Secret key is re-protected before the key is written, and the ACL
    is read back and checked before any key is stored; if the check fails nothing is written. The descriptor is
    D:PAI(A;;KA;;;SY)(A;;KA;;;BA): protected (no inheritance), SYSTEM and Administrators, full control, nobody else.

    The key is never taken from the command line (it would land in the console history, in process listings and in PowerShell script
    block logs) and is never printed, logged or put in an error message. Give it with -KeyFile (a keyring file, or a file that holds
    only the base64 text) or -PromptKey (hidden input). Show and Clear never print it.

    Limits, stated plainly: a registry ACL keeps a non-administrator out. It does not stop an administrator, a holder of
    SeBackupPrivilege or SeRestorePrivilege (Backup Operators), kernel code, or anyone who can read the machine's SYSTEM hive or a
    memory dump (design 8.4). .NET strings cannot be wiped, so the key text lives in this PowerShell process until it exits: run the
    script in its own powershell.exe and close it afterwards.

.PARAMETER Action
    Set    write the given values (only the ones given; others stay as they are); store the key when -KeyFile or -PromptKey is given.
    Show   print every value under Parameters and the state and ACL of Secret. Never the key.
    Clear  remove Secret\Key and the Secret key. With -All also the whole Parameters key. Asks first unless -Force.

.PARAMETER Monitors
    Literal monitor addresses (no host names), separated by comma, space or semicolon: 10.77.0.10, 10.77.0.10:3300, [fd00::1]:3300,
    [v2:10.77.0.10:3300,v1:10.77.0.10:6789]. The driver validates again.

.PARAMETER User
    cephx user id (a leading "client." is accepted).

.PARAMETER Pool
    RBD pool name.

.PARAMETER Image
    RBD image name (no "/" and no "@": the data disk opens the image head).

.PARAMETER ImageId
    Open by image id (skips the name lookup).

.PARAMETER DataPool
    The data pool, when the image has the data-pool feature.

.PARAMETER Enable
    1 (default in the driver) = attach; 0 = the adapter attaches nothing (park a configuration without deleting it).

.PARAMETER ReadOnly
    1 = open the image read-only.

.PARAMETER MsgrMode
    1 crc only, 2 crc first, 3 secure first, 4 secure only, 5 stock (driver default 5).

.PARAMETER BlockSize
    512 or 4096 (driver default 512).

.PARAMETER MaxTransfer
    Bytes per request, a multiple of BlockSize, 65536 to 4194304 (driver default 1048576).

.PARAMETER OpenTimeoutMs
    Both timeouts are non-zero (driver defaults 60000 and 45000).

.PARAMETER IoTimeoutMs
    See OpenTimeoutMs.

.PARAMETER AttachWaitMs
    How long the driver holds its PnP start for the image to open, 0 to 120000 (driver default 0 for a data disk, 60000 for a boot disk that the loader's handoff table names; an upper bound that ends the moment the image is open).

.PARAMETER KeyFile
    A cephx keyring (the first and only "key = <base64>" line is used) or a file whose whole content is the base64 text.

.PARAMETER PromptKey
    Ask for the key with hidden input. Accepts the base64 text or a "key = <base64>" line.

.PARAMETER Fingerprint
    With Show: also print the first 32 bits of SHA-256 of the key text (to compare two copies of the same key without printing it).

.PARAMETER All
    With Clear: remove the whole Parameters key, not only Secret.

.PARAMETER Force
    With Clear: do not ask.

.PARAMETER ServiceKeyPath
    The service key below HKLM. Default SYSTEM\CurrentControlSet\Services\winrbd. For an offline hive loaded with "reg load", the
    path under the load point (for example WINRBD_OFF\ControlSet001\Services\winrbd). The key must exist (the driver package creates it).

.EXAMPLE
    .\winrbd-config.ps1 Set -Monitors 10.77.0.10 -User winrbd -Pool rbd -Image disk1 -KeyFile C:\secure\client.winrbd.keyring

.EXAMPLE
    .\winrbd-config.ps1 Show

.EXAMPLE
    .\winrbd-config.ps1 Clear -All
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('Set', 'Show', 'Clear')]
    [string]$Action,

    [string]$Monitors,
    [string]$User,
    [string]$Pool,
    [string]$Image,
    [string]$ImageId,
    [string]$DataPool,
    [ValidateRange(0, 1)] [int]$Enable,
    [ValidateRange(0, 1)] [int]$ReadOnly,
    [ValidateRange(1, 5)] [int]$MsgrMode,
    [int]$BlockSize,
    [int]$MaxTransfer,
    [int]$OpenTimeoutMs,
    [int]$IoTimeoutMs,
    [ValidateRange(0, 120000)] [int]$AttachWaitMs,

    [string]$KeyFile,
    [switch]$PromptKey,
    [switch]$Fingerprint,
    [switch]$All,
    [switch]$Force,
    [string]$ServiceKeyPath = 'SYSTEM\CurrentControlSet\Services\winrbd'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# A simple function does not see its caller's $PSBoundParameters, so keep both here.
$Bound = $PSBoundParameters
$Cmd = $PSCmdlet

# Protected DACL: SYSTEM and Administrators, full control (KA = KEY_ALL_ACCESS), no inherited entries.
$SecretSddl = 'D:PAI(A;;KA;;;SY)(A;;KA;;;BA)'
$SidSystem = 'S-1-5-18'
$SidAdmins = 'S-1-5-32-544'

# ---------------------------------------------------------------------------------------------------------------------------
# Helpers. Nothing below puts a key, or text that came from a key file, into a message.
# ---------------------------------------------------------------------------------------------------------------------------

function Assert-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'run this script from an elevated (Administrator) PowerShell: the configuration lives in HKLM and the Secret key needs WRITE_DAC'
    }
}

function Open-HklmBase {
    [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
}

# The key text out of a keyring or a bare base64 text. Returns the base64 text, or throws with a message that quotes nothing.
function ConvertTo-KeyText([string]$Text) {
    $found = [regex]::Matches($Text, '(?im)^[ \t]*key[ \t]*=[ \t]*([A-Za-z0-9+/=]+)[ \t]*\r?$')
    if ($found.Count -gt 1) {
        throw "the input holds $($found.Count) 'key =' lines; give a file with exactly one key"
    }
    if ($found.Count -eq 1) {
        return $found[0].Groups[1].Value
    }
    $bare = $Text.Trim()
    if ($bare -match '^[A-Za-z0-9+/=]+$') {
        return $bare
    }
    throw "the input is neither a keyring with one 'key = <base64>' line nor a bare base64 text"
}

# Same checks as the core's wr_key_parse_base64 (docs/spec/cephx.md 2.3), so a key the driver would refuse is refused here, not at
# the next boot. Returns $null when the key is acceptable, else a static reason.
function Test-KeyText([string]$KeyText) {
    try {
        $raw = [Convert]::FromBase64String($KeyText)
    } catch {
        return 'the key is not valid base64'
    }
    try {
        if ($raw.Length -lt 12) { return 'the key is too short to hold a cephx key header' }
        $type = [int]$raw[0] + 256 * [int]$raw[1]
        $slen = [int]$raw[10] + 256 * [int]$raw[11]
        if ($slen -ne ($raw.Length - 12)) { return 'the key blob length fields disagree' }
        if ($type -ne 1 -and $type -ne 2) { return 'unknown cephx key type (the core knows 1 and 2)' }
        if ($type -eq 1 -and $slen -lt 16) { return 'the secret of an aes key is shorter than 16 bytes' }
        if ($type -eq 2 -and $slen -lt 32) { return 'the secret of an aes256k key is shorter than 32 bytes' }
        if ($slen -gt 64) { return 'the secret is longer than the core keeps (64 bytes)' }
        return $null
    } finally {
        [Array]::Clear($raw, 0, $raw.Length)
    }
}

# Warn when the key file can be read by ordinary users. Advice only: the file is the operator's.
function Test-KeyFileAcl([string]$Path) {
    try {
        $acl = Get-Acl -LiteralPath $Path
        $loose = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545')
        foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($r.AccessControlType -eq 'Allow' -and $loose -contains $r.IdentityReference.Value -and
                (([int]$r.FileSystemRights) -band 1) -ne 0) {
                Write-Warning 'the key file can be read by ordinary users (Everyone, Authenticated Users or Users): move it somewhere only Administrators can read, and delete it when done'
                return
            }
        }
    } catch {
        Write-Warning 'could not check who can read the key file'
    }
}

# Reads the key from -KeyFile or -PromptKey. Returns the base64 text, or $null when neither was given.
function Read-KeyText {
    if ($KeyFile -and $PromptKey) { throw 'give the key with -KeyFile or with -PromptKey, not both' }
    $text = $null
    if ($KeyFile) {
        # Resolve against PowerShell's current location: [IO.File] resolves against the process directory, which differs after a Set-Location,
        # so the file that was checked and the file that was read could be two different files.
        $path = $Cmd.GetUnresolvedProviderPathFromPSPath($KeyFile)
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            if ($KeyFile -match '^[A-Za-z0-9+/=]{24,}$') {
                throw 'the key file does not exist; -KeyFile takes the path of a file, not the key. If a key was just typed on the command line it is now in the console history and the logs: treat it as exposed and rotate it on the cluster'
            }
            throw 'the key file does not exist'
        }
        $size = (New-Object IO.FileInfo -ArgumentList $path).Length
        if ($size -eq 0 -or $size -gt 65536) { throw 'the key file is empty or larger than 64 KiB' }
        Test-KeyFileAcl $path
        $bytes = [IO.File]::ReadAllBytes($path)
        try {
            if ($bytes.Length -eq 0 -or $bytes.Length -gt 65536) { throw 'the key file is empty or larger than 64 KiB' }
            if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
                # UTF-16 LE with a BOM: what Windows PowerShell 5.1 writes for "> file"
                $text = [Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2)
            } else {
                $start = 0
                if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $start = 3 }
                $text = [Text.Encoding]::ASCII.GetString($bytes, $start, $bytes.Length - $start)
            }
        } finally {
            [Array]::Clear($bytes, 0, $bytes.Length)
        }
    } elseif ($PromptKey) {
        $ss = Read-Host -AsSecureString -Prompt 'cephx key (base64, or a "key = ..." line; input is hidden)'
        $bstr = [IntPtr]::Zero
        $chars = $null
        try {
            if ($ss.Length -eq 0) { throw 'no key entered' }
            if ($ss.Length -gt 65536) { throw 'the input is longer than 64 KiB' }
            $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss)
            $chars = New-Object 'char[]' $ss.Length
            for ($i = 0; $i -lt $chars.Length; $i++) {
                $chars[$i] = [char][Runtime.InteropServices.Marshal]::ReadInt16($bstr, 2 * $i)
            }
            $text = New-Object String -ArgumentList (, $chars)
        } finally {
            if ($bstr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            if ($null -ne $chars) { [Array]::Clear($chars, 0, $chars.Length) }
            $ss.Dispose()
        }
    } else {
        return $null
    }
    $keyText = ConvertTo-KeyText $text
    $why = Test-KeyText $keyText
    if ($why) { throw $why }
    return $keyText
}

function New-ProtectedSecurity {
    $sec = New-Object Security.AccessControl.RegistrySecurity
    $sec.SetSecurityDescriptorSddlForm($SecretSddl, [Security.AccessControl.AccessControlSections]::Access)
    return $sec
}

# The structural check of the Secret key's DACL: protected, exactly SYSTEM and Administrators, allow, full control, nothing inherited.
# Returns an array of problems (empty = as designed).
function Get-SecretAclProblems([Microsoft.Win32.RegistryKey]$Key) {
    $problems = @()
    $acl = $Key.GetAccessControl([Security.AccessControl.AccessControlSections]::Access)
    if (-not $acl.AreAccessRulesProtected) { $problems += 'the ACL inherits from the parent key' }
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    $seen = @{}
    foreach ($r in $rules) {
        $sid = $r.IdentityReference.Value
        if ($r.IsInherited) { $problems += "an inherited entry for $sid" }
        if ($sid -ne $SidSystem -and $sid -ne $SidAdmins) {
            $problems += "an entry for $sid"
        } else {
            $seen[$sid] = $true
            if ($r.AccessControlType -ne 'Allow') { $problems += "a deny entry for $sid" }
            if (([int]$r.RegistryRights) -ne [int][Security.AccessControl.RegistryRights]::FullControl) { $problems += "$sid is not full control" }
        }
    }
    if (-not $seen.ContainsKey($SidSystem)) { $problems += 'SYSTEM has no entry' }
    if (-not $seen.ContainsKey($SidAdmins)) { $problems += 'Administrators has no entry' }
    if ($rules.Count -ne 2) { $problems += "the ACL has $($rules.Count) entries, expected 2" }
    return , $problems
}

# Create the Secret key with the protected descriptor attached in the creating call, or take an existing one and tighten it. In both
# cases the descriptor is verified; on any problem the key is returned closed and nothing is written. Returns the open key.
function Open-ProtectedSecretKey([Microsoft.Win32.RegistryKey]$Parameters) {
    $sec = New-ProtectedSecurity
    $rights = [Security.AccessControl.RegistryRights]::ChangePermissions -bor [Security.AccessControl.RegistryRights]::ReadKey -bor
        [Security.AccessControl.RegistryRights]::SetValue -bor [Security.AccessControl.RegistryRights]::Delete
    $perm = [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree
    $k = $Parameters.OpenSubKey('Secret', $perm, $rights)
    $tightened = $false
    if ($null -eq $k) {
        # One RegCreateKeyEx call with the security attributes: the key never exists with the inherited ACL.
        $k = $Parameters.CreateSubKey('Secret', $perm, $sec)
        Write-Host 'Secret: created with the protected ACL attached'
    } else {
        $before = Get-SecretAclProblems $k
        $k.SetAccessControl($sec)
        $tightened = ($before.Count -gt 0)
    }
    $after = Get-SecretAclProblems $k
    if ($after.Count -gt 0) {
        $k.Close()
        throw ('the Secret key does not have the protected ACL (' + ($after -join '; ') + '); nothing was written to it')
    }
    if ($tightened) {
        Write-Warning 'the existing Secret key had a looser ACL and was tightened. If a key was stored there before, treat it as exposed to whoever the old ACL allowed: rotate the cephx key on the cluster.'
    }
    return $k
}

function Get-FingerprintText([string]$KeyText) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $h = $sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($KeyText))
        return ('{0:x2}{1:x2}{2:x2}{3:x2}' -f $h[0], $h[1], $h[2], $h[3])
    } finally {
        $sha.Dispose()
    }
}

# Advisory checks that mirror WrbConfigValidate (the driver is the authority and checks again).
function Assert-ParamsValid {
    if ($Bound.ContainsKey('Monitors')) {
        $m = $Monitors.Trim()
        if ($m.Length -eq 0) { throw 'Monitors is empty' }
        if ($m -notmatch '^[0-9A-Fa-f:.,;\[\]v \t]+$') { throw 'Monitors takes literal addresses only (no host names); the core does no name resolution' }
    }
    # The limits are the driver's (wrb_config_parse.c): names up to 127 characters, an image id up to 63, a user id up to 63 after the
    # optional "client." prefix; the driver is the authority and checks again.
    foreach ($n in 'User', 'Pool', 'Image', 'ImageId', 'DataPool') {
        if (-not $Bound.ContainsKey($n)) { continue }
        $v = [string](Get-Variable -Name $n -ValueOnly)
        if ($v -match '[^\x21-\x7E]') { throw "$n holds a character that is not printable ASCII (no spaces either)" }
        if ($n -eq 'User' -and $v.StartsWith('client.', [StringComparison]::Ordinal)) {
            $v = $v.Substring(7)
            if ($v.Length -eq 0) { throw 'User is empty after the "client." prefix' }
        }
        $max = 127
        if ($n -eq 'User' -or $n -eq 'ImageId') { $max = 63 }
        if ($v.Length -gt $max) { throw "$n is longer than $max characters" }
    }
    foreach ($n in 'Pool', 'Image', 'DataPool') {
        if (-not $Bound.ContainsKey($n)) { continue }
        $v = [string](Get-Variable -Name $n -ValueOnly)
        if ($v.Contains('/') -or $v.Contains('@')) { throw "$n must not contain '/' or '@' (the data disk opens the image head)" }
    }
    foreach ($n in 'Pool', 'Image', 'User') {
        if ($Bound.ContainsKey($n) -and [string](Get-Variable -Name $n -ValueOnly) -eq '') { throw "$n is empty" }
    }
    $bs = 512
    if ($Bound.ContainsKey('BlockSize')) {
        if ($BlockSize -ne 512 -and $BlockSize -ne 4096) { throw 'BlockSize is 512 or 4096' }
        $bs = $BlockSize
    }
    if ($Bound.ContainsKey('MaxTransfer')) {
        if ($MaxTransfer -lt 65536 -or $MaxTransfer -gt 4194304) { throw 'MaxTransfer is 65536 to 4194304 bytes' }
        if (($MaxTransfer % $bs) -ne 0) { throw 'MaxTransfer must be a multiple of BlockSize' }
    }
    foreach ($n in 'OpenTimeoutMs', 'IoTimeoutMs') {
        if ($Bound.ContainsKey($n) -and [int](Get-Variable -Name $n -ValueOnly) -le 0) { throw "$n must be greater than zero (0 would mean no timeout)" }
    }
}

# ---------------------------------------------------------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------------------------------------------------------

$StringValues = [ordered]@{ Monitors = 'Monitors'; User = 'User'; Pool = 'Pool'; Image = 'Image'; ImageId = 'ImageId'; DataPool = 'DataPool' }
$DwordValues = [ordered]@{
    Enable = 'Enable'; ReadOnly = 'ReadOnly'; MsgrMode = 'MsgrMode'; BlockSize = 'BlockSize'; MaxTransfer = 'MaxTransfer'
    OpenTimeoutMs = 'OpenTimeoutMs'; IoTimeoutMs = 'IoTimeoutMs'; AttachWaitMs = 'AttachWaitMs'
}

function Invoke-Set {
    Assert-Elevated
    Assert-ParamsValid
    $keyText = Read-KeyText      # before any write: a bad key changes nothing

    $base = Open-HklmBase
    try {
        $svc = $base.OpenSubKey($ServiceKeyPath, $true)
        if ($null -eq $svc) { throw 'the service key does not exist: install the winrbd driver package first (it creates the key), or pass -ServiceKeyPath' }
        try {
            if (-not $Cmd.ShouldProcess("HKLM\$ServiceKeyPath\Parameters", 'write the winrbd configuration')) { return }
            $params = $svc.CreateSubKey('Parameters')
            try {
                foreach ($n in $StringValues.Keys) {
                    if ($Bound.ContainsKey($n)) {
                        $val = [string](Get-Variable -Name $n -ValueOnly)
                        if ($n -eq 'Monitors') { $val = $val.Trim() }   # what Assert-ParamsValid checked is what is stored
                        $params.SetValue($n, $val, [Microsoft.Win32.RegistryValueKind]::String)
                        Write-Output "Parameters\$n written"
                    }
                }
                foreach ($n in $DwordValues.Keys) {
                    if ($Bound.ContainsKey($n)) {
                        $params.SetValue($n, [int](Get-Variable -Name $n -ValueOnly), [Microsoft.Win32.RegistryValueKind]::DWord)
                        Write-Output "Parameters\$n written"
                    }
                }
                if ($null -ne $keyText) {
                    $secret = Open-ProtectedSecretKey $params
                    try {
                        $secret.SetValue('Key', $keyText, [Microsoft.Win32.RegistryValueKind]::String)
                        Write-Output 'Secret\Key written (ACL checked: SYSTEM and Administrators only)'
                    } finally {
                        $secret.Close()
                    }
                    $keyText = $null
                }
                # Completeness, by names only: the driver attaches nothing when one is missing.
                $missing = @()
                foreach ($n in 'Monitors', 'User', 'Pool', 'Image') {
                    $v = $params.GetValue($n, $null)
                    if ($null -eq $v -or ([string]$v) -eq '') { $missing += $n }
                }
                # The one rule between two values: the driver refuses a MaxTransfer that is not a multiple of BlockSize.
                try {
                    $bsv = [int64]$params.GetValue('BlockSize', 512)
                    $mtv = [int64]$params.GetValue('MaxTransfer', 1048576)
                    if ($bsv -gt 0 -and ($mtv % $bsv) -ne 0) {
                        Write-Warning 'MaxTransfer is not a multiple of BlockSize: the driver refuses this configuration and attaches no disk'
                    }
                } catch {
                    Write-Warning 'BlockSize or MaxTransfer is not a number: the driver refuses this configuration and attaches no disk'
                }
                $sk = $params.OpenSubKey('Secret', $false)
                if ($null -eq $sk -or $sk.GetValueNames() -notcontains 'Key') { $missing += 'Secret\Key' }
                if ($null -ne $sk) { $sk.Close() }
                if ($missing.Count -gt 0) {
                    Write-Warning ('the configuration is not complete yet (missing: ' + ($missing -join ', ') + '); the driver attaches no disk until it is')
                } else {
                    Write-Output 'configuration complete; the driver reads it when it starts (restart the adapter or the machine)'
                }
            } finally {
                $params.Close()
            }
        } finally {
            $svc.Close()
        }
    } finally {
        $base.Close()
    }
}

function Invoke-Show {
    $base = Open-HklmBase
    try {
        $svc = $base.OpenSubKey($ServiceKeyPath, $false)
        if ($null -eq $svc) { Write-Output "service key HKLM\${ServiceKeyPath}: not present"; return }
        try {
            $params = $svc.OpenSubKey('Parameters', $false)
            if ($null -eq $params) { Write-Output 'Parameters: not present (no configuration; the driver attaches no disk)'; return }
            try {
                Write-Output "HKLM\$ServiceKeyPath\Parameters"
                foreach ($n in @($StringValues.Keys) + @($DwordValues.Keys)) {
                    $v = $params.GetValue($n, $null)
                    if ($null -eq $v) { Write-Output ('  {0,-14} (not set)' -f $n) } else { Write-Output ('  {0,-14} {1}' -f $n, $v) }
                }
                $secret = $null
                try { $secret = $params.OpenSubKey('Secret', $false) } catch { Write-Output 'Secret: present, but this account cannot open it (the ACL does its job)'; return }
                if ($null -eq $secret) { Write-Output 'Secret: not present (no key; the driver attaches no disk)'; return }
                try {
                    $hasKey = ($secret.GetValueNames() -contains 'Key')
                    if ($hasKey) {
                        $kind = $secret.GetValueKind('Key')
                        Write-Output "Secret\Key: present ($kind); the value is never printed"
                        if ($Fingerprint) {
                            $text = [string]$secret.GetValue('Key')
                            Write-Output ('Secret\Key fingerprint (first 32 bits of SHA-256 of the key text): ' + (Get-FingerprintText $text))
                            $text = $null
                        }
                    } else {
                        Write-Output 'Secret\Key: not set'
                    }
                    $problems = Get-SecretAclProblems $secret
                    Write-Output ('Secret ACL: ' + $secret.GetAccessControl([Security.AccessControl.AccessControlSections]::Access).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access))
                    if ($problems.Count -eq 0) { Write-Output 'Secret ACL check: as designed (protected, SYSTEM and Administrators only)' }
                    else { Write-Output ('Secret ACL check: NOT as designed: ' + ($problems -join '; ')) }
                } finally {
                    $secret.Close()
                }
            } finally {
                $params.Close()
            }
        } finally {
            $svc.Close()
        }
    } finally {
        $base.Close()
    }
}

function Invoke-Clear {
    Assert-Elevated
    $what = if ($All) { 'the whole Parameters key including the key' } else { 'the Secret key (the cephx key)' }
    if (-not $Cmd.ShouldProcess("HKLM\$ServiceKeyPath\Parameters", "remove $what")) { return }
    if (-not $Force -and -not $WhatIfPreference) {
        if (-not $Cmd.ShouldContinue("Remove $what?", 'winrbd-config Clear')) { return }
    }
    $base = Open-HklmBase
    try {
        $svc = $base.OpenSubKey($ServiceKeyPath, $true)
        if ($null -eq $svc) { Write-Output 'service key not present: nothing to clear'; return }
        try {
            $params = $svc.OpenSubKey('Parameters', $true)
            if ($null -eq $params) { Write-Output 'Parameters not present: nothing to clear'; return }
            try {
                $secret = $params.OpenSubKey('Secret', $true)
                if ($null -ne $secret) {
                    try {
                        if ($secret.GetValueNames() -contains 'Key') {
                            # Best effort: replace the value first. The hive may keep the old bytes in free space, so this is no
                            # guarantee; the guarantee is to rotate the cephx key on the cluster.
                            $secret.SetValue('Key', ('0' * 256), [Microsoft.Win32.RegistryValueKind]::String)
                            $secret.DeleteValue('Key')
                            Write-Output 'Secret\Key removed'
                        }
                    } finally {
                        $secret.Close()
                    }
                    $params.DeleteSubKeyTree('Secret')
                    Write-Output 'Secret removed'
                } else {
                    Write-Output 'Secret not present'
                }
            } finally {
                $params.Close()
            }
            if ($All) {
                $svc.DeleteSubKeyTree('Parameters')
                Write-Output 'Parameters removed'
            }
            Write-Output 'If the key was ever stored on this machine, rotate it on the cluster: removing it here does not recall copies in hive free space, backups or dumps.'
        } finally {
            $svc.Close()
        }
    } finally {
        $base.Close()
    }
}

try {
    switch ($Action) {
        'Set'   { Invoke-Set }
        'Show'  { Invoke-Show }
        'Clear' { Invoke-Clear }
    }
} catch {
    # The message comes from this script's own static texts and from .NET errors about registry paths; none carries the key.
    [Console]::Error.WriteLine('winrbd-config: ' + $_.Exception.Message)
    exit 1
}
