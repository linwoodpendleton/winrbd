# SPDX-License-Identifier: LGPL-2.1-or-later
<#
.SYNOPSIS
    Tests of the pure functions of winrbd-config.ps1: key text extraction, the key checks, the advisory parameter checks.

.DESCRIPTION
    No registry access at all (the functions that open a registry key are not loaded), no elevation, no file outside the temporary
    directory. Windows PowerShell 5.1. The functions are taken out of the script with the PowerShell parser, so the tests always run
    the code that ships.

        powershell.exe -NoProfile -ExecutionPolicy Bypass -File windows\tools\test\winrbd-config.tests.ps1

    Exit code 0 = every check passed. Also checks that no error message contains a character of the keys used here.
#>
[CmdletBinding()]
param([string]$Script = '')

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Not a default value in param(): in Windows PowerShell 5.1 $PSScriptRoot is empty there when the script has [CmdletBinding()] (checked on
# 5.1.26100: the documented -File command failed with "Cannot bind argument to parameter 'Path' because it is an empty string").
if ($Script -eq '') { $Script = Join-Path $PSScriptRoot '..\winrbd-config.ps1' }

$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath $Script).ProviderPath, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { Write-Output ('FAIL parse: ' + $errors[0].Message); exit 1 }

# Only the pure functions; the ones that touch the registry stay out.
$pure = 'ConvertTo-KeyText', 'Test-KeyText', 'Assert-ParamsValid', 'Get-FingerprintText'
$defs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
foreach ($d in $defs) {
    if ($pure -contains $d.Name) { Invoke-Expression $d.Extent.Text }
}
foreach ($n in $pure) {
    if (-not (Get-Command -Name $n -CommandType Function -ErrorAction SilentlyContinue)) { Write-Output "FAIL missing function $n"; exit 1 }
}

$script:fails = 0
$script:checks = 0
function Check([string]$Name, [bool]$Ok) {
    $script:checks++
    if ($Ok) { Write-Output "PASS $Name" } else { Write-Output "FAIL $Name"; $script:fails++ }
}
# The message of the exception a block throws, or $null when it does not throw.
function Thrown([scriptblock]$Block) {
    try { & $Block | Out-Null } catch { return $_.Exception.Message }
    return $null
}

# A cephx key blob: u16 type, 8 bytes of time, u16 length, secret. $Len = the secret length.
function New-KeyB64([int]$Type, [int]$Len, [int]$Declared = -1) {
    if ($Declared -lt 0) { $Declared = $Len }
    $b = New-Object 'byte[]' (12 + $Len)
    $b[0] = $Type -band 0xFF; $b[1] = ($Type -shr 8) -band 0xFF
    $b[10] = $Declared -band 0xFF; $b[11] = ($Declared -shr 8) -band 0xFF
    for ($i = 0; $i -lt $Len; $i++) { $b[12 + $i] = [byte](($i * 7 + 3) -band 0xFF) }
    return [Convert]::ToBase64String($b)
}
$k1 = New-KeyB64 1 16
$k2 = New-KeyB64 2 32
$k2b = New-KeyB64 2 64

# ---- ConvertTo-KeyText ----
Check 'keyring, one key line' ((ConvertTo-KeyText "[client.x]`n`tkey = $k2`n`tcaps mon = `"allow r`"`n") -eq $k2)
Check 'keyring, CRLF' ((ConvertTo-KeyText "[client.x]`r`n  key=$k2`r`n") -eq $k2)
Check 'bare base64' ((ConvertTo-KeyText "  $k1`r`n") -eq $k1)
$m = Thrown { ConvertTo-KeyText "key = $k1`nkey = $k2`n" }
Check 'two key lines refused' ($null -ne $m)
Check 'refusal message quotes no key text' ($null -ne $m -and -not $m.Contains($k1.Substring(0, 12)) -and -not $m.Contains($k2.Substring(0, 12)))
$m = Thrown { ConvertTo-KeyText "this is not a key" }
Check 'garbage refused' ($null -ne $m)
Check 'garbage message quotes nothing' ($null -ne $m -and -not $m.Contains('this is not'))
Check 'trailing comment refused, not truncated' ($null -ne (Thrown { ConvertTo-KeyText "key = $k1 # comment" }))

# ---- Test-KeyText ----
Check 'aes 16 accepted' ($null -eq (Test-KeyText $k1))
Check 'aes256k 32 accepted' ($null -eq (Test-KeyText $k2))
Check 'secret of 64 accepted' ($null -eq (Test-KeyText $k2b))
Check 'secret of 65 refused' ($null -ne (Test-KeyText (New-KeyB64 2 65)))
Check 'aes secret of 15 refused' ($null -ne (Test-KeyText (New-KeyB64 1 15)))
Check 'aes256k secret of 31 refused' ($null -ne (Test-KeyText (New-KeyB64 2 31)))
Check 'type 3 refused' ($null -ne (Test-KeyText (New-KeyB64 3 32)))
Check 'type 0 refused' ($null -ne (Test-KeyText (New-KeyB64 0 32)))
Check 'length field larger than the blob refused' ($null -ne (Test-KeyText (New-KeyB64 2 32 40)))
Check 'length field smaller than the blob refused' ($null -ne (Test-KeyText (New-KeyB64 2 32 31)))
Check 'header only refused' ($null -ne (Test-KeyText ([Convert]::ToBase64String((New-Object 'byte[]' 11)))))
Check 'not base64 refused' ($null -ne (Test-KeyText '!!!!'))
Check 'bad padding refused' ($null -ne (Test-KeyText ($k1 + 'A')))

# ---- Get-FingerprintText ----
Check 'fingerprint is 8 hex digits' ((Get-FingerprintText $k1) -match '^[0-9a-f]{8}$')
Check 'fingerprint differs for another key' ((Get-FingerprintText $k1) -ne (Get-FingerprintText $k2))

# ---- Assert-ParamsValid (needs $Bound and the parameter variables of the script: dynamic scope) ----
function Valid([hashtable]$Values) {
    & {
        $Bound = @{}
        foreach ($k in $Values.Keys) { $Bound[$k] = $true; Set-Variable -Name $k -Value $Values[$k] }
        Assert-ParamsValid
    }
}
function Refused([hashtable]$Values) { return ($null -ne (Thrown { Valid $Values })) }
Check 'monitors: plain address' (-not (Refused @{ Monitors = '10.77.0.10' }))
Check 'monitors: port and list' (-not (Refused @{ Monitors = '10.77.0.10:3300, 10.77.0.11;[fd00::1]:3300' }))
Check 'monitors: v2/v1 form' (-not (Refused @{ Monitors = '[v2:10.77.0.10:3300,v1:10.77.0.10:6789]' }))
Check 'monitors: host name refused' (Refused @{ Monitors = 'mon1.example.org' })
Check 'monitors: empty refused' (Refused @{ Monitors = '   ' })
Check 'monitors: embedded newline refused' (Refused @{ Monitors = "10.77.0.10`n10.77.0.11" })
Check 'pool: slash refused' (Refused @{ Pool = 'a/b' })
Check 'image: at sign (snapshot) refused' (Refused @{ Image = 'disk@snap' })
Check 'image: space refused' (Refused @{ Image = 'my disk' })
Check 'image: 127 characters accepted' (-not (Refused @{ Image = ('a' * 127) }))
Check 'image: 128 characters refused' (Refused @{ Image = ('a' * 128) })
Check 'image id: 63 accepted, 64 refused' ((-not (Refused @{ ImageId = ('a' * 63) })) -and (Refused @{ ImageId = ('a' * 64) }))
Check 'image id: empty accepted (clears it)' (-not (Refused @{ ImageId = '' }))
Check 'user: client. prefix accepted' (-not (Refused @{ User = 'client.winrbd' }))
Check 'user: 63 characters accepted, 64 refused' ((-not (Refused @{ User = ('u' * 63) })) -and (Refused @{ User = ('u' * 64) }))
Check 'user: client. plus 63 accepted' (-not (Refused @{ User = ('client.' + ('u' * 63)) }))
Check 'user: only the prefix refused' (Refused @{ User = 'client.' })
Check 'user: empty refused' (Refused @{ User = '' })
Check 'non-ASCII refused' (Refused @{ Pool = ('p' + [char]0x00E9) })
Check 'block size 512, 4096 accepted' ((-not (Refused @{ BlockSize = 512 })) -and (-not (Refused @{ BlockSize = 4096 })))
Check 'block size 1024 refused' (Refused @{ BlockSize = 1024 })
Check 'max transfer bounds' ((-not (Refused @{ MaxTransfer = 65536 })) -and (-not (Refused @{ MaxTransfer = 4194304 })) -and (Refused @{ MaxTransfer = 65024 }) -and (Refused @{ MaxTransfer = 4194816 }))
Check 'max transfer not a multiple of the block size refused' (Refused @{ BlockSize = 4096; MaxTransfer = 66048 })
Check 'max transfer multiple of 4096 accepted' (-not (Refused @{ BlockSize = 4096; MaxTransfer = 69632 }))
Check 'timeouts must be non-zero' ((Refused @{ OpenTimeoutMs = 0 }) -and (Refused @{ IoTimeoutMs = -1 }) -and (-not (Refused @{ OpenTimeoutMs = 1; IoTimeoutMs = 45000 })))

Write-Output ("{0} checks, {1} failed" -f $script:checks, $script:fails)
if ($script:fails -ne 0) { exit 1 }
exit 0
