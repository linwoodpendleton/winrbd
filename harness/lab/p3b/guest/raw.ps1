# SPDX-License-Identifier: MIT
# raw.ps1 - E1 / E2 / E5 on the raw winrbd disk: what Windows says about the disk (size, sector sizes, identity), then a seeded pattern written
# across object boundaries in single requests and in 64 KiB requests, read back, hashed and verified. The SHA-256 lines it prints are what the Linux
# side (oracle.sh: the core, krbd, rbd export) must equal. One roundtrip does all of it, because a command in a freshly booted guest is slow.
param(
    [Parameter(Mandatory)][int]$BlockSize,                 # 512 or 4096: what the disk must say
    [Parameter(Mandatory)][string]$Size,                   # the image size, e.g. 1G
    [Parameter(Mandatory)][string]$Ranges,                 # OFF:LEN[,OFF:LEN...] in rbdsmoke's notation; every number a multiple of BlockSize
    [int]$Seed = 0x1234,
    [string]$Tools = 'C:\lab\p3b\bin'
)
$ErrorActionPreference = 'Continue'
$rs = "$Tools\rbdsmoke.exe"
$bad = 0
function Run($step, [string[]]$a) {
    $o = & $rs @a --step $step 2>&1
    $rc = $LASTEXITCODE
    $o | ForEach-Object { "$_" }
    if ($rc -ne 0) { $script:bad++; "P3B-LAB $step FAIL rbdsmoke exit $rc" }
}
& "$PSScriptRoot\disk.ps1" info
Run 'raw-info' @('info', '--expect-size', $Size, '--expect-sector', $BlockSize)
Run 'raw-scsi' @('scsi', '--expect', 'ready', '--expect-size', $Size, '--expect-sector', $BlockSize)
Run 'raw-online' @('online')
Run 'raw-fill-single' @('fill', '--ranges', $Ranges, '--seed', $Seed, '--io', 0)
Run 'raw-hash-single' @('hash', '--ranges', $Ranges, '--io', 0)
Run 'raw-verify-single' @('verify', '--ranges', $Ranges, '--seed', $Seed, '--io', 0)
Run 'raw-hash-64k' @('hash', '--ranges', $Ranges, '--io', '64K')
Run 'raw-verify-64k' @('verify', '--ranges', $Ranges, '--seed', $Seed, '--io', '64K')
if ($bad -eq 0) { 'P3B-LAB raw PASS' } else { "P3B-LAB raw FAIL $bad step(s)"; exit 1 }
