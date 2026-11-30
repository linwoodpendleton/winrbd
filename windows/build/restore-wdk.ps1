<#
SPDX-License-Identifier: LGPL-2.1-or-later

restore-wdk.ps1 - fetch the three NuGet packages of the WDK / SDK that windows/build/README.md section 2 names, check each one against the
SHA-256 pinned there, and restore them into a private directory (no system-wide WDK, nothing under Program Files).

  restore-wdk.ps1 -Out D:\wb\packages [-NuGet C:\tools\nuget.exe] [-Feed D:\wb\nuget-local]

  -Out     the directory the packages are restored into (what build-driver.cmd calls packages-dir)
  -NuGet   nuget.exe (default: the one on PATH)
  -Feed    where the downloaded .nupkg files are kept (default: <Out>\..\nuget-local); a file already there is only re-downloaded when its
           hash is wrong

The hashes are the ones in windows/build/README.md; a package that does not match is deleted and the script stops. Changing the version
is a deliberate edit of this file and of that README.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Out,
    [string]$NuGet = 'nuget',
    [string]$Feed = ''
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$version = '10.0.26100.6584'
$packages = [ordered]@{
    'Microsoft.Windows.SDK.CPP'     = '5d31b38205bdd9ac761b4cb39fbbc6b7209b01c11194324afc674d7d119483a0'
    'Microsoft.Windows.SDK.CPP.x64' = 'c29ce7a4641cb37ee32ebb8078cc65cfbabc7025076bcfba869039204b1e960d'
    'Microsoft.Windows.WDK.x64'     = 'c393d03dfb640b5c92f546b32f6770ef68cd3aaf691956e7d66d8e2c28a1b55e'
}

if ($Feed -eq '') { $Feed = Join-Path (Split-Path -Parent ([System.IO.Path]::GetFullPath($Out))) 'nuget-local' }
New-Item -ItemType Directory -Force -Path $Feed | Out-Null
New-Item -ItemType Directory -Force -Path $Out | Out-Null

foreach ($id in $packages.Keys) {
    $file = Join-Path $Feed ("{0}.{1}.nupkg" -f $id.ToLowerInvariant(), $version)
    $want = $packages[$id]
    $have = ''
    if (Test-Path -LiteralPath $file) { $have = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() }
    if ($have -ne $want) {
        $url = "https://api.nuget.org/v3-flatcontainer/{0}/{1}/{0}.{1}.nupkg" -f $id.ToLowerInvariant(), $version
        Write-Host "download $id $version"
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $file
        $have = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($have -ne $want) {
            Remove-Item -LiteralPath $file -Force
            throw "SHA-256 of $id $version is ${have}, expected ${want}; not using it"
        }
    }
    Write-Host "ok       $id $version sha256 $have"
}

foreach ($id in $packages.Keys) {
    & $NuGet install $id -Version $version -Source $Feed -OutputDirectory $Out -NoHttpCache -NonInteractive -DirectDownload | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "nuget install $id failed with exit code $LASTEXITCODE" }
}

$wdk = Join-Path $Out "Microsoft.Windows.WDK.x64.$version"
if (-not (Test-Path -LiteralPath (Join-Path $wdk 'c\Include'))) { throw "restored, but $wdk\c\Include is missing" }
Write-Host "restored into $Out"
