# SPDX-License-Identifier: MIT
# kd-install.ps1 - Phase 4 part C (design 29.1): WinDbg from Microsoft's own download point, into THIS throwaway debugger guest only. The bundle that
# windbg.appinstaller names is downloaded, its Authenticode signature is checked, the x64 package is unpacked (not installed: nothing of the guest's system is
# changed) into C:\lab\dbg\x64 and the sha256 of what was downloaded is printed. The guest is deleted at the end of the work, and the debugger with it.
$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'Stop'
$d = 'C:\lab\dbg'; New-Item -Force -ItemType Directory $d, 'C:\lab\sym', 'C:\lab\pdb' | Out-Null
$r = Invoke-WebRequest 'https://windbg.download.prss.microsoft.com/dbazure/prod/1-0-0/windbg.appinstaller' -UseBasicParsing
$x = [xml]([Text.Encoding]::UTF8.GetString($r.Content).TrimStart([char]0xFEFF))
$u = $x.AppInstaller.MainBundle.Uri; "bundle {0} {1}" -f $x.AppInstaller.MainBundle.Version, $u
if ($u -notmatch '^https://windbg\.download\.prss\.microsoft\.com/') { throw "unexpected download host: $u" }
$b = "$d\windbg.msixbundle"
# Phase 5 part A: the single Invoke-WebRequest of part C died at 990 MB of 1,231 MB on this link (WebException) and left a half file that the next run took for the bundle; BITS (the system's own
# background transfer service) resumes, and the length is checked against what the server says before the signature is.
if (-not (Test-Path "$d\windbg.complete")) {
    $t0 = Get-Date
    $len = [int64](Invoke-WebRequest $u -Method Head -UseBasicParsing).Headers['Content-Length']
    for ($try = 1; $try -le 40; $try++) {
        try { Start-BitsTransfer -Source $u -Destination $b -DisplayName windbg -ErrorAction Stop } catch { "bits try $try : $($_.Exception.Message)"; Start-Sleep 15 }
        if ((Test-Path $b) -and (Get-Item $b).Length -eq $len) { break }
    }
    if (-not (Test-Path $b) -or (Get-Item $b).Length -ne $len) { throw "the download is not complete: $((Get-Item $b -ErrorAction SilentlyContinue).Length) of $len bytes" }
    Set-Content "$d\windbg.complete" "$len"
    "downloaded {0} bytes in {1:n0} s" -f (Get-Item $b).Length, ((Get-Date) - $t0).TotalSeconds
}
$s = Get-AuthenticodeSignature $b; "bundle signature: {0}, signer {1}" -f $s.Status, $s.SignerCertificate.Subject
if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'the bundle is not signed by Microsoft' }
"sha256 {0}" -f (Get-FileHash $b -Algorithm SHA256).Hash
Add-Type -AssemblyName System.IO.Compression.FileSystem
if (-not (Test-Path "$d\windbg_win-x64.msix")) {
    $z = [IO.Compression.ZipFile]::OpenRead($b); $e = $z.Entries | Where-Object { $_.FullName -eq 'windbg_win-x64.msix' }
    [IO.Compression.ZipFileExtensions]::ExtractToFile($e, "$d\windbg_win-x64.msix", $true); $z.Dispose()
}
$s = Get-AuthenticodeSignature "$d\windbg_win-x64.msix"; "x64 package signature: {0}, signer {1}" -f $s.Status, $s.SignerCertificate.Subject
if (-not (Test-Path "$d\x64")) { [IO.Compression.ZipFile]::ExtractToDirectory("$d\windbg_win-x64.msix", "$d\x64") }
& "$d\x64\amd64\kd.exe" -version
"P4-LAB kd-install PASS"
