# SPDX-License-Identifier: MIT
# sign.ps1 - test-sign a built winrbd package INSIDE the throwaway guest, with a certificate made for this one run.
#
# The certificate is created in the MACHINE store, not the user's: a user key is protected by DPAPI, which an ssh logon after a restart cannot unlock
# (the first run in a fresh guest worked, every later one failed with NTE_PERM "Access denied"); a machine key needs only an administrator.
# The certificate is created here (self-signed, code signing, RSA 3072, SHA-256, 7 days), its public part is put into the guest's Root and
# TrustedPublisher stores (what test signing needs to load the driver without a prompt), winrbd.sys and winrbd.cat are signed, and the
# private key is DELETED before the script ends (verified: the key container is gone and the certificate has no private key left in
# the machine store). Nothing leaves the guest: the build host and the lab box never see a certificate or a key.
# Run it only in the throwaway guest, elevated. Needs Windows PowerShell 5.1 (Set-AuthenticodeSignature).
param(
    [Parameter(Mandatory)][string]$Dir,                       # a directory with winrbd.sys, winrbd.inf, winrbd.cat (unsigned, from the build)
    [string]$Subject = 'CN=winrbd lab test (throwaway)'
)
$ErrorActionPreference = 'Stop'
function Say($s) { "P3B-LAB sign INFO $s" }
foreach ($f in 'winrbd.sys', 'winrbd.inf', 'winrbd.cat') { if (-not (Test-Path (Join-Path $Dir $f))) { throw "missing $Dir\$f" } }
if (-not ([bool](bcdedit /enum '{current}' | Select-String 'testsigning\s+Yes'))) { throw 'test signing is not on in this guest: refusing to trust a certificate here' }

$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 `
    -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(7) -CertStoreLocation Cert:\LocalMachine\My
$tp = $cert.Thumbprint
try {
    $pub = Join-Path $env:TEMP 'winrbd-lab-test.cer'
    Export-Certificate -Cert $cert -FilePath $pub | Out-Null
    foreach ($st in 'Root', 'TrustedPublisher') { Import-Certificate -FilePath $pub -CertStoreLocation "Cert:\LocalMachine\$st" | Out-Null }
    Remove-Item $pub -Force
    foreach ($f in 'winrbd.sys', 'winrbd.cat') {
        $r = Set-AuthenticodeSignature -FilePath (Join-Path $Dir $f) -Certificate $cert -HashAlgorithm SHA256
        if ($r.Status -ne 'Valid') { throw "signing $f gave status $($r.Status): $($r.StatusMessage)" }
    }
} finally {
    # the private key goes first, whatever happened above
    if (Test-Path "Cert:\LocalMachine\My\$tp") { Remove-Item -Path "Cert:\LocalMachine\My\$tp" -DeleteKey -Force -ErrorAction Continue }
}
$left = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $tp })
if ($left.Count -ne 0) { throw 'the throwaway certificate is still in the machine store' }
foreach ($f in 'winrbd.sys', 'winrbd.cat') {
    $s = Get-AuthenticodeSignature (Join-Path $Dir $f)
    Say ("{0}: {1}, signer {2}, sha256 {3}" -f $f, $s.Status, $s.SignerCertificate.Subject, (Get-FileHash (Join-Path $Dir $f) -Algorithm SHA256).Hash)
}
Say "certificate thumbprint $tp (public part trusted in Root and TrustedPublisher of this guest; private key deleted)"
"P3B-LAB sign PASS signed and key deleted"
