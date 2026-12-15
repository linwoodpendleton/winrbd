# SPDX-License-Identifier: MIT
# sign-pkg.ps1 - copy a built package into the guest's work directory and test-sign it here (sign.ps1 of the part B lab: the certificate is made
# in this guest, its private key is deleted when the script ends). Needs test signing ON in this guest's own BCD.
param([Parameter(Mandatory)][string]$From, [Parameter(Mandatory)][string]$Name)
$ErrorActionPreference = 'Stop'
$dst = "C:\lab\p4\pkg\$Name"
New-Item -Force -ItemType Directory $dst | Out-Null
Copy-Item "$From\winrbd.sys", "$From\winrbd.inf", "$From\winrbd.cat" $dst -Force
& powershell -NoProfile -ExecutionPolicy Bypass -File C:\lab\p4\sign.ps1 -Dir $dst
exit $LASTEXITCODE
