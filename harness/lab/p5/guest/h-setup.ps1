# SPDX-License-Identifier: MIT
# h-setup.ps1 - Phase 5 part A step 2: make C:\lab\p5 in the guest under test and build the two lab tools there (the source files were copied next to it).
# The compiler is the one every Windows 10 / 11 has (.NET Framework 4.x csc.exe); nothing is downloaded.
$ErrorActionPreference = 'Stop'
# The guest's clock must not step during a run (the logs of the guest and of the box are put side by side): the time service is stopped for this boot (a step of 179 s was seen in a smoke run).
try { Stop-Service w32time -Force -ErrorAction Stop; 'P5-LAB setup INFO time service stopped' } catch { "P5-LAB setup INFO time service not stopped: $($_.Exception.Message)" }
$d = 'C:\lab\p5'
New-Item -Force -ItemType Directory $d | Out-Null
$csc = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { "P5-LAB setup FAIL no csc.exe at $csc"; exit 1 }
foreach ($t in 'wrbverify', 'wrbmem') {
    $o = & $csc /nologo /unsafe /optimize /out:"$d\$t.exe" "$d\$t.cs" 2>&1 | Out-String
    if (-not (Test-Path "$d\$t.exe")) { "P5-LAB setup FAIL compiling ${t}: $o"; exit 1 }
    "P5-LAB setup INFO built $d\$t.exe, {0} bytes, sha256 {1}" -f (Get-Item "$d\$t.exe").Length, (Get-FileHash "$d\$t.exe" -Algorithm SHA256).Hash
}
"P5-LAB setup PASS"
