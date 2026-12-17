# SPDX-License-Identifier: MIT
# kd-symfetch.ps1 - Phase 4 part C (design 29.1, 29.3): fetch the symbol files (.pdb) of a few Windows drivers from Microsoft's public symbol server into the debugger guest's
# symbol cache C:\lab\sym, BEFORE the debugger needs them. The debugger over a 115200 baud serial line must not go looking for hundreds of modules on its own (a plain
# `.reload` of the boot target took more than ten minutes, part C); with these in the cache and `.sympath C:\lab\sym` a debugger session names the frames of the network
# stack and the storage stack it cares about. The debugger guest has the same Windows build as the guest under test (both come from the same base image), so the binaries
# in ITS C:\Windows\System32\drivers are the ones whose symbols are wanted. Only Microsoft's own symbol server is asked, from this throwaway guest only.
param([string[]]$Names = @('ndis.sys', 'netio.sys', 'tcpip.sys', 'afd.sys', 'e1i68x64.sys', 'storport.sys', 'pci.sys', 'acpi.sys', 'ntfs.sys', 'partmgr.sys', 'disk.sys',
                           'volmgr.sys', 'mountmgr.sys', 'classpnp.sys', 'fltmgr.sys', 'wdf01000.sys', 'ndisvirtualbus.sys', 'tcpipreg.sys', 'msnetio.sys', 'ntoskrnl.exe'))
$ProgressPreference = 'SilentlyContinue'
function Get-Rsds([string]$Path) {
    $b = [IO.File]::ReadAllBytes($Path)
    $pe = [BitConverter]::ToInt32($b, 0x3c)
    $nsec = [BitConverter]::ToUInt16($b, $pe + 6); $optsz = [BitConverter]::ToUInt16($b, $pe + 20)
    $opt = $pe + 24; $magic = [BitConverter]::ToUInt16($b, $opt)
    $dd = if ($magic -eq 0x20b) { $opt + 112 } else { $opt + 96 }
    $dbgRva = [BitConverter]::ToUInt32($b, $dd + 6 * 8); $dbgSize = [BitConverter]::ToUInt32($b, $dd + 6 * 8 + 4)
    $sec = $opt + $optsz
    function Rva2Off($rva) { for ($i = 0; $i -lt $nsec; $i++) { $s = $sec + 40 * $i; $va = [BitConverter]::ToUInt32($b, $s + 12); $raw = [BitConverter]::ToUInt32($b, $s + 20); $sz = [BitConverter]::ToUInt32($b, $s + 16); if ($rva -ge $va -and $rva -lt $va + $sz) { return $rva - $va + $raw } } return -1 }
    $off = Rva2Off $dbgRva
    for ($e = 0; $e -lt $dbgSize / 28; $e++) {
        $d = $off + 28 * $e
        if ([BitConverter]::ToUInt32($b, $d + 12) -ne 2) { continue }   # IMAGE_DEBUG_TYPE_CODEVIEW
        $p = [BitConverter]::ToUInt32($b, $d + 24)
        if ([Text.Encoding]::ASCII.GetString($b, $p, 4) -ne 'RSDS') { continue }
        $g = New-Object Guid (, [byte[]]$b[($p + 4)..($p + 19)])
        $age = [BitConverter]::ToUInt32($b, $p + 20)
        $i = $p + 24; $n = 0; while ($b[$i + $n] -ne 0) { $n++ }
        return [pscustomobject]@{ Guid = $g.ToString('N').ToUpper(); Age = $age; Pdb = [IO.Path]::GetFileName([Text.Encoding]::ASCII.GetString($b, $i, $n)) }
    }
    $null
}
foreach ($n in $Names) {
    $f = if ($n -eq 'ntoskrnl.exe') { "C:\Windows\System32\$n" } else { "C:\Windows\System32\drivers\$n" }   # Phase 5 part C: the kernel itself (ntkrnlmp.pdb) lives in System32
    if (-not (Test-Path $f)) { "{0}: not in this guest" -f $n; continue }
    $r = Get-Rsds $f
    if (-not $r) { "{0}: no CodeView record" -f $n; continue }
    $key = '{0}{1:X}' -f $r.Guid, $r.Age
    $dir = "C:\lab\sym\$($r.Pdb)\$key"; $out = "$dir\$($r.Pdb)"
    if (Test-Path $out) { "{0}: {1} {2} cached" -f $n, $r.Pdb, $key; continue }
    New-Item -Force -ItemType Directory $dir | Out-Null
    $u = "https://msdl.microsoft.com/download/symbols/$($r.Pdb)/$key/$($r.Pdb)"
    try { $t0 = Get-Date; Invoke-WebRequest $u -OutFile $out -UseBasicParsing; "{0}: {1} {2} {3} bytes, {4:n0} s" -f $n, $r.Pdb, $key, (Get-Item $out).Length, ((Get-Date) - $t0).TotalSeconds }
    catch { Remove-Item $out -ErrorAction SilentlyContinue; "{0}: {1} {2} not fetched: {3}" -f $n, $r.Pdb, $key, $_.Exception.Message }
}
