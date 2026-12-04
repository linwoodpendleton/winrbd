# SPDX-License-Identifier: MIT
# verifier.ps1 - E5: turn Driver Verifier on for winrbd.sys (a restart is needed), show the settings, or turn it off.
#   verifier.ps1 on [-Flags 0x...]   `verifier /standard /driver winrbd.sys` (standard settings), or exactly the flags given; then prints the query
#   verifier.ps1 query               `verifier /querysettings` and `/query`
#   verifier.ps1 off                 `verifier /reset`
# The standard set is: special pool, force IRQL checking, low resources simulation is NOT in it (pass the flag for it), pool tracking, I/O
# verification, deadlock detection, DMA checking, security checks, miscellaneous checks, DDI compliance checking. What exactly was on goes
# into the evidence: the output of /querysettings after the restart is the record, not this comment.
param([Parameter(Mandatory, Position = 0)][ValidateSet('on', 'query', 'off')][string]$Mode, [string]$Flags = '')
switch ($Mode) {
    'on' {
        if ($Flags) { verifier /flags $Flags /driver winrbd.sys } else { verifier /standard /driver winrbd.sys }
        verifier /querysettings
        'P3B-LAB verifier PASS settings written; restart the guest for them to take effect'
    }
    'query' { verifier /querysettings; verifier /query }
    'off' { verifier /reset; 'P3B-LAB verifier PASS reset; restart the guest' }
}
