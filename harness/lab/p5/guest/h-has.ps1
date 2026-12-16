# SPDX-License-Identifier: MIT
# h-has.ps1 - exit 0 when the file has a line that contains the text (plain, not a regular expression), 1 when not, 2 when the file is not there. The host-side drive scripts poll with it.
param([Parameter(Mandatory)][string]$File, [Parameter(Mandatory)][string]$Text)
if (-not (Test-Path -LiteralPath $File)) { exit 2 }
if (Select-String -LiteralPath $File -SimpleMatch -Pattern $Text -Quiet) { exit 0 } else { exit 1 }
