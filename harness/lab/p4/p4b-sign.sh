#!/bin/bash
# SPDX-License-Identifier: MIT
# p4b-sign.sh - Phase 4 part B: test-sign built driver packages INSIDE the throwaway tool guest (guest/sign-pkg.ps1 -> ../p3b/guest/sign.ps1: the certificate and its
# private key are made there and the key is deleted when the script ends). One guest session for all packages. Prints what the signer printed.
#   p4b-sign.sh NAME=DIR [NAME=DIR ...]    DIR holds winrbd.sys, winrbd.inf and winrbd.cat of an unsigned build on this box; the signed package is C:\lab\p4\pkg\NAME in the guest
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../p3b/lib.sh"
p3b_need_box
[ $# -ge 1 ] || p3b_die "usage: p4b-sign.sh NAME=DIR ..."
W=$HERE/../p3b/w11.sh
trap '"$W" stop >/dev/null 2>&1 || true' EXIT
"$W" start --reuse --wait | tail -n 1
"$W" put "$HERE"/guest/sign-pkg.ps1 "$HERE/../p3b/guest/sign.ps1" C:/lab/p4/
for a in "$@"; do
    name=${a%%=*}; dir=${a#*=}
    [[ $name =~ ^[A-Za-z0-9]{1,20}$ ]] || p3b_die "bad package name $name"
    "$W" ssh "powershell -NoProfile -Command \"New-Item -Force -ItemType Directory C:\\lab\\p4\\pkgsrc\\$name | Out-Null\"" || true
    "$W" put "$dir/winrbd.sys" "$dir/winrbd.inf" "$dir/winrbd.cat" "C:/lab/p4/pkgsrc/$name/"
    "$W" ssh "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\p4\\sign-pkg.ps1 -From C:\\lab\\p4\\pkgsrc\\$name -Name $name" | cut -c1-240
done
"$W" stop | tail -n 1
