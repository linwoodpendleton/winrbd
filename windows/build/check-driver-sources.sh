#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# check-driver-sources.sh - mechanical rules for windows/driver/ that a compiler does not enforce (docs/design/windows-driver.md
# section 12). Exit 0 = clean, 1 = a rule is broken (each violation is printed with file and line).
#
#   R1  no pageable code: no PAGED_CODE, alloc_text, code_seg("PAGE") (the driver may sit in the paging path of its own disk)
#   R2  allocation only where the design allows it (attach time): ExAllocate*, StorPortAllocate*, IoAllocate*, MmAllocate* and the
#       lookaside initialisers appear only in the files of ALLOC_OK; the I/O path files (wrb_scsi.c, wrb_sense.c, ...) never allocate
#   R3  a log call never passes a key, a secret, a password or the configuration as an argument (string literals are ignored)
#   R4  DbgPrint / DbgPrintEx only in wrb_log.h and wrb_hostops.c (one place decides what reaches the debugger)
#   R5  every file starts with an SPDX line; a file that says LGPL-2.1-only must name WNBD or SUSE in its first 12 lines
#   R6  no third_party/ path in code (the driver never includes or builds WNBD's tree; derived code is copied and marked)
# Comments are skipped by R1, R3, R4 and R6 (lines that start with *, /*, // or ;).
set -u
here=$(cd "$(dirname "$0")" && pwd)
drv=$(cd "$here/../driver" && pwd)
tmp=$(mktemp "${TMPDIR:-/tmp}/wrb_chk.XXXXXX")
trap 'rm -f "$tmp"' EXIT

# non-comment lines of a file, numbered: "N:text"
code_lines() { grep -n '' "$1" | grep -vE '^[0-9]+: *(\*|/\*|//|;|rem )'; }

# Every log call of a file as ONE line "N:text": its arguments are joined across the lines up to the terminating ';' (a call whose argument
# sits on the next line, `WRB_LOG_ERROR(\n "...", Secret);`, is checked as well), string literals and /* */ comments are cut out, and
# preprocessor lines are skipped (the definition of the macro is not a call).
log_calls() {
	code_lines "$1" | awk '
	{
		n = index($0, ":"); no = substr($0, 1, n - 1); t = substr($0, n + 1)
		if (t ~ /^[ \t]*#/) next
		gsub(/"([^"\\]|\\.)*"/, "", t)
		gsub(/\/\*[^*]*\*+([^\/*][^*]*\*+)*\//, "", t)
		if (!open && t !~ /(WRB_LOG_(ERROR|WARN|INFO)|DbgPrint(Ex)?)[ \t]*\(/) next
		if (!open) { start = no; buf = "" }
		buf = buf t
		if (t ~ /;/) { print start ":" buf; open = 0 } else open = 1
	}
	END { if (open) print start ":" buf }'
}

# wrb_bootexp.c is a lab-only file (msbuild /p:WrbBootExp=true, design 27): its two allocations are made in HwFindAdapter, at attach time
ALLOC_OK=" wrb_driver.c wrb_adapter.c wrb_engine.c wrb_wsk.c wrb_io.c wrb_bounce.c wrb_config_reg.c wrb_handoff_find.c wrb_bootexp.c "

find "$drv" -type f \( -name '*.c' -o -name '*.h' -o -name '*.inf' -o -name '*.rc' -o -name '*.vcxproj' \) -not -path '*/out/*' | LC_ALL=C sort |
while read -r f; do
	b=$(basename "$f")
	case $f in
	*.c | *.h)
		code_lines "$f" | grep -E 'PAGED_CODE|alloc_text|code_seg *\( *"PAGE' | sed "s|^|R1 pageable code: $b:|"
		case $ALLOC_OK in *" $b "*) ;; *)
			code_lines "$f" | grep -E '(ExAllocate[A-Za-z0-9]*|StorPortAllocate[A-Za-z0-9]*|IoAllocate[A-Za-z0-9]*|MmAllocate[A-Za-z]*|ExInitialize[A-Za-z]*Lookaside[A-Za-z]*) *\(' |
				sed "s|^|R2 allocation outside the attach-time files: $b:|" ;;
		esac
		log_calls "$f" | grep -iE 'key|secret|passw|cfg|config' |
			sed "s|^|R3 log call passes a secret or the configuration: $b:|"
		case $b in wrb_log.h | wrb_hostops.c) ;; *)
			code_lines "$f" | grep -E '\bDbgPrint(Ex)?\b' | sed "s|^|R4 DbgPrint outside wrb_log.h / wrb_hostops.c: $b:|" ;;
		esac
		code_lines "$f" | grep -E 'third_party' | sed "s|^|R6 third_party path in code: $b:|"
		;;
	esac
	if ! head -8 "$f" | grep -q 'SPDX-License-Identifier'; then echo "R5 no SPDX line: $b"; fi
	if head -3 "$f" | grep -q 'LGPL-2.1-only'; then
		head -12 "$f" | grep -qE 'WNBD|SUSE' || echo "R5 LGPL-2.1-only without a WNBD / SUSE notice: $b"
	fi
done > "$tmp"

if [ -s "$tmp" ]; then
	sed 's/^/check-driver-sources: /' "$tmp" >&2
	exit 1
fi
echo "check-driver-sources: clean"
