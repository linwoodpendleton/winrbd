/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_lab_serial.c - LAB BUILDS ONLY: a second sink for the driver's log lines, the second serial port of a throwaway QEMU guest.
 *
 * Why: WinPE has no kernel debugger attached in the smoke test (docs/design/windows-driver.md 14.2), so the "winrbd: ..." lines
 * of the driver could not be read, and a close or a failure could only be judged from the outside. With this file in the build
 * (msbuild /p:WrbLabSerial=true, see winrbd.vcxproj) every WRB_LOG_* line is also written byte by byte to the 16550 at I/O port 0x2F8
 * (COM2 of a q35 guest) with a bounded wait for the transmit register. It is not compiled into any other build, is never signed for
 * release, and is not part of the driver's design: a real machine's COM2 could be anything.
 *
 * The lines have the same literal formats and numeric arguments as the debugger sink (wrb_log.h): no key, no configuration value.
 */
#include "wrb_common.h"
#include "wrb_log.h"

#define WRB_LAB_COM2_BASE 0x2F8u
#define WRB_LAB_LSR_THRE  0x20u
#define WRB_LAB_WAIT_LOOP 20000u /* a bounded busy wait per character: a missing port must not hang the caller */
#define WRB_LAB_LINE_MAX  512u   /* the longest line (time stamp and prefix included); a longer one is replaced by a short note. It was 192: a 216-byte line of a run was lost (design 31.3) */

static KSPIN_LOCK WrbLabLock; /* zero is the initial state of a spin lock; there is no attach step to initialise it in */

static VOID WrbLabPut(UCHAR C)
{
	ULONG I;

	for (I = 0; I < WRB_LAB_WAIT_LOOP; I++) {
		if ((READ_PORT_UCHAR((PUCHAR)(ULONG_PTR)(WRB_LAB_COM2_BASE + 5u)) & WRB_LAB_LSR_THRE) != 0) {
			break;
		}
	}
	WRITE_PORT_UCHAR((PUCHAR)(ULONG_PTR)WRB_LAB_COM2_BASE, C);
}

VOID WrbLabSerialLog(const char *Format, ...)
{
	char Line[WRB_LAB_LINE_MAX];
	va_list Args;
	size_t Len = 0;
	size_t I;
	KIRQL Old = PASSIVE_LEVEL;
	BOOLEAN Locked = FALSE;

	/* Phase 4: every line starts with the time since boot in milliseconds (the interrupt time: valid from the first driver on, at any IRQL), so
	 * that the serial log is the boot timeline of the driver against the network stack (docs/design/windows-driver.md 27.4). */
	(VOID)RtlStringCbPrintfA(Line, sizeof(Line), "[%I64u ms] ", (ULONGLONG)(KeQueryInterruptTime() / 10000ull));
	if (!NT_SUCCESS(RtlStringCbLengthA(Line, sizeof(Line), &Len))) {
		Len = 0;
	}
	va_start(Args, Format);
	if (!NT_SUCCESS(RtlStringCbVPrintfA(Line + Len, sizeof(Line) - Len, Format, Args))) {
		(VOID)RtlStringCbCopyA(Line + Len, sizeof(Line) - Len, "winrbd: (log line too long)\n");
	}
	va_end(Args);
	if (!NT_SUCCESS(RtlStringCbLengthA(Line, sizeof(Line), &Len))) {
		return;
	}
	if (KeGetCurrentIrql() <= DISPATCH_LEVEL) {
		KeAcquireSpinLock(&WrbLabLock, &Old);
		Locked = TRUE;
	}
	for (I = 0; I < Len; I++) {
		if (Line[I] == '\n') {
			WrbLabPut('\r');
		}
		WrbLabPut((UCHAR)Line[I]);
	}
	if (Locked) {
		KeReleaseSpinLock(&WrbLabLock, Old);
	}
}
