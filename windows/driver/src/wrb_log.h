/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * wrb_log.h - the one logging macro family of the driver.
 *
 * Rules (docs/design/windows-driver.md section 12):
 *   - The format string is a literal and the arguments are numbers. Never pass a configuration field, a key, a user
 *     name, a monitor list or any text that came from outside as an argument: the only strings that reach the debugger
 *     are the literals in the source. (windows/build/check-driver-sources.sh looks for the obvious violations.)
 *   - Levels follow DPFLTR: ERROR 0, WARNING 1, TRACE 2, INFO 3. Output goes to DbgPrintEx (component
 *     DPFLTR_SCSIMINIPORT_ID); there is no WPP and no ETW in part A.
 *   - No logging on the per-I/O fast path above INFO level.
 */
#ifndef WRB_LOG_H
#define WRB_LOG_H

#include "wrb_common.h"

#ifdef WRB_LAB_SERIAL_LOG
/*
 * Lab builds only (MSBuild property WrbLabSerial=true; never part of a release): every log line is also written to the second
 * serial port of a throwaway QEMU guest (src/wrb_lab_serial.c), because a WinPE guest has no kernel debugger and the lines could
 * not be read otherwise. Same literal format, same numeric arguments: the rules above hold for both sinks.
 */
VOID WrbLabSerialLog(_In_z_ _Printf_format_string_ const char *Format, ...);
#define WRB_LOG_ERROR(...) do { DbgPrintEx(DPFLTR_SCSIMINIPORT_ID, DPFLTR_ERROR_LEVEL, "winrbd: " __VA_ARGS__); WrbLabSerialLog("winrbd: " __VA_ARGS__); } while (0)
#define WRB_LOG_WARN(...)  do { DbgPrintEx(DPFLTR_SCSIMINIPORT_ID, DPFLTR_WARNING_LEVEL, "winrbd: " __VA_ARGS__); WrbLabSerialLog("winrbd: " __VA_ARGS__); } while (0)
#define WRB_LOG_INFO(...)  do { DbgPrintEx(DPFLTR_SCSIMINIPORT_ID, DPFLTR_INFO_LEVEL, "winrbd: " __VA_ARGS__); WrbLabSerialLog("winrbd: " __VA_ARGS__); } while (0)
#else
#define WRB_LOG_ERROR(...) DbgPrintEx(DPFLTR_SCSIMINIPORT_ID, DPFLTR_ERROR_LEVEL, "winrbd: " __VA_ARGS__)
#define WRB_LOG_WARN(...)  DbgPrintEx(DPFLTR_SCSIMINIPORT_ID, DPFLTR_WARNING_LEVEL, "winrbd: " __VA_ARGS__)
#define WRB_LOG_INFO(...)  DbgPrintEx(DPFLTR_SCSIMINIPORT_ID, DPFLTR_INFO_LEVEL, "winrbd: " __VA_ARGS__)
#endif

#endif /* WRB_LOG_H */
